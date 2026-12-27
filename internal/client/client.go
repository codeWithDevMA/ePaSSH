package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ghazali/epassh/internal/qrterm"
)

type FlowRequest struct {
	GatewayURL     string
	Mode           string // "login", "register", "update", "verify_passport"
	TargetUser     string
	InviteToken    string
	PAMChallengeID string
	BearerToken    string
	Output         io.Writer
	InsecureTLS    bool
	PollInterval   time.Duration
	QRDumpPath     string
}

type FlowResult struct {
	Action          string `json:"action"`
	Message         string `json:"message"`
	EpassUUID       string `json:"epass_uuid"`
	SSHUsername     string `json:"ssh_username"`
	HandoffToken    string `json:"handoff_token"`
	SessionToken    string `json:"session_token"`
	RequiresRelogin bool   `json:"requires_relogin"`
}

type HTTPClient struct {
	http *http.Client
}

func NewHTTPClient(insecureTLS bool) *HTTPClient {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit CLI opt-in for dev certs
	}
	return &HTTPClient{
		http: &http.Client{
			Timeout:   20 * time.Second,
			Transport: tr,
		},
	}
}

func (c *HTTPClient) PostGateway(ctx context.Context, gatewayURL, bearer string, payload any) (int, map[string]any, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if strings.TrimSpace(bearer) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return resp.StatusCode, nil, fmt.Errorf("decode gateway response (HTTP %d): %w", resp.StatusCode, err)
	}
	return resp.StatusCode, out, nil
}

// RunQRFlow mirrors epass-auth.js in the terminal: init -> render QR1 -> poll -> render QR2 -> verify_decrypted.
// The terminal NEVER sends, receives, or touches passport fields.
func (c *HTTPClient) RunQRFlow(ctx context.Context, req FlowRequest) (*FlowResult, error) {
	out := req.Output
	if out == nil {
		out = io.Discard
	}
	pollEvery := req.PollInterval
	if pollEvery <= 0 {
		pollEvery = 1500 * time.Millisecond
	}

	initBody := map[string]any{
		"intent": "init",
		"mode":   req.Mode,
	}
	if req.TargetUser != "" {
		initBody["target_user"] = req.TargetUser
	}
	if req.InviteToken != "" {
		initBody["invite_token"] = req.InviteToken
	}
	if req.PAMChallengeID != "" {
		initBody["pam_challenge_id"] = req.PAMChallengeID
	}

	status, initResp, err := c.PostGateway(ctx, req.GatewayURL, req.BearerToken, initBody)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 || initResp["success"] != true {
		return nil, fmt.Errorf("%s", extractErrMsg(initResp, status, "failed to initialize ePassh session"))
	}

	sessionID, _ := initResp["session_id"].(string)
	clientSecret, _ := initResp["client_secret"].(string)
	qr1, ok := initResp["qr1"].(map[string]any)
	if sessionID == "" || clientSecret == "" || !ok {
		return nil, errors.New("server returned incomplete QR1 initialization response")
	}

	fitter := qrterm.NewConsoleFitter(out)
	defer fitter.Restore()

	title1 := fmt.Sprintf("[ePassh] Step 1/2 — Scan QR1 with ePass Authenticator (%s)", req.Mode)
	activeTitle := title1
	activePayload := qr1
	activeFooter := []string{
		fmt.Sprintf("Session: %s", sessionID),
		"Waiting for phone scan...",
	}
	renderActive := func() error {
		if err := qrterm.RenderJSONFitted(out, activeTitle, activePayload, fitter); err != nil {
			return err
		}
		for _, line := range activeFooter {
			qrterm.WriteCenteredLine(out, line)
		}
		return nil
	}

	if err := renderActive(); err != nil {
		return nil, fmt.Errorf("render QR1: %w", err)
	}
	appendQRDump(req.QRDumpPath, qr1)

	lastW, lastH, hasTTY := qrterm.TerminalSize(out)
	var resizeTick <-chan time.Time
	if hasTTY {
		rt := time.NewTicker(250 * time.Millisecond)
		defer rt.Stop()
		resizeTick = rt.C
	}

	var lastQR2 string
	consecutivePollErrs := 0
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-resizeTick:
			if tw, th, ok := qrterm.TerminalSize(out); ok && (tw != lastW || th != lastH) {
				_ = renderActive()
				lastW, lastH, _ = qrterm.TerminalSize(out)
			}
		case <-ticker.C:
			stCode, stResp, err := c.PostGateway(ctx, req.GatewayURL, "", map[string]any{
				"intent":        "check_status",
				"session_id":    sessionID,
				"client_secret": clientSecret,
			})
			if err != nil {
				consecutivePollErrs++
				c.http.CloseIdleConnections()
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				if consecutivePollErrs <= 6 {
					continue
				}
				return nil, err
			}
			consecutivePollErrs = 0
			if stCode >= 400 {
				return nil, fmt.Errorf("%s", extractErrMsg(stResp, stCode, "session status error"))
			}

			state, _ := stResp["status"].(string)
			switch state {
			case "expired", "error":
				return nil, fmt.Errorf("%s", extractErrMsg(stResp, stCode, "ePassh session expired"))
			case "phone_public_ready":
				if qr2, ok := stResp["qr2"].(map[string]any); ok {
					b, _ := json.Marshal(qr2)
					fp := string(b)
					if fp != lastQR2 {
						lastQR2 = fp
						activeTitle = "[ePassh] Step 2/2 — Scan QR2 on the same phone and approve biometrics"
						activePayload = qr2
						activeFooter = []string{"Waiting for biometric approval on phone..."}
						if err := renderActive(); err != nil {
							return nil, fmt.Errorf("render QR2: %w", err)
						}
						appendQRDump(req.QRDumpPath, qr2)
						lastW, lastH, _ = qrterm.TerminalSize(out)
					}
				}
			case "encrypted_ready":
				qrterm.WriteCenteredLine(out, "Encrypted passport received on server. Verifying...")
				finCode, finResp, err := c.PostGateway(ctx, req.GatewayURL, req.BearerToken, map[string]any{
					"intent":        "verify_decrypted",
					"session_id":    sessionID,
					"client_secret": clientSecret,
				})
				if err != nil {
					return nil, err
				}
				if finCode < 200 || finCode >= 300 || finResp["success"] != true {
					return nil, fmt.Errorf("%s", extractErrMsg(finResp, finCode, "passport verification failed"))
				}
				rawFin, _ := json.Marshal(finResp)
				var res FlowResult
				_ = json.Unmarshal(rawFin, &res)
				return &res, nil
			}
		}
	}
}

func (c *HTTPClient) RequestPAMTokenHandoff(ctx context.Context, gatewayURL, bearerToken, pamChallengeID, sshUsername string) (string, string, error) {
	status, resp, err := c.PostGateway(ctx, gatewayURL, bearerToken, map[string]any{
		"intent":           "pam_token_handoff",
		"pam_challenge_id": pamChallengeID,
		"ssh_username":     sshUsername,
	})
	if err != nil {
		return "", "", err
	}
	if status < 200 || status >= 300 || resp["success"] != true {
		return "", "", fmt.Errorf("%s", extractErrMsg(resp, status, "CI token authentication failed"))
	}
	handoff, _ := resp["handoff_token"].(string)
	if strings.TrimSpace(handoff) == "" {
		return "", "", errors.New("server did not return handoff_token")
	}
	epassUUID, _ := resp["epass_uuid"].(string)
	return handoff, epassUUID, nil
}

func (c *HTTPClient) FetchMe(ctx context.Context, gatewayURL, bearer string) (map[string]any, error) {
	status, resp, err := c.PostGateway(ctx, gatewayURL, bearer, map[string]any{"intent": "me"})
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 || resp["success"] != true {
		return nil, fmt.Errorf("%s", extractErrMsg(resp, status, "session invalid"))
	}
	return resp, nil
}

func (c *HTTPClient) Logout(ctx context.Context, gatewayURL, bearer string) error {
	status, resp, err := c.PostGateway(ctx, gatewayURL, bearer, map[string]any{"intent": "logout"})
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 || resp["success"] != true {
		return fmt.Errorf("%s", extractErrMsg(resp, status, "logout failed"))
	}
	return nil
}

func appendQRDump(path string, payload map[string]any) {
	p := strings.TrimSpace(path)
	if p == "" {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

func extractErrMsg(resp map[string]any, status int, fallback string) string {
	if resp != nil {
		if msg, ok := resp["message"].(string); ok && strings.TrimSpace(msg) != "" {
			if code, ok2 := resp["code"].(string); ok2 && code != "" {
				return fmt.Sprintf("%s (%s)", msg, code)
			}
			return msg
		}
	}
	return fmt.Sprintf("%s (HTTP %d)", fallback, status)
}
