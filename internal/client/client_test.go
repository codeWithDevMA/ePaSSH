package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunQRFlowRetriesTransientPollErrors(t *testing.T) {
	var checkCalls atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch body["intent"] {
		case "init":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":       true,
				"session_id":    "sess-1",
				"client_secret": "sec-1",
				"qr1":           map[string]any{"session_id": "sess-1", "qrnumber1": 1, "api_url": srv.URL},
			})
		case "check_status":
			n := checkCalls.Add(1)
			if n <= 2 {
				// Simulate dropped tunnel socket on first two polls.
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, herr := hj.Hijack()
					if herr == nil {
						_ = conn.Close()
						return
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"status":  "encrypted_ready",
			})
		case "verify_decrypted":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":      true,
				"action":       "login",
				"message":      "OK",
				"epass_uuid":   "uuid-1",
				"ssh_username": "ghaza",
			})
		}
	}))
	defer srv.Close()

	c := NewHTTPClient(false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := c.RunQRFlow(ctx, FlowRequest{
		GatewayURL:   srv.URL,
		Mode:         "login",
		TargetUser:   "ghaza",
		Output:       io.Discard,
		PollInterval: 20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("expected transient poll failures to retry seamlessly, got err: %v", err)
	}
	if res.EpassUUID != "uuid-1" || checkCalls.Load() < 3 {
		t.Fatalf("unexpected result %+v (calls=%d)", res, checkCalls.Load())
	}
}

func TestRequestPAMTokenHandoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer tok-ci-1" {
			t.Fatalf("unexpected Authorization header: %q", got)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["intent"] != "pam_token_handoff" || body["pam_challenge_id"] != "chal-1" || body["ssh_username"] != "deploy" {
			t.Fatalf("unexpected request payload: %#v", body)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":       true,
			"epass_uuid":    "uuid-ci-1",
			"handoff_token": "handoff-xyz",
		})
	}))
	defer srv.Close()

	c := NewHTTPClient(false)
	ht, uid, err := c.RequestPAMTokenHandoff(context.Background(), srv.URL, "tok-ci-1", "chal-1", "deploy")
	if err != nil {
		t.Fatalf("RequestPAMTokenHandoff failed: %v", err)
	}
	if ht != "handoff-xyz" || uid != "uuid-ci-1" {
		t.Fatalf("unexpected handoff result (%q, %q)", ht, uid)
	}
}
