package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ghazali/epassh/internal/config"
	"github.com/ghazali/epassh/internal/crypto"
	"github.com/ghazali/epassh/internal/evidence"
	"github.com/ghazali/epassh/internal/logging"
	"github.com/ghazali/epassh/internal/pamipc"
	"github.com/ghazali/epassh/internal/passport"
	"github.com/ghazali/epassh/internal/store"
	"github.com/google/uuid"
)

type qrSession struct {
	SessionID         string
	ClientSecret      string
	ClientIP          string
	Mode              string // "login", "register", "update", "verify_passport"
	TargetUser        string
	InviteToken       string
	ExpectedEpassUUID string
	PAMChallengeID    string
	ServerKeyPair     *crypto.SessionKeyPair
	PhonePublicB64    string
	PhoneAlgorithm    string
	QR2               map[string]any
	QR2Expanded       map[string]any
	QR2FetchToken     string
	PlayNonceB64      string
	EncryptedEnvelope *crypto.EncryptedEnvelope
	Status            string // "waiting", "phone_public_ready", "encrypted_ready", "completed"
	ExpiresAt         time.Time
}

// Gateway implements the HTTP protocol shared with EPASS_AUTHENTICATOR and ePass-package.
type Gateway struct {
	cfg      config.ServerConfig
	store    *store.Store
	pamMgr   *pamipc.Manager
	logger   *logging.Logger
	mu       sync.Mutex
	sessions map[string]*qrSession
	nowFn    func() time.Time
}

func NewGateway(cfg config.ServerConfig, st *store.Store, pamMgr *pamipc.Manager) *Gateway {
	return &Gateway{
		cfg:      cfg,
		store:    st,
		pamMgr:   pamMgr,
		sessions: make(map[string]*qrSession),
		nowFn:    time.Now,
	}
}

func (g *Gateway) SetLogger(l *logging.Logger) {
	g.logger = l
}

func (g *Gateway) logInfo(tag, msg string, kv ...any) {
	if g.logger != nil {
		g.logger.Info(tag, msg, kv...)
	}
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(g.cfg.GatewayPath, g.handleGateway)
	mux.HandleFunc(g.cfg.GatewayPath+"/", g.handleGateway)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "epasshd"})
	})
	return mux
}

func (g *Gateway) handleGateway(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}

	var body map[string]any
	if r.Method == http.MethodPost {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		dec.UseNumber()
		if err := dec.Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body.")
			return
		}
	} else {
		body = map[string]any{}
	}

	intent := strings.ToLower(strings.TrimSpace(strField(body, "intent")))
	if intent == "" {
		intent = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("intent")))
	}

	switch intent {
	case "init", "init-session":
		g.handleInit(w, r, body)
	case "receive_phone_key", "receive-phone-public-key":
		g.handleReceivePhoneKey(w, r, body)
	case "fetch_qr2", "fetch-qr2":
		g.handleFetchQR2(w, r, body)
	case "check_status", "check-status":
		g.handleCheckStatus(w, r, body)
	case "verify_login", "verify-login":
		g.handleVerifyLogin(w, r, body)
	case "verify_decrypted", "verify-decrypted":
		g.handleVerifyDecrypted(w, r, body)
	case "me":
		g.handleMe(w, r)
	case "pam_token_handoff", "pam-token-handoff":
		g.handlePAMTokenHandoff(w, r, body)
	case "logout":
		g.handleLogout(w, r)
	default:
		writeError(w, http.StatusBadRequest, "UNKNOWN_INTENT", "Unknown ePassh protocol intent.")
	}
}

func (g *Gateway) handleInit(w http.ResponseWriter, r *http.Request, body map[string]any) {
	if err := g.cfg.ValidateSDKIdentity(); err != nil {
		writeError(w, http.StatusInternalServerError, "SDK_IDENTITY_INVALID", err.Error())
		return
	}

	mode := strings.ToLower(strings.TrimSpace(strField(body, "mode")))
	switch mode {
	case "login", "register", "update", "verify_passport", "verify":
		if mode == "verify" {
			mode = "verify_passport"
		}
	default:
		writeError(w, http.StatusUnprocessableEntity, "STANDARD_MODE_INVALID", "Unsupported flow mode.")
		return
	}

	targetUser := strings.TrimSpace(strField(body, "target_user"))
	inviteToken := strings.TrimSpace(strField(body, "invite_token"))
	pamChallengeID := strings.TrimSpace(strField(body, "pam_challenge_id"))
	var expectedEpassUUID string

	switch mode {
	case "login":
		if pamChallengeID != "" && g.pamMgr != nil {
			if targetUser == "" {
				writeError(w, http.StatusUnprocessableEntity, "SSH_USER_REQUIRED", "target_user is required when pam_challenge_id is present.")
				return
			}
		}
	case "register":
		if inviteToken == "" && !g.cfg.AllowOpenRegistration {
			writeError(w, http.StatusForbidden, "REGISTRATION_INVITE_REQUIRED", "Open registration is disabled. Provide an enrollment invite token.")
			return
		}
	case "update":
		if tok := bearerToken(r); tok != "" {
			sessRec, err := g.store.ValidateSessionToken(tok)
			if err != nil {
				var domErr *store.DomainError
				if errors.As(err, &domErr) {
					writeError(w, domErr.Status, domErr.Code, domErr.Message)
				} else {
					writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED", err.Error())
				}
				return
			}
			expectedEpassUUID = sessRec.EpassUUID
			if targetUser == "" {
				targetUser = sessRec.SSHUsername
			}
		} else if targetUser == "" {
			writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Session token or target_user is required to update passport.")
			return
		}
	case "verify_passport":
		tok := bearerToken(r)
		sessRec, err := g.store.ValidateSessionToken(tok)
		if err != nil {
			var domErr *store.DomainError
			if errors.As(err, &domErr) {
				writeError(w, domErr.Status, domErr.Code, domErr.Message)
			} else {
				writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED", err.Error())
			}
			return
		}
		expectedEpassUUID = sessRec.EpassUUID
		if targetUser == "" {
			targetUser = sessRec.SSHUsername
		}
	}

	keyPair, err := crypto.GenerateSessionKeyPair(g.cfg.AntiQCP)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "KEYGEN_FAILED", "Failed to generate ephemeral session key.")
		return
	}

	clientSecret, err := randomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "SECRET_FAILED", "Failed to generate client session secret.")
		return
	}

	sessionID := uuid.NewString()
	if pamChallengeID != "" && g.pamMgr != nil {
		if err := g.pamMgr.BindSession(pamChallengeID, targetUser, sessionID); err != nil {
			writeError(w, http.StatusForbidden, "PAM_CHALLENGE_INVALID", err.Error())
			return
		}
	}

	now := g.nowFn()
	ttl := time.Duration(g.cfg.ChallengeTTLSeconds) * time.Second
	clientIP := resolveClientIP(r, g.cfg.TrustedProxies)
	sess := &qrSession{
		SessionID:         sessionID,
		ClientSecret:      clientSecret,
		ClientIP:          clientIP,
		Mode:              mode,
		TargetUser:        targetUser,
		InviteToken:       inviteToken,
		ExpectedEpassUUID: expectedEpassUUID,
		PAMChallengeID:    pamChallengeID,
		ServerKeyPair:     keyPair,
		Status:            "waiting",
		ExpiresAt:         now.Add(ttl),
	}

	g.mu.Lock()
	g.pruneSessionsLocked(now)
	g.sessions[sessionID] = sess
	g.mu.Unlock()

	apiURL := g.cfg.GatewayURL(requestBaseURL(r))
	qr1 := map[string]any{
		"session_id":    sessionID,
		"qrnumber1":     1,
		"api_url":       apiURL,
		"mode":          mode,
		"anti_qcp":      g.cfg.AntiQCP,
		"server_public": keyPair.PublicKeyB64,
	}
	if g.cfg.AirportMode {
		qr1["airport_mode"] = true
	}

	g.logInfo("EPASSH_GATEWAY", "session_init", "session_id", sessionID, "mode", mode, "ip", clientIP, "anti_qcp", g.cfg.AntiQCP, "target_user", targetUser)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":          true,
		"status":           "ok",
		"mode":             g.cfg.AttestationMode,
		"attestation_mode": g.cfg.AttestationMode,
		"session_id":       sessionID,
		"client_secret":    clientSecret,
		"anti_qcp":         g.cfg.AntiQCP,
		"server_public":    keyPair.PublicKeyB64,
		"api_url":          apiURL,
		"qr1":              qr1,
	})
}

func (g *Gateway) handleReceivePhoneKey(w http.ResponseWriter, r *http.Request, body map[string]any) {
	sessionID := strings.TrimSpace(strField(body, "session_id"))
	phonePub := strings.TrimSpace(firstStr(strField(body, "phone_public"), strField(body, "public_key")))
	algoHint := strings.TrimSpace(strField(body, "algorithm"))

	if sessionID == "" || phonePub == "" {
		writeError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "session_id and phone_public are required.")
		return
	}

	algo, err := crypto.DetectPublicKeyAlgorithm(phonePub, algoHint)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "INVALID_ALGORITHM", err.Error())
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneSessionsLocked(now)

	sess, ok := g.sessions[sessionID]
	if !ok || now.After(sess.ExpiresAt) {
		writeError(w, http.StatusNotFound, "SESSION_EXPIRED", "Session expired or invalid.")
		return
	}
	if !g.assertSessionIPMatches(w, r, sess, "receive_phone_key", "phone") {
		return
	}
	if sess.Status != "waiting" {
		writeError(w, http.StatusConflict, "SESSION_ALREADY_BOUND", "Phone key already registered for this session.")
		return
	}

	purpose := mapModeToPurpose(sess.Mode)
	inner := map[string]any{
		"session_id":                sessionID,
		"qrnumber2":                 2,
		"intent":                    "verify_login",
		"mode":                      sess.Mode,
		"purpose":                   purpose,
		"sdk_api_key_hash":          g.cfg.SDKAPIKeyHash,
		"sdk_platform":              g.cfg.SDKPlatform,
		"sdk_package_name":          g.cfg.SDKPackageName,
		"sdk_cert_hash":             g.cfg.SDKCertHash,
		"sdk_label":                 g.cfg.SDKLabel,
		"sdk_backend_url":           g.cfg.SDKBackendURL,
		"server_public":             sess.ServerKeyPair.PublicKeyB64,
		"airport_evidence_required": g.cfg.AirportMode,
		"airport_mode":              g.cfg.AirportMode,
		"airport_evidence_version":  "epass-airport-lds-v1",
		"attestation_mode":          g.cfg.AttestationMode,
	}

	if strings.EqualFold(g.cfg.AttestationMode, "verified") {
		if sess.PlayNonceB64 == "" {
			nb := make([]byte, 32)
			_, _ = rand.Read(nb)
			sess.PlayNonceB64 = base64.StdEncoding.EncodeToString(nb)
		}
		inner["nonce_b64"] = sess.PlayNonceB64
		inner["nonce"] = sess.PlayNonceB64
		inner["play_integrity_request_mode"] = "classic"
		if g.cfg.PlayIntegrityCloudProjectNumber != "" {
			inner["play_integrity_cloud_project_number"] = g.cfg.PlayIntegrityCloudProjectNumber
		}
	}

	enc, err := crypto.EncryptForPublicKey(inner, sessionID, phonePub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "QR2_ENCRYPT_FAILED", "Failed to encrypt QR2 payload.")
		return
	}

	fullQR2 := map[string]any{
		"session_id":        sessionID,
		"qrnumber2":         2,
		"browser_public":    enc.BrowserPublic,
		"encrypted_payload": enc.EncryptedPayload,
		"iv":                enc.IV,
		"mode":              sess.Mode,
	}
	if enc.MlkemCiphertext != "" {
		fullQR2["mlkem_ciphertext"] = enc.MlkemCiphertext
	}

	sess.PhonePublicB64 = phonePub
	sess.PhoneAlgorithm = algo
	sess.Status = "phone_public_ready"

	// Always serve a compact remote_fetch_v1 envelope in QR2 so QR2 renders at the same
	// small, crisp square size as QR1 regardless of ANTI_QCP.
	fetchTok, err := randomTokenHex(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "QR2_TOKEN_FAILED", "Failed to build QR2 fetch token.")
		return
	}
	sess.QR2Expanded = fullQR2
	sess.QR2FetchToken = fetchTok
	sess.QR2 = map[string]any{
		"session_id":    sessionID,
		"qrnumber2":     2,
		"mode":          sess.Mode,
		"anti_qcp":      g.cfg.AntiQCP,
		"fetch_url":     g.cfg.GatewayURL(requestBaseURL(r)),
		"qr2_token":     fetchTok,
		"qr2_transport": "remote_fetch_v1",
	}

	g.logInfo("EPASSH_GATEWAY", "phone_public_received", "session_id", sessionID, "algorithm", algo)
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "status": "ok"})
}

func (g *Gateway) handleFetchQR2(w http.ResponseWriter, r *http.Request, body map[string]any) {
	sessionID := strings.TrimSpace(strField(body, "session_id"))
	token := strings.TrimSpace(strField(body, "qr2_token"))
	if sessionID == "" || token == "" {
		writeError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "session_id and qr2_token are required.")
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneSessionsLocked(now)

	sess, ok := g.sessions[sessionID]
	if !ok || now.After(sess.ExpiresAt) {
		writeError(w, http.StatusNotFound, "STANDARD_SESSION_EXPIRED", "Session expired or invalid.")
		return
	}
	if !g.assertSessionIPMatches(w, r, sess, "fetch_qr2", "phone") {
		return
	}
	if sess.QR2FetchToken == "" || subtle.ConstantTimeCompare([]byte(sess.QR2FetchToken), []byte(token)) != 1 {
		writeError(w, http.StatusForbidden, "STANDARD_QR2_TOKEN_INVALID", "QR2 fetch token is invalid.")
		return
	}
	if sess.QR2Expanded == nil {
		writeError(w, http.StatusGone, "STANDARD_QR2_EXPIRED", "QR2 payload expired. Refresh QR1 and try again.")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"status":  "ok",
		"qr2":     sess.QR2Expanded,
	})
}

func (g *Gateway) handleCheckStatus(w http.ResponseWriter, r *http.Request, body map[string]any) {
	sessionID := strings.TrimSpace(strField(body, "session_id"))
	clientSecret := strings.TrimSpace(firstStr(strField(body, "client_secret"), r.Header.Get("X-Epassh-Client-Secret")))

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneSessionsLocked(now)

	sess, ok := g.sessions[sessionID]
	if !ok || now.After(sess.ExpiresAt) {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": false,
			"status":  "expired",
			"message": "Session expired or invalid.",
		})
		return
	}
	if !verifySecret(sess.ClientSecret, clientSecret) {
		writeError(w, http.StatusForbidden, "SESSION_OWNERSHIP_REQUIRED", "Client does not own this ePassh session.")
		return
	}
	if !g.assertSessionIPMatches(w, r, sess, "check_status", "client") {
		return
	}

	switch sess.Status {
	case "encrypted_ready":
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"status":  "encrypted_ready",
		})
	case "phone_public_ready":
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"status":  "phone_public_ready",
			"qr2":     sess.QR2,
		})
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"status":  "waiting",
		})
	}
}

func (g *Gateway) handleVerifyLogin(w http.ResponseWriter, r *http.Request, body map[string]any) {
	sessionID := strings.TrimSpace(strField(body, "session_id"))
	encrypted := strings.TrimSpace(strField(body, "encrypted"))
	if sessionID == "" || encrypted == "" {
		writeError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "session_id and encrypted are required.")
		return
	}

	rawJSON, err := json.Marshal(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_PAYLOAD", "Malformed payload.")
		return
	}
	var env crypto.EncryptedEnvelope
	if err := json.Unmarshal(rawJSON, &env); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_ENVELOPE", "Malformed encrypted envelope.")
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneSessionsLocked(now)

	sess, ok := g.sessions[sessionID]
	if !ok || now.After(sess.ExpiresAt) {
		writeError(w, http.StatusNotFound, "SESSION_EXPIRED", "Session expired or invalid.")
		return
	}
	if !g.assertSessionIPMatches(w, r, sess, "verify_login", "phone") {
		return
	}
	if sess.Status != "phone_public_ready" {
		writeError(w, http.StatusConflict, "SESSION_INVALID_STATE", "QR1/QR2 handshake not completed or session already consumed.")
		return
	}

	sess.EncryptedEnvelope = &env
	sess.Status = "encrypted_ready"

	g.logInfo("EPASSH_GATEWAY", "encrypted_passport_received", "session_id", sessionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"status":  "ok",
		"message": "Encrypted payload received.",
	})
}

func (g *Gateway) handleVerifyDecrypted(w http.ResponseWriter, r *http.Request, body map[string]any) {
	sessionID := strings.TrimSpace(strField(body, "session_id"))
	clientSecret := strings.TrimSpace(firstStr(strField(body, "client_secret"), r.Header.Get("X-Epassh-Client-Secret")))
	if sessionID == "" {
		writeError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "session_id is required.")
		return
	}

	g.mu.Lock()
	now := g.nowFn()
	g.pruneSessionsLocked(now)
	sess, ok := g.sessions[sessionID]
	if !ok || now.After(sess.ExpiresAt) {
		g.mu.Unlock()
		writeError(w, http.StatusNotFound, "SESSION_EXPIRED", "Session expired or invalid.")
		return
	}
	if !verifySecret(sess.ClientSecret, clientSecret) {
		g.mu.Unlock()
		writeError(w, http.StatusForbidden, "SESSION_OWNERSHIP_REQUIRED", "Client does not own this ePassh session.")
		return
	}
	if !g.assertSessionIPMatches(w, r, sess, "verify_decrypted", "client") {
		g.mu.Unlock()
		return
	}
	if sess.EncryptedEnvelope == nil || sess.Status != "encrypted_ready" {
		g.mu.Unlock()
		writeError(w, http.StatusConflict, "PAYLOAD_NOT_READY", "Encrypted payload not ready.")
		return
	}
	if sess.Mode == "verify_passport" {
		sessRec, verr := g.store.ValidateSessionToken(bearerToken(r))
		if verr != nil || sessRec.EpassUUID != sess.ExpectedEpassUUID {
			g.mu.Unlock()
			if verr != nil {
				writeDomainOr500(w, verr)
			} else {
				writeError(w, http.StatusUnauthorized, "UNAUTHENTICATED", "Logged-in session is required to delete account.")
			}
			return
		}
	}
	// Consume session immediately (one-time use).
	delete(g.sessions, sessionID)
	g.mu.Unlock()

	plaintext, err := crypto.DecryptWithSessionKey(sess.EncryptedEnvelope, sessionID, sess.ServerKeyPair)
	if err != nil {
		writeError(w, http.StatusBadRequest, "DECRYPT_FAILED", "Failed to decrypt passport payload.")
		return
	}

	var decrypted struct {
		SessionID          string               `json:"session_id"`
		Session            string               `json:"session"`
		Passport           passport.RawPassport `json:"passport"`
		SODEvidence        json.RawMessage      `json:"sod_evidence,omitempty"`
		AirportLDSEvidence json.RawMessage      `json:"airport_lds_evidence,omitempty"`
		Mode               string               `json:"mode"`
		PlayIntegrity      map[string]any       `json:"play_integrity,omitempty"`
	}
	if err := json.Unmarshal(plaintext, &decrypted); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "MALFORMED_PASSPORT_JSON", "Decrypted payload is malformed.")
		return
	}

	if strings.EqualFold(g.cfg.AttestationMode, "verified") && decrypted.PlayIntegrity != nil {
		if bundle, ok := decrypted.PlayIntegrity["config_bundle"].(map[string]any); ok {
			if err := verifyIntegrityConfigBundle(bundle, g.cfg.AttestationSigningPublicB64); err != nil {
				g.logInfo("EPASSH_SECURITY", "integrity_config_bundle_rejected", "session_id", sessionID, "error", err)
				writeError(w, http.StatusUnprocessableEntity, "INTEGRITY_CONFIG_SIGNATURE_INVALID", err.Error())
				return
			}
			g.logInfo("EPASSH_SECURITY", "integrity_config_bundle_verified", "session_id", sessionID)
		}
	}

	innerSession := strings.TrimSpace(firstStr(decrypted.SessionID, decrypted.Session))
	if innerSession == "" || subtle.ConstantTimeCompare([]byte(sessionID), []byte(innerSession)) != 1 {
		writeError(w, http.StatusUnprocessableEntity, "STANDARD_SESSION_BINDING_INVALID", "Encrypted payload is not bound to this session.")
		return
	}

	sessionTTL := time.Duration(g.cfg.SessionTTLSeconds) * time.Second

	switch sess.Mode {
	case "login":
		user, sessionToken, err := g.store.Login(decrypted.Passport, sess.TargetUser, g.cfg.AllowExpiredPassports, sessionTTL)
		if err != nil {
			writeDomainOr500(w, err)
			return
		}
		sshUser := sess.TargetUser
		if sshUser == "" && len(user.SSHUsernames) > 0 {
			sshUser = user.SSHUsernames[0]
		}
		var handoffToken string
		if sess.PAMChallengeID != "" && g.pamMgr != nil {
			handoffToken, err = g.pamMgr.IssueHandoff(sess.PAMChallengeID, sessionID, sshUser)
			if err != nil {
				writeError(w, http.StatusForbidden, "PAM_HANDOFF_FAILED", err.Error())
				return
			}
		}
		g.logInfo("EPASSH_AUTH", "login_verified", "epass_uuid", user.UUID, "ssh_user", sshUser, "has_pam", sess.PAMChallengeID != "")
		writeJSON(w, http.StatusOK, map[string]any{
			"success":       true,
			"status":        "ok",
			"action":        "login",
			"message":       "Login verified successfully.",
			"epass_uuid":    user.UUID,
			"ssh_username":  sshUser,
			"handoff_token": handoffToken,
			"session_token": sessionToken,
		})

	case "register":
		var evInput *store.EvidenceInput
		rawSOD := decrypted.SODEvidence
		if len(rawSOD) == 0 || string(rawSOD) == "null" {
			rawSOD = decrypted.AirportLDSEvidence
		}
		if len(rawSOD) == 0 || string(rawSOD) == "null" {
			rawSOD = decrypted.Passport.SODEvidence
		}
		if len(rawSOD) == 0 || string(rawSOD) == "null" {
			rawSOD = decrypted.Passport.AirportLDSEvidence
		}
		if len(rawSOD) == 0 || string(rawSOD) == "null" {
			var topKeys map[string]any
			if json.Unmarshal(plaintext, &topKeys) == nil {
				keys := make([]string, 0, len(topKeys))
				for k := range topKeys {
					keys = append(keys, k)
				}
				var pKeys []string
				if pMap, ok := topKeys["passport"].(map[string]any); ok {
					for k := range pMap {
						pKeys = append(pKeys, k)
					}
				}
				g.logInfo("EPASSH_AUTH", "register_missing_sod_evidence", "top_keys", strings.Join(keys, ","), "passport_keys", strings.Join(pKeys, ","))
			}
			if g.cfg.AirportMode {
				writeError(w, http.StatusUnprocessableEntity, "SOD_EVIDENCE_REQUIRED", "Airport mode requires sod_evidence during registration.")
				return
			}
		}
		if len(rawSOD) > 0 && string(rawSOD) != "null" {
			cscaPolicy := "tolerate"
			if g.cfg.AirportMode {
				cscaPolicy = "enforce"
			}
			evRes, evRecJSON, evErr := evidence.EvaluateSODEvidencePayload(rawSOD, nil, cscaPolicy)
			if evErr != nil {
				writeError(w, http.StatusUnprocessableEntity, "INVALID_SOD_EVIDENCE", evErr.Error())
				return
			}
			evInput = &store.EvidenceInput{
				SODEvidenceJSON:           string(rawSOD),
				SODVerificationRecordJSON: evRecJSON,
				SODSignatureValid:         evRes.SODSignatureValid,
				CSCAOutcome:               evRes.CSCAOutcome,
				AAStatus:                  evRes.AAStatus,
				AssuranceLevel:            evRes.AssuranceLevel,
				DeviceKeyAttestation:      evRes.DeviceKeyAttestation,
				EvidenceVerifiedAt:        g.nowFn().UTC().Format(time.RFC3339),
			}
		}
		user, sessionToken, err := g.store.RegisterWithEvidence(
			decrypted.Passport,
			sess.TargetUser,
			sess.InviteToken,
			g.cfg.AllowOpenRegistration,
			g.cfg.AllowExpiredPassports,
			sessionTTL,
			evInput,
		)
		if err != nil {
			writeDomainOr500(w, err)
			return
		}
		sshUser := sess.TargetUser
		if sshUser == "" && len(user.SSHUsernames) > 0 {
			sshUser = user.SSHUsernames[0]
		}
		g.logInfo("EPASSH_AUTH", "passport_registered", "epass_uuid", user.UUID, "ssh_user", sshUser, "has_sod_evidence", evInput != nil)
		writeJSON(w, http.StatusCreated, map[string]any{
			"success":       true,
			"status":        "ok",
			"action":        "register",
			"message":       "Passport registered successfully.",
			"epass_uuid":    user.UUID,
			"ssh_username":  sshUser,
			"session_token": sessionToken,
		})

	case "update":
		user, err := g.store.UpdatePassport(decrypted.Passport, sess.ExpectedEpassUUID, sess.TargetUser, g.cfg.AllowExpiredPassports)
		if err != nil {
			writeDomainOr500(w, err)
			return
		}
		g.logInfo("EPASSH_AUTH", "passport_updated", "epass_uuid", user.UUID)
		writeJSON(w, http.StatusOK, map[string]any{
			"success":          true,
			"status":           "ok",
			"action":           "update",
			"message":          "Passport updated successfully. Active sessions revoked; log in again with your new passport.",
			"epass_uuid":       user.UUID,
			"requires_relogin": true,
		})

	case "verify_passport":
		if err := g.store.VerifyAndDeleteAccount(decrypted.Passport, sess.ExpectedEpassUUID); err != nil {
			writeDomainOr500(w, err)
			return
		}
		g.logInfo("EPASSH_AUTH", "account_deleted", "epass_uuid", sess.ExpectedEpassUUID)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"status":  "ok",
			"action":  "delete_account",
			"message": "Account deleted successfully.",
		})

	default:
		writeError(w, http.StatusBadRequest, "UNSUPPORTED_MODE", "Unsupported mode.")
	}
}

func (g *Gateway) handleMe(w http.ResponseWriter, r *http.Request) {
	sessRec, err := g.store.ValidateSessionToken(bearerToken(r))
	if err != nil {
		writeDomainOr500(w, err)
		return
	}
	user, err := g.store.GetUserByUUID(sessRec.EpassUUID)
	if err != nil {
		writeDomainOr500(w, err)
		return
	}
	// Never return sensitive passport PII (name, nationality, DOB, etc.) back to the terminal.
	writeJSON(w, http.StatusOK, map[string]any{
		"success":      true,
		"epass_uuid":   user.UUID,
		"ssh_username": sessRec.SSHUsername,
		"ssh_users":    user.SSHUsernames,
		"expires_at":   sessRec.ExpiresAt,
	})
}

func (g *Gateway) handlePAMTokenHandoff(w http.ResponseWriter, r *http.Request, body map[string]any) {
	tok := bearerToken(r)
	if tok == "" {
		writeError(w, http.StatusUnauthorized, "TOKEN_MISSING", "Missing bearer token.")
		return
	}
	sessRec, err := g.store.ValidateSessionToken(tok)
	if err != nil {
		writeDomainOr500(w, err)
		return
	}

	pamChallengeID := strings.TrimSpace(strField(body, "pam_challenge_id"))
	if pamChallengeID == "" || g.pamMgr == nil {
		writeError(w, http.StatusUnprocessableEntity, "PAM_CHALLENGE_REQUIRED", "pam_challenge_id is required.")
		return
	}

	reqUser := strings.TrimSpace(strField(body, "ssh_username"))
	if reqUser == "" {
		reqUser = strings.TrimSpace(strField(body, "target_user"))
	}
	if reqUser != "" && sessRec.SSHUsername != reqUser {
		writeError(w, http.StatusForbidden, "SSH_USER_MISMATCH", "Session token is not authorized for the requested SSH username.")
		return
	}

	sshUser := strings.TrimSpace(sessRec.SSHUsername)
	if sshUser == "" {
		writeError(w, http.StatusUnprocessableEntity, "SSH_USER_REQUIRED", "ssh_username is required.")
		return
	}

	bindID := "token:" + pamChallengeID
	if err := g.pamMgr.BindSession(pamChallengeID, sshUser, bindID); err != nil {
		writeError(w, http.StatusForbidden, "PAM_CHALLENGE_INVALID", err.Error())
		return
	}
	handoffToken, err := g.pamMgr.IssueHandoff(pamChallengeID, bindID, sshUser)
	if err != nil {
		writeError(w, http.StatusForbidden, "PAM_HANDOFF_FAILED", err.Error())
		return
	}

	g.logInfo("EPASSH_AUTH", "pam_token_handoff_issued", "epass_uuid", sessRec.EpassUUID, "ssh_user", sshUser)
	writeJSON(w, http.StatusOK, map[string]any{
		"success":       true,
		"status":        "ok",
		"action":        "pam_token_handoff",
		"epass_uuid":    sessRec.EpassUUID,
		"ssh_username":  sshUser,
		"handoff_token": handoffToken,
	})
}

func (g *Gateway) handleLogout(w http.ResponseWriter, r *http.Request) {
	tok := bearerToken(r)
	if tok == "" {
		writeError(w, http.StatusBadRequest, "TOKEN_MISSING", "No bearer token provided.")
		return
	}
	if err := g.store.RevokeSessionToken(tok); err != nil {
		writeError(w, http.StatusInternalServerError, "LOGOUT_FAILED", "Failed to revoke session token.")
		return
	}
	g.logInfo("EPASSH_AUTH", "session_logged_out")
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"message": "Logged out successfully.",
	})
}

func (g *Gateway) pruneSessionsLocked(now time.Time) {
	for id, s := range g.sessions {
		if now.After(s.ExpiresAt) {
			delete(g.sessions, id)
		}
	}
}

func mapModeToPurpose(mode string) string {
	switch mode {
	case "register":
		return "passport_register"
	case "update":
		return "passport_update"
	case "verify_passport":
		return "epass_verify_passport"
	default:
		return "passport_login"
	}
}

func (g *Gateway) assertSessionIPMatches(w http.ResponseWriter, r *http.Request, sess *qrSession, endpoint, actor string) bool {
	actualIP := resolveClientIP(r, g.cfg.TrustedProxies)
	if ipMatches(sess.ClientIP, actualIP) {
		return true
	}
	if actor == "phone" && g.cfg.AllowCrossNetworkPhone {
		g.logInfo("EPASSH_SECURITY", endpoint+"_cross_network_allowed",
			"session_id", sess.SessionID,
			"actor", actor,
			"expected_ip", sess.ClientIP,
			"actual_ip", actualIP,
		)
		return true
	}

	g.logInfo("EPASSH_SECURITY", endpoint+"_ip_mismatch",
		"session_id", sess.SessionID,
		"actor", actor,
		"expected_ip", sess.ClientIP,
		"actual_ip", actualIP,
	)

	if actor == "client" {
		writeError(w, http.StatusForbidden, "CLIENT_IP_MISMATCH", "Your network IP address changed during verification. Run epassh again.")
	} else {
		writeError(w, http.StatusForbidden, "IP_MISMATCH", "Same-network security check failed: your phone and terminal must be on the same network/IP address.")
	}
	return false
}

func verifySecret(expected, provided string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func requestBaseURL(r *http.Request) string {
	scheme := "https"
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		scheme = strings.Split(proto, ",")[0]
	} else if r.TLS == nil && (strings.HasPrefix(r.Host, "127.0.0.1") || strings.HasPrefix(r.Host, "localhost")) {
		scheme = "http"
	}
	return scheme + "://" + r.Host
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	default:
		return ""
	}
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func randomTokenHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeDomainOr500(w http.ResponseWriter, err error) {
	var domErr *store.DomainError
	if errors.As(err, &domErr) {
		writeError(w, domErr.Status, domErr.Code, domErr.Message)
		return
	}
	writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"success": false,
		"status":  "error",
		"code":    code,
		"message": msg,
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func verifyIntegrityConfigBundle(bundle map[string]any, pubKeyB64 string) error {
	trimmedPub := strings.TrimSpace(pubKeyB64)
	if trimmedPub == "" {
		return nil // Public key not configured; skip Ed25519 verification
	}
	pubRaw, err := base64.StdEncoding.DecodeString(trimmedPub)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return errors.New("configured attestation_signing_public_b64 is invalid")
	}

	verHash := strings.TrimSpace(strField(bundle, "version_hash"))
	projNum := strings.TrimSpace(strField(bundle, "cloud_project_number"))
	rawSA := strField(bundle, "service_account_json")
	sigB64 := strings.TrimSpace(strField(bundle, "signature"))
	sigRaw, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigRaw) != ed25519.SignatureSize {
		return errors.New("config_bundle signature is malformed")
	}

	candidates := []string{
		rawSA,
		strings.TrimSpace(rawSA),
		strings.ReplaceAll(rawSA, "\r\n", "\n"),
		strings.TrimSpace(strings.ReplaceAll(rawSA, "\r\n", "\n")),
	}
	for _, cand := range candidates {
		saDigest := sha256.Sum256([]byte(cand))
		msg := strings.Join([]string{
			"epass-integrity-config-v1",
			verHash,
			projNum,
			hex.EncodeToString(saDigest[:]),
		}, "|")
		if ed25519.Verify(ed25519.PublicKey(pubRaw), []byte(msg), sigRaw) {
			return nil
		}
	}
	return errors.New("integrity config signature verification failed")
}
