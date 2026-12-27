package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ghazali/epassh/internal/config"
	"github.com/ghazali/epassh/internal/crypto"
	"github.com/ghazali/epassh/internal/pamipc"
	"github.com/ghazali/epassh/internal/passport"
	"github.com/ghazali/epassh/internal/store"
)

func setupTestGateway(t *testing.T, antiQCP bool) (*Gateway, *httptest.Server, *store.Store, *pamipc.Manager) {
	t.Helper()
	lookupKey := make([]byte, 32)
	masterKey := make([]byte, 32)
	salt := make([]byte, 32)
	_, _ = rand.Read(lookupKey)
	_, _ = rand.Read(masterKey)
	_, _ = rand.Read(salt)

	cfg := config.DefaultServerConfig()
	cfg.AntiQCP = antiQCP
	cfg.AllowOpenRegistration = true
	cfg.PassportLookupKey = "base64:" + base64.StdEncoding.EncodeToString(lookupKey)
	cfg.FieldEncryptionKey = base64.StdEncoding.EncodeToString(masterKey)
	cfg.FieldEncryptionSalt = base64.StdEncoding.EncodeToString(salt)
	cfg.SDKAPIKeyHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.SDKPlatform = "android"
	cfg.SDKPackageName = "com.example.epass"
	cfg.SDKCertHash = "AA:BB:CC:DD"
	cfg.Normalize()

	idSvc, err := passport.NewIdentityService(cfg.PassportLookupKey)
	if err != nil {
		t.Fatal(err)
	}
	fe, err := crypto.NewFieldEncryptor(cfg.FieldEncryptionKey, cfg.FieldEncryptionSalt)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(":memory:", idSvc, fe)
	if err != nil {
		t.Fatal(err)
	}
	pamMgr := pamipc.NewManager("", 180*time.Second, 30*time.Second)
	gw := NewGateway(cfg, st, pamMgr)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(func() {
		srv.Close()
		_ = st.Close()
	})
	return gw, srv, st, pamMgr
}

func postJSON(t *testing.T, url, bearer string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func runSimulatedPhoneFlow(
	t *testing.T,
	gatewayURL string,
	mode string,
	bearer string,
	targetUser string,
	pamChallengeID string,
	antiQCP bool,
	rawPassport map[string]any,
	tamperPhoneMode string,
) map[string]any {
	t.Helper()

	initReq := map[string]any{
		"intent":      "init",
		"mode":        mode,
		"target_user": targetUser,
	}
	if pamChallengeID != "" {
		initReq["pam_challenge_id"] = pamChallengeID
	}
	code, initResp := postJSON(t, gatewayURL, bearer, initReq)
	if code != http.StatusOK || initResp["success"] != true {
		t.Fatalf("init failed status=%d resp=%#v", code, initResp)
	}

	sessionID := initResp["session_id"].(string)
	clientSecret := initResp["client_secret"].(string)
	qr1 := initResp["qr1"].(map[string]any)
	serverPub := qr1["server_public"].(string)
	apiURL := qr1["api_url"].(string)

	// 1. Phone scans QR1 -> generates bound phone keypair -> POSTs phone_public.
	phoneKeys, err := crypto.GenerateSessionKeyPair(antiQCP)
	if err != nil {
		t.Fatal(err)
	}
	sendMode := mode
	if tamperPhoneMode != "" {
		sendMode = tamperPhoneMode
	}
	code, pkResp := postJSON(t, apiURL, "", map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   sessionID,
		"phone_public": phoneKeys.PublicKeyB64,
		"mode":         sendMode,
	})
	if code != http.StatusOK || pkResp["success"] != true {
		t.Fatalf("receive_phone_key failed status=%d resp=%#v", code, pkResp)
	}

	// Verify unauthorized caller without client_secret cannot hijack check_status!
	code, _ = postJSON(t, gatewayURL, "", map[string]any{
		"intent":        "check_status",
		"session_id":    sessionID,
		"client_secret": "attacker-secret",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong client_secret on check_status, got %d", code)
	}

	// 2. Terminal polls check_status -> receives QR2.
	code, stResp := postJSON(t, gatewayURL, "", map[string]any{
		"intent":        "check_status",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusOK || stResp["status"] != "phone_public_ready" {
		t.Fatalf("check_status failed status=%d resp=%#v", code, stResp)
	}
	qr2 := stResp["qr2"].(map[string]any)

	if qr2["qr2_transport"] != "remote_fetch_v1" {
		t.Fatalf("expected compact remote_fetch_v1 QR2 for all modes, got %#v", qr2)
	}
	qr2Bytes, _ := json.Marshal(qr2)
	if len(qr2Bytes) > 360 {
		t.Fatalf("expected compact QR2 payload (<= 360 bytes) to match QR1 size, got %d bytes", len(qr2Bytes))
	}
	code, fetchResp := postJSON(t, qr2["fetch_url"].(string), "", map[string]any{
		"intent":     "fetch_qr2",
		"session_id": sessionID,
		"qr2_token":  qr2["qr2_token"],
	})
	if code != http.StatusOK || fetchResp["success"] != true {
		t.Fatalf("fetch_qr2 failed status=%d resp=%#v", code, fetchResp)
	}
	qr2 = fetchResp["qr2"].(map[string]any)

	// 3. Phone decrypts QR2 using phoneKeys + salt=sessionID.
	qr2Env := &crypto.EncryptedEnvelope{
		EncryptedPayload: qr2["encrypted_payload"].(string),
		IV:               qr2["iv"].(string),
		BrowserPublic:    qr2["browser_public"].(string),
		Algorithm:        phoneKeys.Algorithm,
	}
	if ct, ok := qr2["mlkem_ciphertext"].(string); ok {
		qr2Env.MlkemCiphertext = ct
	}
	plainQR2, err := crypto.DecryptWithSessionKey(qr2Env, sessionID, phoneKeys)
	if err != nil {
		t.Fatalf("phone failed to decrypt QR2: %v", err)
	}
	var innerQR2 map[string]any
	if err := json.Unmarshal(plainQR2, &innerQR2); err != nil {
		t.Fatal(err)
	}
	if innerQR2["airport_evidence_required"] != false || innerQR2["airport_evidence_version"] != "epass-airport-lds-v1" {
		t.Fatalf("missing required airport evidence policy in QR2: %#v", innerQR2)
	}
	if innerQR2["sdk_api_key_hash"] == "" || innerQR2["server_public"] != serverPub {
		t.Fatalf("invalid QR2 inner payload: %#v", innerQR2)
	}

	// 4. Phone encrypts passport with server_public and POSTs verify_login directly to server.
	passportEnv, err := crypto.EncryptForPublicKey(map[string]any{
		"session_id": sessionID,
		"passport":   rawPassport,
		"mode":       sendMode,
	}, sessionID, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	verifyPayload := map[string]any{
		"intent":               "verify_login",
		"session_id":           sessionID,
		"encrypted":            passportEnv.Encrypted,
		"iv":                   passportEnv.IV,
		"gcmNonce":             passportEnv.GCMNonce,
		"algorithm":            passportEnv.Algorithm,
		"public_key":           passportEnv.PublicKey,
		"ephemeral_public_key": passportEnv.EphemeralPublicKey,
	}
	if passportEnv.MlkemCiphertext != "" {
		verifyPayload["mlkem_ciphertext"] = passportEnv.MlkemCiphertext
	}
	code, vlResp := postJSON(t, apiURL, "", verifyPayload)
	if code != http.StatusOK || vlResp["success"] != true {
		t.Fatalf("verify_login failed status=%d resp=%#v", code, vlResp)
	}

	// 5. Terminal sees encrypted_ready and calls verify_decrypted (WITHOUT ever touching passport!).
	code, stReady := postJSON(t, gatewayURL, "", map[string]any{
		"intent":        "check_status",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusOK || stReady["status"] != "encrypted_ready" {
		t.Fatalf("expected encrypted_ready, got %#v", stReady)
	}

	code, finResp := postJSON(t, gatewayURL, bearer, map[string]any{
		"intent":        "verify_decrypted",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	finResp["_http_status"] = code
	return finResp
}

func TestGatewayFullE2EBothP256AndMLKEM768(t *testing.T) {
	for _, antiQCP := range []bool{false, true} {
		name := "p256"
		if antiQCP {
			name = "mlkem768"
		}
		t.Run(name, func(t *testing.T) {
			gw, srv, _, pamMgr := setupTestGateway(t, antiQCP)
			gatewayURL := srv.URL + gw.cfg.GatewayPath

			pass1 := map[string]any{
				"document_number": "P1234567",
				"birth_date":      "900115",
				"expiry_date":     "2035-12-31",
				"surname":         "GHAZALI",
				"given_names":     "ALI",
				"place_of_birth":  "ORAN",
				"nationality":     "DZA",
				"gender":          "M",
				"image_Hash":      "hash-abc-123",
			}

			// 1. Register passport via QR flow.
			regResp := runSimulatedPhoneFlow(t, gatewayURL, "register", "", "ubuntu", "", antiQCP, pass1, "")
			if regResp["_http_status"] != http.StatusCreated || regResp["success"] != true {
				t.Fatalf("register failed: %#v", regResp)
			}
			sessionTok := regResp["session_token"].(string)

			// 2. Begin PAM challenge -> Login via QR flow -> Verify single-use handoff token.
			ch, err := pamMgr.Begin("ubuntu", "127.0.0.1", "sshd")
			if err != nil {
				t.Fatal(err)
			}
			loginResp := runSimulatedPhoneFlow(t, gatewayURL, "login", "", "ubuntu", ch.ChallengeID, antiQCP, pass1, "register")
			if loginResp["_http_status"] != http.StatusOK || loginResp["success"] != true {
				t.Fatalf("login failed: %#v", loginResp)
			}
			handoff := loginResp["handoff_token"].(string)
			if handoff == "" {
				t.Fatal("expected non-empty handoff_token")
			}

			// PAM consumes handoff token exactly once; replay must fail.
			if err := pamMgr.VerifyAndConsume(ch.ChallengeID, "ubuntu", handoff); err != nil {
				t.Fatalf("VerifyAndConsume: %v", err)
			}
			if err := pamMgr.VerifyAndConsume(ch.ChallengeID, "ubuntu", handoff); err == nil {
				t.Fatal("expected replay of handoff_token to fail")
			}

			sessionTok = loginResp["session_token"].(string)

			// 3. Update passport using active session token; must revoke old token.
			pass2 := map[string]any{
				"document_number": "P8889990",
				"birth_date":      "1990-01-15",
				"expiry_date":     "2041-01-01",
				"surname":         "GHAZALI",
				"given_names":     "ALI",
				"place_of_birth":  "ORAN",
				"image_Hash":      "hash-abc-123",
			}
			updResp := runSimulatedPhoneFlow(t, gatewayURL, "update", sessionTok, "", "", antiQCP, pass2, "")
			if updResp["_http_status"] != http.StatusOK || updResp["requires_relogin"] != true {
				t.Fatalf("update failed: %#v", updResp)
			}

			// Old session token must be rejected on `me`.
			code, _ := postJSON(t, gatewayURL, sessionTok, map[string]any{"intent": "me"})
			if code != http.StatusUnauthorized {
				t.Fatalf("expected 401 after update revoked tokens, got %d", code)
			}

			// 4. Re-login with updated passport, then run deleteAccount (verify_passport).
			ch2, err := pamMgr.Begin("ubuntu", "127.0.0.1", "sshd")
			if err != nil {
				t.Fatal(err)
			}
			loginResp2 := runSimulatedPhoneFlow(t, gatewayURL, "login", "", "ubuntu", ch2.ChallengeID, antiQCP, pass2, "")
			if loginResp2["_http_status"] != http.StatusOK {
				t.Fatalf("re-login failed: %#v", loginResp2)
			}
			newTok := loginResp2["session_token"].(string)

			delResp := runSimulatedPhoneFlow(t, gatewayURL, "verify_passport", newTok, "", "", antiQCP, pass2, "")
			if delResp["_http_status"] != http.StatusOK || delResp["action"] != "delete_account" {
				t.Fatalf("deleteAccount failed: %#v", delResp)
			}

			// Confirm account and token are gone.
			code, _ = postJSON(t, gatewayURL, newTok, map[string]any{"intent": "me"})
			if code != http.StatusUnauthorized {
				t.Fatalf("expected 401 after deleteAccount, got %d", code)
			}
		})
	}
}

func TestGatewayStrictRegistrationLogoutAndDeleteGuard(t *testing.T) {
	gw, srv, _, pamMgr := setupTestGateway(t, false)
	gatewayURL := srv.URL + gw.cfg.GatewayPath

	pass1 := map[string]any{
		"document_number": "P1234567",
		"birth_date":      "900115",
		"expiry_date":     "2035-12-31",
		"surname":         "GHAZALI",
		"given_names":     "ALI",
		"place_of_birth":  "ORAN",
		"nationality":     "DZA",
		"gender":          "M",
		"image_Hash":      "hash-abc-123",
	}

	// 1. Register succeeds once for ubuntu.
	regResp := runSimulatedPhoneFlow(t, gatewayURL, "register", "", "ubuntu", "", false, pass1, "")
	if regResp["_http_status"] != http.StatusCreated {
		t.Fatalf("initial register failed: %#v", regResp)
	}

	// Second registration with same passport or same ssh_user is rejected (1:1 rule).
	dupResp := runSimulatedPhoneFlow(t, gatewayURL, "register", "", "deploy", "", false, pass1, "")
	if dupResp["_http_status"] != http.StatusConflict || dupResp["code"] != "PASSPORT_ALREADY_REGISTERED" {
		t.Fatalf("expected 409 PASSPORT_ALREADY_REGISTERED, got %#v", dupResp)
	}

	// 2. deleteAccount requires active logged-in session; fails when logged out or missing token.
	code, delUnauth := postJSON(t, gatewayURL, "", map[string]any{"intent": "init", "mode": "verify_passport"})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated verify_passport init, got %d (%#v)", code, delUnauth)
	}

	// Login -> verify session -> Logout -> confirm `me` and `verify_passport` fail.
	ch, err := pamMgr.Begin("ubuntu", "127.0.0.1", "sshd")
	if err != nil {
		t.Fatal(err)
	}
	loginResp := runSimulatedPhoneFlow(t, gatewayURL, "login", "", "ubuntu", ch.ChallengeID, false, pass1, "")
	tok := loginResp["session_token"].(string)
	if tok == "" {
		t.Fatal("expected session_token on login")
	}

	code, logoutResp := postJSON(t, gatewayURL, tok, map[string]any{"intent": "logout"})
	if code != http.StatusOK || logoutResp["success"] != true {
		t.Fatalf("logout failed: %d %#v", code, logoutResp)
	}
	code, _ = postJSON(t, gatewayURL, tok, map[string]any{"intent": "me"})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on `me` after logout, got %d", code)
	}
	code, _ = postJSON(t, gatewayURL, tok, map[string]any{"intent": "init", "mode": "verify_passport"})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on verify_passport after logout, got %d", code)
	}

	// 3. Target-user update without token (menu choice 3) rejects wrong user, allows owning user.
	passRenewed := map[string]any{
		"document_number": "P7776665",
		"birth_date":      "900115",
		"expiry_date":     "2040-12-31",
		"surname":         "GHAZALI",
		"given_names":     "ALI",
		"place_of_birth":  "ORAN",
		"image_Hash":      "hash-abc-123",
	}
	badUpd := runSimulatedPhoneFlow(t, gatewayURL, "update", "", "root", "", false, passRenewed, "")
	if badUpd["_http_status"] != http.StatusForbidden || badUpd["code"] != "PASSPORT_UPDATE_UNAUTHORIZED" {
		t.Fatalf("expected 403 PASSPORT_UPDATE_UNAUTHORIZED for unowned user, got %#v", badUpd)
	}
	goodUpd := runSimulatedPhoneFlow(t, gatewayURL, "update", "", "ubuntu", "", false, passRenewed, "")
	if goodUpd["_http_status"] != http.StatusOK {
		t.Fatalf("expected 200 update for owning user without token, got %#v", goodUpd)
	}
}

func TestGatewayMeRedactsPIIAndPAMTokenHandoff(t *testing.T) {
	gw, srv, _, pamMgr := setupTestGateway(t, false)
	gatewayURL := srv.URL + gw.cfg.GatewayPath

	pass := map[string]any{
		"document_number": "P9988776",
		"birth_date":      "900115",
		"expiry_date":     "2035-12-31",
		"surname":         "GHAZALI",
		"given_names":     "HICHAM",
		"place_of_birth":  "ORAN",
		"nationality":     "DZA",
		"gender":          "M",
		"image_Hash":      "hash-ci-1",
	}

	// Register and obtain a CI session token.
	regResp := runSimulatedPhoneFlow(t, gatewayURL, "register", "", "deploy", "", false, pass, "")
	if regResp["_http_status"] != http.StatusCreated {
		t.Fatalf("register failed: %#v", regResp)
	}
	ciToken, _ := regResp["session_token"].(string)
	if ciToken == "" {
		t.Fatal("expected session_token on register")
	}

	// 1. `me` must never leak passport PII back to the terminal.
	code, meResp := postJSON(t, gatewayURL, ciToken, map[string]any{"intent": "me"})
	if code != http.StatusOK {
		t.Fatalf("me failed: %d %#v", code, meResp)
	}
	for _, forbidden := range []string{"full_name", "nationality", "surname", "given_names", "birth_date"} {
		if _, exists := meResp[forbidden]; exists {
			t.Fatalf("expected `me` response to omit passport PII field %q, got %#v", forbidden, meResp)
		}
	}

	// 2. Valid CI token unlocks a fresh PAM challenge via pam_token_handoff with no QR scan.
	ch1, err := pamMgr.Begin("deploy", "10.0.0.1", "sshd")
	if err != nil {
		t.Fatal(err)
	}
	code, handoffResp := postJSON(t, gatewayURL, ciToken, map[string]any{
		"intent":           "pam_token_handoff",
		"pam_challenge_id": ch1.ChallengeID,
		"ssh_username":     "deploy",
	})
	if code != http.StatusOK || handoffResp["success"] != true {
		t.Fatalf("pam_token_handoff failed: %d %#v", code, handoffResp)
	}
	ht, _ := handoffResp["handoff_token"].(string)
	if ht == "" {
		t.Fatalf("expected non-empty handoff_token, got %#v", handoffResp)
	}
	if err := pamMgr.VerifyAndConsume(ch1.ChallengeID, "deploy", ht); err != nil {
		t.Fatalf("VerifyAndConsume failed for token-issued handoff: %v", err)
	}

	// 3. Mismatched SSH username must be rejected (403).
	chWrong, err := pamMgr.Begin("root", "10.0.0.1", "sshd")
	if err != nil {
		t.Fatal(err)
	}
	code, wrongResp := postJSON(t, gatewayURL, ciToken, map[string]any{
		"intent":           "pam_token_handoff",
		"pam_challenge_id": chWrong.ChallengeID,
		"ssh_username":     "root",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched ssh_username, got %d (%#v)", code, wrongResp)
	}

	// 4. After logout, the CI token must no longer unlock PAM challenges.
	code, _ = postJSON(t, gatewayURL, ciToken, map[string]any{"intent": "logout"})
	if code != http.StatusOK {
		t.Fatalf("logout failed: %d", code)
	}
	ch2, err := pamMgr.Begin("deploy", "10.0.0.1", "sshd")
	if err != nil {
		t.Fatal(err)
	}
	code, revResp := postJSON(t, gatewayURL, ciToken, map[string]any{
		"intent":           "pam_token_handoff",
		"pam_challenge_id": ch2.ChallengeID,
		"ssh_username":     "deploy",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d (%#v)", code, revResp)
	}
}

func postHandlerJSON(t *testing.T, handler http.Handler, path, remoteAddr string, headers map[string]string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return rec.Code, out
}

func TestGatewayEnforcesClientIPMatch(t *testing.T) {
	gw, _, _, _ := setupTestGateway(t, false)
	handler := gw.Handler()
	path := gw.cfg.GatewayPath
	cfHeaders := map[string]string{"CF-Connecting-IP": "198.51.100.20"}

	// 1. Terminal initializes behind loopback Cloudflare tunnel -> binds 198.51.100.20.
	code, initResp := postHandlerJSON(t, handler, path, "127.0.0.1:41000", cfHeaders, map[string]any{
		"intent":      "init",
		"mode":        "register",
		"target_user": "alice",
	})
	if code != http.StatusOK || initResp["success"] != true {
		t.Fatalf("init failed: %d %#v", code, initResp)
	}
	sessionID := initResp["session_id"].(string)
	clientSecret := initResp["client_secret"].(string)
	serverPub := initResp["server_public"].(string)

	phoneKeys, err := crypto.GenerateSessionKeyPair(false)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Direct external peer spoofing CF-Connecting-IP is ignored and blocked on receive_phone_key.
	code, spoofResp := postHandlerJSON(t, handler, path, "198.51.100.99:42000", cfHeaders, map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   sessionID,
		"phone_public": phoneKeys.PublicKeyB64,
	})
	if code != http.StatusForbidden || spoofResp["code"] != "IP_MISMATCH" {
		t.Fatalf("expected 403 IP_MISMATCH for spoofed header on receive_phone_key, got %d %#v", code, spoofResp)
	}

	// 3. Phone on matching real IP via loopback proxy succeeds on receive_phone_key.
	code, pkResp := postHandlerJSON(t, handler, path, "127.0.0.1:41001", cfHeaders, map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   sessionID,
		"phone_public": phoneKeys.PublicKeyB64,
	})
	if code != http.StatusOK || pkResp["success"] != true {
		t.Fatalf("receive_phone_key on matching IP failed: %d %#v", code, pkResp)
	}

	// 4. check_status rejects mismatched client IP and allows matching IP.
	code, stMismatch := postHandlerJSON(t, handler, path, "203.0.113.40:43000", nil, map[string]any{
		"intent":        "check_status",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusForbidden || stMismatch["code"] != "CLIENT_IP_MISMATCH" {
		t.Fatalf("expected 403 CLIENT_IP_MISMATCH on check_status, got %d %#v", code, stMismatch)
	}
	code, stOK := postHandlerJSON(t, handler, path, "127.0.0.1:41002", cfHeaders, map[string]any{
		"intent":        "check_status",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusOK || stOK["status"] != "phone_public_ready" {
		t.Fatalf("check_status on matching IP failed: %d %#v", code, stOK)
	}
	qr2Token := stOK["qr2"].(map[string]any)["qr2_token"].(string)

	// 5. fetch_qr2 rejects mismatched IP and allows matching IP.
	code, qr2Mismatch := postHandlerJSON(t, handler, path, "203.0.113.55:44000", nil, map[string]any{
		"intent":     "fetch_qr2",
		"session_id": sessionID,
		"qr2_token":  qr2Token,
	})
	if code != http.StatusForbidden || qr2Mismatch["code"] != "IP_MISMATCH" {
		t.Fatalf("expected 403 IP_MISMATCH on fetch_qr2, got %d %#v", code, qr2Mismatch)
	}
	code, qr2OK := postHandlerJSON(t, handler, path, "127.0.0.1:41003", cfHeaders, map[string]any{
		"intent":     "fetch_qr2",
		"session_id": sessionID,
		"qr2_token":  qr2Token,
	})
	if code != http.StatusOK || qr2OK["success"] != true {
		t.Fatalf("fetch_qr2 on matching IP failed: %d %#v", code, qr2OK)
	}

	// 6. verify_login rejects mismatched IP and allows matching IP.
	passportEnv, err := crypto.EncryptForPublicKey(map[string]any{
		"session_id": sessionID,
		"mode":       "register",
		"passport": map[string]any{
			"document_number": "P4455667",
			"birth_date":      "920304",
			"expiry_date":     "2036-03-04",
			"surname":         "IPTEST",
			"given_names":     "ALICE",
			"place_of_birth":  "ORAN",
			"image_Hash":      "hash-ip-test-1",
		},
	}, sessionID, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	verifyBody := map[string]any{
		"intent":               "verify_login",
		"session_id":           sessionID,
		"encrypted":            passportEnv.Encrypted,
		"iv":                   passportEnv.IV,
		"gcmNonce":             passportEnv.GCMNonce,
		"algorithm":            passportEnv.Algorithm,
		"public_key":           passportEnv.PublicKey,
		"ephemeral_public_key": passportEnv.EphemeralPublicKey,
	}
	code, vlMismatch := postHandlerJSON(t, handler, path, "203.0.113.55:44001", nil, verifyBody)
	if code != http.StatusForbidden || vlMismatch["code"] != "IP_MISMATCH" {
		t.Fatalf("expected 403 IP_MISMATCH on verify_login, got %d %#v", code, vlMismatch)
	}
	code, vlOK := postHandlerJSON(t, handler, path, "127.0.0.1:41004", cfHeaders, verifyBody)
	if code != http.StatusOK || vlOK["success"] != true {
		t.Fatalf("verify_login on matching IP failed: %d %#v", code, vlOK)
	}

	// 7. verify_decrypted rejects mismatched client IP WITHOUT consuming the valid session, then succeeds on matching IP.
	code, decMismatch := postHandlerJSON(t, handler, path, "203.0.113.40:43001", nil, map[string]any{
		"intent":        "verify_decrypted",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusForbidden || decMismatch["code"] != "CLIENT_IP_MISMATCH" {
		t.Fatalf("expected 403 CLIENT_IP_MISMATCH on verify_decrypted, got %d %#v", code, decMismatch)
	}
	code, decOK := postHandlerJSON(t, handler, path, "127.0.0.1:41005", cfHeaders, map[string]any{
		"intent":        "verify_decrypted",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusCreated || decOK["success"] != true || decOK["ssh_username"] != "alice" {
		t.Fatalf("verify_decrypted on matching IP failed after mismatch probe: %d %#v", code, decOK)
	}

	// 8. IPv6 /64 prefix matching allows different SLAAC suffixes on same router and rejects different /64.
	code, initV6 := postHandlerJSON(t, handler, path, "[2001:db8:abcd:12::10]:45000", nil, map[string]any{
		"intent":      "init",
		"mode":        "register",
		"target_user": "bobv6",
	})
	if code != http.StatusOK {
		t.Fatalf("IPv6 init failed: %d %#v", code, initV6)
	}
	v6SessionID := initV6["session_id"].(string)

	code, v6DiffPrefix := postHandlerJSON(t, handler, path, "[2001:db8:abcd:99::10]:45001", nil, map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   v6SessionID,
		"phone_public": phoneKeys.PublicKeyB64,
	})
	if code != http.StatusForbidden || v6DiffPrefix["code"] != "IP_MISMATCH" {
		t.Fatalf("expected 403 IP_MISMATCH for different IPv6 /64, got %d %#v", code, v6DiffPrefix)
	}

	code, v6SamePrefix := postHandlerJSON(t, handler, path, "[2001:db8:abcd:12::99]:45002", nil, map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   v6SessionID,
		"phone_public": phoneKeys.PublicKeyB64,
	})
	if code != http.StatusOK || v6SamePrefix["success"] != true {
		t.Fatalf("expected 200 for same IPv6 /64 prefix, got %d %#v", code, v6SamePrefix)
	}
}

func TestGatewayAllowCrossNetworkPhoneOptIn(t *testing.T) {
	gw, _, _, _ := setupTestGateway(t, false)
	gw.cfg.AllowCrossNetworkPhone = true
	handler := gw.Handler()
	path := gw.cfg.GatewayPath

	code, initResp := postHandlerJSON(t, handler, path, "13.83.235.216:50000", nil, map[string]any{
		"intent":      "init",
		"mode":        "register",
		"target_user": "codespace",
	})
	if code != http.StatusOK {
		t.Fatalf("init failed: %d %#v", code, initResp)
	}
	sessionID := initResp["session_id"].(string)
	clientSecret := initResp["client_secret"].(string)

	phoneKeys, err := crypto.GenerateSessionKeyPair(false)
	if err != nil {
		t.Fatal(err)
	}

	// Phone on different NAT IP is allowed when AllowCrossNetworkPhone=true.
	code, phoneResp := postHandlerJSON(t, handler, path, "41.96.45.111:51000", nil, map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   sessionID,
		"phone_public": phoneKeys.PublicKeyB64,
	})
	if code != http.StatusOK || phoneResp["success"] != true {
		t.Fatalf("expected 200 for cross-network phone with opt-in enabled, got %d %#v", code, phoneResp)
	}

	// Terminal/client polling from a different IP must STILL be rejected.
	code, clientMismatch := postHandlerJSON(t, handler, path, "203.0.113.99:52000", nil, map[string]any{
		"intent":        "check_status",
		"session_id":    sessionID,
		"client_secret": clientSecret,
	})
	if code != http.StatusForbidden || clientMismatch["code"] != "CLIENT_IP_MISMATCH" {
		t.Fatalf("expected 403 CLIENT_IP_MISMATCH even when AllowCrossNetworkPhone=true, got %d %#v", code, clientMismatch)
	}
}
