package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ghazali/epassh/internal/crypto"
)

// simphone simulates EPASS_AUTHENTICATOR scanning QR1 and QR2 from a --qr-dump JSONL file
// and executing the exact out-of-band HTTP + HybridCrypto protocol against epasshd.
func main() {
	qrDump := flag.String("qr-dump", "", "Path to QR JSONL file produced by epassh --qr-dump")
	passportPath := flag.String("passport", "", "Optional passport JSON file")
	docNum := flag.String("doc", "P1234567", "Document number")
	expiry := flag.String("expiry", "2035-12-31", "Expiry date")
	insecure := flag.Bool("insecure", true, "Skip TLS verification in local dev tests")
	flag.Parse()

	if *qrDump == "" {
		log.Fatal("--qr-dump is required")
	}

	passportData := map[string]any{
		"document_number": *docNum,
		"birth_date":      "900115",
		"expiry_date":     *expiry,
		"surname":         "GHAZALI",
		"given_names":     "ALI",
		"place_of_birth":  "ORAN",
		"nationality":     "DZA",
		"gender":          "M",
		"image_Hash":      "3491e4b93c7491fc09f460e2a9f0c4e42921a1e9a15d6ea6e86a18c3f53f904a",
	}
	if *passportPath != "" {
		raw, err := os.ReadFile(*passportPath)
		if err != nil {
			log.Fatal(err)
		}
		if err := json.Unmarshal(raw, &passportData); err != nil {
			log.Fatal(err)
		}
	}

	hc := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure}, //nolint:gosec
		},
	}

	// Wait for QR1 line
	qr1 := waitForQRLine(*qrDump, 0, 30*time.Second)
	sessionID := qr1["session_id"].(string)
	apiURL := qr1["api_url"].(string)
	serverPub := qr1["server_public"].(string)
	antiQCP, _ := qr1["anti_qcp"].(bool)
	mode, _ := qr1["mode"].(string)

	phoneKeys, err := crypto.GenerateSessionKeyPair(antiQCP)
	if err != nil {
		log.Fatal(err)
	}

	postJSON(hc, apiURL, map[string]any{
		"intent":       "receive_phone_key",
		"session_id":   sessionID,
		"phone_public": phoneKeys.PublicKeyB64,
		"mode":         mode,
	})

	// Wait for QR2 line
	qr2 := waitForQRLine(*qrDump, 1, 30*time.Second)
	if trans, _ := qr2["qr2_transport"].(string); trans == "remote_fetch_v1" {
		fetchResp := postJSON(hc, qr2["fetch_url"].(string), map[string]any{
			"intent":     "fetch_qr2",
			"session_id": sessionID,
			"qr2_token":  qr2["qr2_token"],
		})
		qr2 = fetchResp["qr2"].(map[string]any)
	}

	env := &crypto.EncryptedEnvelope{
		EncryptedPayload: qr2["encrypted_payload"].(string),
		IV:               qr2["iv"].(string),
		BrowserPublic:    qr2["browser_public"].(string),
		Algorithm:        phoneKeys.Algorithm,
	}
	if ct, ok := qr2["mlkem_ciphertext"].(string); ok {
		env.MlkemCiphertext = ct
	}
	plainQR2, err := crypto.DecryptWithSessionKey(env, sessionID, phoneKeys)
	if err != nil {
		log.Fatalf("decrypt QR2 failed: %v", err)
	}
	var inner map[string]any
	if err := json.Unmarshal(plainQR2, &inner); err != nil {
		log.Fatal(err)
	}
	if inner["server_public"] != serverPub {
		log.Fatal("QR2 server_public mismatch")
	}

	passEnv, err := crypto.EncryptForPublicKey(map[string]any{
		"session_id": sessionID,
		"passport":   passportData,
		"mode":       mode,
	}, sessionID, serverPub)
	if err != nil {
		log.Fatal(err)
	}

	verifyBody := map[string]any{
		"intent":               "verify_login",
		"session_id":           sessionID,
		"encrypted":            passEnv.Encrypted,
		"iv":                   passEnv.IV,
		"gcmNonce":             passEnv.GCMNonce,
		"algorithm":            passEnv.Algorithm,
		"public_key":           passEnv.PublicKey,
		"ephemeral_public_key": passEnv.EphemeralPublicKey,
	}
	if passEnv.MlkemCiphertext != "" {
		verifyBody["mlkem_ciphertext"] = passEnv.MlkemCiphertext
	}
	postJSON(hc, apiURL, verifyBody)
	fmt.Printf("[simphone] Approved %s for session %s\n", mode, sessionID)
}

func waitForQRLine(path string, index int, timeout time.Duration) map[string]any {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f, err := os.Open(path)
		if err == nil {
			sc := bufio.NewScanner(f)
			var lines []string
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line != "" {
					lines = append(lines, line)
				}
			}
			_ = f.Close()
			if len(lines) > index {
				var out map[string]any
				if err := json.Unmarshal([]byte(lines[index]), &out); err != nil {
					log.Fatalf("parse QR line %d: %v", index, err)
				}
				return out
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	log.Fatalf("timed out waiting for QR line %d in %s", index, path)
	return nil
}

func postJSON(hc *http.Client, url string, payload any) map[string]any {
	raw, err := json.Marshal(payload)
	if err != nil {
		log.Fatal(err)
	}
	resp, err := hc.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		log.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		log.Fatalf("decode %s: %v", url, err)
	}
	if resp.StatusCode >= 300 || out["success"] != true {
		log.Fatalf("POST %s failed (%d): %#v", url, resp.StatusCode, out)
	}
	return out
}
