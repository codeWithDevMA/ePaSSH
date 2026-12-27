package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestHybridCryptoP256RoundTrip(t *testing.T) {
	serverKeys, err := GenerateSessionKeyPair(false)
	if err != nil {
		t.Fatalf("GenerateSessionKeyPair(p256): %v", err)
	}
	if serverKeys.Algorithm != AlgoP256 {
		t.Fatalf("expected p256 algorithm, got %s", serverKeys.Algorithm)
	}

	rawPub, err := base64.StdEncoding.DecodeString(serverKeys.PublicKeyB64)
	if err != nil {
		t.Fatalf("decode server pub: %v", err)
	}
	if len(rawPub) != 91 {
		t.Fatalf("expected 91-byte SPKI DER for P-256, got %d", len(rawPub))
	}

	payload := map[string]any{
		"session_id": "sess-p256-1",
		"passport": map[string]any{
			"document_number": "P1234567",
			"surname":         "DOE",
		},
		"mode": "login",
	}

	env, err := EncryptForPublicKey(payload, "sess-p256-1", serverKeys.PublicKeyB64)
	if err != nil {
		t.Fatalf("EncryptForPublicKey: %v", err)
	}
	if env.Algorithm != AlgoP256 {
		t.Fatalf("expected envelope algorithm p256, got %s", env.Algorithm)
	}

	plain, err := DecryptWithSessionKey(env, "sess-p256-1", serverKeys)
	if err != nil {
		t.Fatalf("DecryptWithSessionKey: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("unmarshal decrypted: %v", err)
	}
	if decoded["session_id"] != "sess-p256-1" || decoded["mode"] != "login" {
		t.Fatalf("unexpected decoded payload: %#v", decoded)
	}

	// Wrong salt must fail GCM authentication.
	if _, err := DecryptWithSessionKey(env, "wrong-salt", serverKeys); err == nil {
		t.Fatal("expected decryption failure with mismatched salt")
	}
}

func TestHybridCryptoMLKEM768RoundTripAndRestore(t *testing.T) {
	serverKeys, err := GenerateSessionKeyPair(true)
	if err != nil {
		t.Fatalf("GenerateSessionKeyPair(mlkem768): %v", err)
	}
	if serverKeys.Algorithm != AlgoMLKEM768 {
		t.Fatalf("expected mlkem768, got %s", serverKeys.Algorithm)
	}

	rawPub, err := base64.StdEncoding.DecodeString(serverKeys.PublicKeyB64)
	if err != nil {
		t.Fatalf("decode pub: %v", err)
	}
	if len(rawPub) != mlkem768EncapsKeyBytes {
		t.Fatalf("expected 1184-byte ML-KEM-768 encapsulation key, got %d", len(rawPub))
	}

	payload := map[string]any{
		"session_id": "sess-mlkem-1",
		"passport": map[string]any{
			"document_number": "M7654321",
		},
	}

	env, err := EncryptForPublicKey(payload, "sess-mlkem-1", serverKeys.PublicKeyB64)
	if err != nil {
		t.Fatalf("EncryptForPublicKey(mlkem768): %v", err)
	}
	if env.Algorithm != AlgoMLKEM768 {
		t.Fatalf("expected envelope algorithm mlkem768, got %s", env.Algorithm)
	}

	// Restore private key from seed to verify persistence across cache/DB round-trips.
	restored, err := RestoreSessionKeyPair(serverKeys.Algorithm, serverKeys.ExportSeedB64())
	if err != nil {
		t.Fatalf("RestoreSessionKeyPair: %v", err)
	}

	plain, err := DecryptWithSessionKey(env, "sess-mlkem-1", restored)
	if err != nil {
		t.Fatalf("DecryptWithSessionKey(restored): %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded["session_id"] != "sess-mlkem-1" {
		t.Fatalf("unexpected decoded payload: %#v", decoded)
	}
}

func TestHybridCryptoTimestampReplayWindow(t *testing.T) {
	serverKeys, err := GenerateSessionKeyPair(false)
	if err != nil {
		t.Fatal(err)
	}
	env, err := EncryptForPublicKey(map[string]string{"ok": "1"}, "", serverKeys.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	env.Timestamp = time.Now().Add(-10 * time.Minute).Unix()
	if _, err := DecryptWithSessionKey(env, "", serverKeys); err == nil {
		t.Fatal("expected stale timestamp rejection")
	}
}

func TestFieldEncryptionServiceParity(t *testing.T) {
	masterKey := make([]byte, 32)
	saltA := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	_, _ = rand.Read(saltA)

	masterB64 := base64.StdEncoding.EncodeToString(masterKey)
	saltB64 := base64.StdEncoding.EncodeToString(saltA)

	// Opt-in disabled when empty.
	disabled, err := NewFieldEncryptor("", "")
	if err != nil || disabled != nil {
		t.Fatalf("expected nil encryptor when key empty, got %v err=%v", disabled, err)
	}

	// Reject short key or short salt.
	if _, err := NewFieldEncryptor(base64.StdEncoding.EncodeToString(make([]byte, 16)), ""); err == nil {
		t.Fatal("expected error for 16-byte master key")
	}
	if _, err := NewFieldEncryptor(masterB64, base64.StdEncoding.EncodeToString(make([]byte, 8))); err == nil {
		t.Fatal("expected error for 8-byte salt")
	}

	feNoSalt, err := NewFieldEncryptor(masterB64, "")
	if err != nil {
		t.Fatal(err)
	}
	feWithSalt, err := NewFieldEncryptor(masterB64, saltB64)
	if err != nil {
		t.Fatal(err)
	}

	dek, err := feNoSalt.GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	wrappedNoSalt, err := feNoSalt.WrapDEK(dek)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := feWithSalt.UnwrapDEK(wrappedNoSalt); err == nil {
		t.Fatal("expected KEK mismatch when unwrapping without matching salt")
	}

	surname := "GHAZALI"
	nationality := "DZA"
	fields := map[string]*string{
		"surname":     &surname,
		"nationality": &nationality,
	}
	wrappedDEK, err := feWithSalt.EncryptFields(fields)
	if err != nil {
		t.Fatalf("EncryptFields: %v", err)
	}
	if surname == "GHAZALI" || nationality == "DZA" || wrappedDEK == "" {
		t.Fatalf("expected encrypted fields and wrapped DEK")
	}

	if err := feWithSalt.DecryptFields(fields, wrappedDEK); err != nil {
		t.Fatalf("DecryptFields: %v", err)
	}
	if surname != "GHAZALI" || nationality != "DZA" {
		t.Fatalf("round-trip mismatch: surname=%q nationality=%q", surname, nationality)
	}

	// Ensure wrapping the same DEK twice yields distinct ciphertexts (fresh random nonces).
	w1, _ := feWithSalt.WrapDEK(dek)
	w2, _ := feWithSalt.WrapDEK(dek)
	if bytes.Equal([]byte(w1), []byte(w2)) {
		t.Fatal("wrapped DEK must use fresh nonce on each call")
	}
}
