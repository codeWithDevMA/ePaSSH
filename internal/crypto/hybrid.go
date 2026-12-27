package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	AlgoP256     = "p256"
	AlgoMLKEM768 = "mlkem768"

	// Must match laravel-hybrid-crypto and flutter_hybrid_crypto byte-for-byte.
	KDFInfoPrefix = "laravel-hybrid-crypto:v1"

	mlkem768EncapsKeyBytes  = 1184
	mlkem768CiphertextBytes = 1088
	gcmNonceBytes           = 12
	gcmTagBytes             = 16
	defaultMaxAgeSeconds    = 300
)

// SessionKeyPair holds an asymmetric keypair for P-256 ECDH or ML-KEM-768.
type SessionKeyPair struct {
	Algorithm    string
	PublicKeyB64 string

	p256Priv *ecdh.PrivateKey
	mlkemDK  *mlkem.DecapsulationKey768
}

// EncryptedEnvelope matches the wire format shared across ePass-package,
// laravel-hybrid-crypto, and EPASS_AUTHENTICATOR.
type EncryptedEnvelope struct {
	Encrypted          string `json:"encrypted,omitempty"`
	EncryptedPayload   string `json:"encrypted_payload,omitempty"`
	IV                 string `json:"iv,omitempty"`
	GCMNonce           string `json:"gcmNonce,omitempty"`
	Algorithm          string `json:"algorithm,omitempty"`
	PublicKey          string `json:"public_key,omitempty"`
	EphemeralPublicKey string `json:"ephemeral_public_key,omitempty"`
	PhonePublic        string `json:"phone_public,omitempty"`
	ClientPublic       string `json:"client_public,omitempty"`
	BrowserPublic      string `json:"browser_public,omitempty"`
	MlkemCiphertext    string `json:"mlkem_ciphertext,omitempty"`
	Timestamp          any    `json:"timestamp,omitempty"`
	Nonce              string `json:"nonce,omitempty"`
}

// GenerateSessionKeyPair creates an ephemeral P-256 (antiQCP=false) or ML-KEM-768 (antiQCP=true) keypair.
func GenerateSessionKeyPair(antiQCP bool) (*SessionKeyPair, error) {
	if antiQCP {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("mlkem768 keygen: %w", err)
		}
		return &SessionKeyPair{
			Algorithm:    AlgoMLKEM768,
			PublicKeyB64: base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
			mlkemDK:      dk,
		}, nil
	}

	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("p256 keygen: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("p256 marshal public key: %w", err)
	}
	return &SessionKeyPair{
		Algorithm:    AlgoP256,
		PublicKeyB64: base64.StdEncoding.EncodeToString(spki),
		p256Priv:     priv,
	}, nil
}

// ExportSeedB64 serializes the private key material as base64 (raw ECDH key or 64-byte ML-KEM seed).
func (k *SessionKeyPair) ExportSeedB64() string {
	if k == nil {
		return ""
	}
	if k.Algorithm == AlgoMLKEM768 && k.mlkemDK != nil {
		return base64.StdEncoding.EncodeToString(k.mlkemDK.Bytes())
	}
	if k.Algorithm == AlgoP256 && k.p256Priv != nil {
		return base64.StdEncoding.EncodeToString(k.p256Priv.Bytes())
	}
	return ""
}

// RestoreSessionKeyPair reconstructs a SessionKeyPair from exported seed material.
func RestoreSessionKeyPair(algorithm, seedB64 string) (*SessionKeyPair, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seedB64))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 private seed: %w", err)
	}
	algo := strings.ToLower(strings.TrimSpace(algorithm))
	switch algo {
	case AlgoMLKEM768:
		dk, err := mlkem.NewDecapsulationKey768(raw)
		if err != nil {
			return nil, fmt.Errorf("restore mlkem768 key: %w", err)
		}
		return &SessionKeyPair{
			Algorithm:    AlgoMLKEM768,
			PublicKeyB64: base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
			mlkemDK:      dk,
		}, nil
	case AlgoP256, "ecdh":
		priv, err := ecdh.P256().NewPrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("restore p256 key: %w", err)
		}
		spki, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
		if err != nil {
			return nil, fmt.Errorf("marshal p256 public key: %w", err)
		}
		return &SessionKeyPair{
			Algorithm:    AlgoP256,
			PublicKeyB64: base64.StdEncoding.EncodeToString(spki),
			p256Priv:     priv,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", algorithm)
	}
}

// DetectPublicKeyAlgorithm identifies whether a base64/PEM public key is P-256 or ML-KEM-768.
func DetectPublicKeyAlgorithm(pubKeyB64, hint string) (string, error) {
	normHint := strings.ToLower(strings.TrimSpace(hint))
	if normHint == "ecdh" {
		normHint = AlgoP256
	}

	raw, err := decodePublicKeyBytes(pubKeyB64)
	if err != nil {
		return "", err
	}

	var detected string
	switch len(raw) {
	case mlkem768EncapsKeyBytes:
		if _, err := mlkem.NewEncapsulationKey768(raw); err != nil {
			return "", fmt.Errorf("invalid mlkem768 public key: %w", err)
		}
		detected = AlgoMLKEM768
	default:
		if _, err := parseP256PublicKey(raw); err != nil {
			return "", fmt.Errorf("unsupported or invalid public key (%d bytes): %w", len(raw), err)
		}
		detected = AlgoP256
	}

	if normHint != "" && normHint != detected {
		return "", fmt.Errorf("algorithm hint %q does not match key algorithm %q", normHint, detected)
	}
	return detected, nil
}

// EncryptForPublicKey encrypts JSON plaintext for receiverPubB64 using HKDF-SHA256 + AES-256-GCM.
func EncryptForPublicKey(payload any, salt, receiverPubB64 string) (*EncryptedEnvelope, error) {
	jsonBytes, err := marshalPlaintext(payload)
	if err != nil {
		return nil, err
	}

	algo, err := DetectPublicKeyAlgorithm(receiverPubB64, "")
	if err != nil {
		return nil, err
	}

	rawPub, err := decodePublicKeyBytes(receiverPubB64)
	if err != nil {
		return nil, err
	}

	var sharedSecret []byte
	var senderKeyB64 string
	var mlkemCTB64 string

	switch algo {
	case AlgoP256:
		peerPub, err := parseP256PublicKey(rawPub)
		if err != nil {
			return nil, err
		}
		ephemPriv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("p256 ephemeral keygen: %w", err)
		}
		sharedSecret, err = ephemPriv.ECDH(peerPub)
		if err != nil {
			return nil, fmt.Errorf("p256 ecdh: %w", err)
		}
		ephemSPKI, err := x509.MarshalPKIXPublicKey(ephemPriv.PublicKey())
		if err != nil {
			return nil, fmt.Errorf("p256 marshal ephemeral key: %w", err)
		}
		senderKeyB64 = base64.StdEncoding.EncodeToString(ephemSPKI)

	case AlgoMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(rawPub)
		if err != nil {
			return nil, fmt.Errorf("mlkem768 parse key: %w", err)
		}
		var kemCT []byte
		sharedSecret, kemCT = ek.Encapsulate()
		mlkemCTB64 = base64.StdEncoding.EncodeToString(kemCT)
		senderKeyB64 = mlkemCTB64
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", algo)
	}

	aesKey, err := deriveAESKey(sharedSecret, salt, algo)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, gcmNonceBytes)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("aes init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}

	sealed := gcm.Seal(nil, iv, jsonBytes, nil)
	ivB64 := base64.StdEncoding.EncodeToString(iv)
	encB64 := base64.StdEncoding.EncodeToString(sealed)

	env := &EncryptedEnvelope{
		Encrypted:          encB64,
		EncryptedPayload:   encB64,
		IV:                 ivB64,
		GCMNonce:           ivB64,
		Algorithm:          algo,
		PublicKey:          senderKeyB64,
		EphemeralPublicKey: senderKeyB64,
		BrowserPublic:      senderKeyB64,
		MlkemCiphertext:    mlkemCTB64,
	}
	return env, nil
}

// DecryptWithSessionKey decrypts an EncryptedEnvelope using the recipient's SessionKeyPair.
func DecryptWithSessionKey(env *EncryptedEnvelope, salt string, keyPair *SessionKeyPair) ([]byte, error) {
	if env == nil || keyPair == nil {
		return nil, errors.New("missing envelope or key pair")
	}

	if err := verifyEnvelopeTimestamp(env.Timestamp, defaultMaxAgeSeconds); err != nil {
		return nil, err
	}

	encB64 := firstNonEmpty(env.Encrypted, env.EncryptedPayload)
	ivB64 := firstNonEmpty(env.IV, env.GCMNonce)
	if encB64 == "" || ivB64 == "" {
		return nil, errors.New("missing encrypted payload or iv")
	}

	encBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encB64))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 encrypted payload: %w", err)
	}
	if len(encBytes) < gcmTagBytes+1 {
		return nil, errors.New("encrypted payload too short")
	}

	ivBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ivB64))
	if err != nil {
		return nil, fmt.Errorf("invalid base64 iv: %w", err)
	}
	if len(ivBytes) != gcmNonceBytes {
		return nil, fmt.Errorf("invalid iv length: got %d want %d", len(ivBytes), gcmNonceBytes)
	}

	envAlgo := strings.ToLower(strings.TrimSpace(env.Algorithm))
	if envAlgo == "ecdh" {
		envAlgo = AlgoP256
	}
	if envAlgo != "" && envAlgo != keyPair.Algorithm {
		return nil, fmt.Errorf("envelope algorithm %q does not match key algorithm %q", envAlgo, keyPair.Algorithm)
	}

	var sharedSecret []byte
	switch keyPair.Algorithm {
	case AlgoP256:
		if keyPair.p256Priv == nil {
			return nil, errors.New("missing p256 private key")
		}
		senderPubB64 := firstNonEmpty(
			env.EphemeralPublicKey,
			env.PublicKey,
			env.PhonePublic,
			env.ClientPublic,
			env.BrowserPublic,
		)
		if senderPubB64 == "" {
			return nil, errors.New("missing sender p256 public key")
		}
		rawPub, err := decodePublicKeyBytes(senderPubB64)
		if err != nil {
			return nil, err
		}
		peerPub, err := parseP256PublicKey(rawPub)
		if err != nil {
			return nil, fmt.Errorf("parse sender p256 public key: %w", err)
		}
		sharedSecret, err = keyPair.p256Priv.ECDH(peerPub)
		if err != nil {
			return nil, fmt.Errorf("p256 ecdh: %w", err)
		}

	case AlgoMLKEM768:
		if keyPair.mlkemDK == nil {
			return nil, errors.New("missing mlkem768 decapsulation key")
		}
		ctB64 := firstNonEmpty(
			env.MlkemCiphertext,
			env.EphemeralPublicKey,
			env.PublicKey,
			env.ClientPublic,
			env.BrowserPublic,
		)
		if ctB64 == "" {
			return nil, errors.New("missing mlkem768 ciphertext")
		}
		ctBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ctB64))
		if err != nil {
			return nil, fmt.Errorf("invalid base64 mlkem768 ciphertext: %w", err)
		}
		if len(ctBytes) != mlkem768CiphertextBytes {
			return nil, fmt.Errorf("invalid mlkem768 ciphertext length: got %d want %d", len(ctBytes), mlkem768CiphertextBytes)
		}
		sharedSecret, err = keyPair.mlkemDK.Decapsulate(ctBytes)
		if err != nil {
			return nil, fmt.Errorf("mlkem768 decapsulate: %w", err)
		}

	default:
		return nil, fmt.Errorf("unsupported session key algorithm %q", keyPair.Algorithm)
	}

	aesKey, err := deriveAESKey(sharedSecret, salt, keyPair.Algorithm)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("aes init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm init: %w", err)
	}

	plaintext, err := gcm.Open(nil, ivBytes, encBytes, nil)
	if err != nil {
		return nil, fmt.Errorf("aes-gcm decrypt: %w", err)
	}
	return plaintext, nil
}

func deriveAESKey(sharedSecret []byte, salt, algorithm string) ([]byte, error) {
	saltBytes := normalizeSalt(salt)
	info := KDFInfoPrefix + "|" + algorithm
	key, err := hkdf.Key(sha256.New, sharedSecret, saltBytes, info, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf derive key: %w", err)
	}
	return key, nil
}

func normalizeSalt(salt string) []byte {
	trimmed := strings.TrimSpace(salt)
	if trimmed == "" || trimmed == "0" {
		return nil
	}
	return []byte(trimmed)
}

func decodePublicKeyBytes(pub string) ([]byte, error) {
	trimmed := strings.TrimSpace(pub)
	if trimmed == "" {
		return nil, errors.New("empty public key")
	}
	if strings.Contains(trimmed, "-----BEGIN") {
		block, _ := pem.Decode([]byte(trimmed))
		if block == nil {
			return nil, errors.New("invalid PEM public key")
		}
		return block.Bytes, nil
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 public key: %w", err)
		}
	}
	return raw, nil
}

func parseP256PublicKey(raw []byte) (*ecdh.PublicKey, error) {
	if len(raw) == 65 && raw[0] == 0x04 {
		return ecdh.P256().NewPublicKey(raw)
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse spki public key: %w", err)
	}
	switch k := parsed.(type) {
	case *ecdh.PublicKey:
		if k.Curve() != ecdh.P256() {
			return nil, errors.New("ecdh key is not P-256")
		}
		return k, nil
	case *ecdsa.PublicKey:
		return k.ECDH()
	default:
		return nil, fmt.Errorf("unexpected SPKI key type %T", parsed)
	}
}

func marshalPlaintext(payload any) ([]byte, error) {
	switch v := payload.(type) {
	case []byte:
		return v, nil
	case string:
		return []byte(v), nil
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("marshal payload: %w", err)
		}
		return b, nil
	}
}

func verifyEnvelopeTimestamp(raw any, maxAgeSeconds int64) error {
	if raw == nil {
		return nil
	}
	var ts int64
	switch v := raw.(type) {
	case float64:
		ts = int64(v)
	case int64:
		ts = v
	case int:
		ts = int64(v)
	case json.Number:
		parsed, err := v.Int64()
		if err != nil {
			return fmt.Errorf("invalid timestamp: %w", err)
		}
		ts = parsed
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return nil
		}
		parsed, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("invalid timestamp: %w", err)
		}
		ts = parsed
	default:
		return fmt.Errorf("unsupported timestamp type %T", raw)
	}
	if ts > 9999999999 {
		ts = ts / 1000
	}
	diff := int64(math.Abs(float64(time.Now().Unix() - ts)))
	if diff > maxAgeSeconds {
		return fmt.Errorf("payload timestamp expired or out of bounds (age: %ds)", diff)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
