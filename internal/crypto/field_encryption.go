package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	fieldKekInfo    = "epass-field-encryption-kek-v1"
	fieldMasterSize = 32
	fieldMinSalt    = 16
	fieldDekSize    = 32
)

// FieldEncryptor implements envelope encryption matching ePass-package's FieldEncryptionService:
// Master Key (+ optional Salt) -> HKDF-SHA256 -> KEK -> AES-256-GCM wraps per-row random DEK -> encrypts fields.
type FieldEncryptor struct {
	kek []byte
}

// NewFieldEncryptor builds a FieldEncryptor from base64 masterKey and optional base64 salt.
// If masterKeyB64 is empty, encryption is opt-in disabled (returns nil, nil).
func NewFieldEncryptor(masterKeyB64, saltB64 string) (*FieldEncryptor, error) {
	trimmedKey := strings.TrimSpace(masterKeyB64)
	if trimmedKey == "" {
		return nil, nil
	}

	masterRaw, err := base64.StdEncoding.DecodeString(trimmedKey)
	if err != nil {
		return nil, fmt.Errorf("EPASS_FIELD_ENCRYPTION_KEY is not valid base64: %w", err)
	}
	if len(masterRaw) != fieldMasterSize {
		return nil, fmt.Errorf("EPASS_FIELD_ENCRYPTION_KEY must decode to %d bytes, got %d", fieldMasterSize, len(masterRaw))
	}

	var saltRaw []byte
	trimmedSalt := strings.TrimSpace(saltB64)
	if trimmedSalt != "" {
		saltRaw, err = base64.StdEncoding.DecodeString(trimmedSalt)
		if err != nil {
			return nil, fmt.Errorf("EPASS_FIELD_ENCRYPTION_SALT is set but is not valid base64: %w", err)
		}
		if len(saltRaw) < fieldMinSalt {
			return nil, fmt.Errorf("EPASS_FIELD_ENCRYPTION_SALT must decode to at least %d bytes, got %d", fieldMinSalt, len(saltRaw))
		}
	}

	kek, err := hkdf.Key(sha256.New, masterRaw, saltRaw, fieldKekInfo, fieldDekSize)
	if err != nil {
		return nil, fmt.Errorf("derive field encryption KEK: %w", err)
	}

	return &FieldEncryptor{kek: kek}, nil
}

// IsEnabled reports whether envelope field encryption is active.
func (f *FieldEncryptor) IsEnabled() bool {
	return f != nil && len(f.kek) == fieldDekSize
}

// GenerateDEK creates a random 256-bit data encryption key.
func (f *FieldEncryptor) GenerateDEK() ([]byte, error) {
	dek := make([]byte, fieldDekSize)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}
	return dek, nil
}

// WrapDEK encrypts a DEK using the KEK and returns base64(nonce[12] || ciphertext || tag[16]).
func (f *FieldEncryptor) WrapDEK(dek []byte) (string, error) {
	if !f.IsEnabled() {
		return "", errors.New("field encryption is not enabled")
	}
	return encryptEnvelopeRaw(dek, f.kek)
}

// UnwrapDEK decrypts a base64 wrapped DEK using the KEK.
func (f *FieldEncryptor) UnwrapDEK(wrappedB64 string) ([]byte, error) {
	if !f.IsEnabled() {
		return nil, errors.New("field encryption is not enabled")
	}
	return decryptEnvelopeRaw(wrappedB64, f.kek)
}

// EncryptFields generates a fresh DEK, encrypts non-empty map values in place, and returns wrappedDEK.
func (f *FieldEncryptor) EncryptFields(fields map[string]*string) (string, error) {
	if !f.IsEnabled() {
		return "", nil
	}
	dek, err := f.GenerateDEK()
	if err != nil {
		return "", err
	}
	for k, ptr := range fields {
		if ptr == nil || *ptr == "" {
			continue
		}
		enc, err := encryptEnvelopeRaw([]byte(*ptr), dek)
		if err != nil {
			return "", fmt.Errorf("encrypt field %s: %w", k, err)
		}
		*ptr = enc
	}
	wrapped, err := f.WrapDEK(dek)
	if err != nil {
		return "", err
	}
	return wrapped, nil
}

// DecryptFields unwraps wrappedDEK and decrypts non-empty map values in place.
func (f *FieldEncryptor) DecryptFields(fields map[string]*string, wrappedDEK string) error {
	if !f.IsEnabled() || strings.TrimSpace(wrappedDEK) == "" {
		return nil
	}
	dek, err := f.UnwrapDEK(wrappedDEK)
	if err != nil {
		return err
	}
	for k, ptr := range fields {
		if ptr == nil || *ptr == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(*ptr)
		if err != nil || len(raw) < gcmNonceBytes+gcmTagBytes+1 {
			continue
		}
		plain, err := decryptEnvelopeRaw(*ptr, dek)
		if err != nil {
			return fmt.Errorf("decrypt field %s: %w", k, err)
		}
		*ptr = string(plain)
	}
	return nil
}

func encryptEnvelopeRaw(plaintext, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcmNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptEnvelopeRaw(encodedB64 string, key []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodedB64))
	if err != nil {
		return nil, err
	}
	if len(raw) < gcmNonceBytes+gcmTagBytes+1 {
		return nil, errors.New("ciphertext envelope too short")
	}
	nonce := raw[:gcmNonceBytes]
	ciphertextAndTag := raw[gcmNonceBytes:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertextAndTag, nil)
}
