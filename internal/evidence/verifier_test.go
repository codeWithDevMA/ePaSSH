package evidence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/ghazali/epassh/internal/boundary"
)

func generateTestCert(t *testing.T, country string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Country: []string{country}, CommonName: "Test " + country},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  parent == nil,
		BasicConstraintsValid: true,
	}
	signerCert := tmpl
	signerKey := key
	if parent != nil {
		signerCert = parent
		signerKey = parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestNormalizeCountryCode(t *testing.T) {
	if got := NormalizeCountryCode("D"); got != "DE" {
		t.Fatalf("expected DE, got %s", got)
	}
	if got := NormalizeCountryCode("DEU"); got != "DE" {
		t.Fatalf("expected DE, got %s", got)
	}
	if got := NormalizeCountryCode("dza"); got != "DZ" {
		t.Fatalf("expected DZ, got %s", got)
	}
}

func TestVerifyDocumentSigner(t *testing.T) {
	ca, caKey := generateTestCert(t, "DE", nil, nil)
	dsc, _ := generateTestCert(t, "DE", ca, caKey)
	rogueCA, rogueKey := generateTestCert(t, "DE", nil, nil)
	rogueDSC, _ := generateTestCert(t, "DE", rogueCA, rogueKey)

	store := map[string][]*x509.Certificate{"DE": {ca}}

	if got := VerifyDocumentSigner(dsc, store, "tolerate"); got != "trusted" {
		t.Fatalf("expected trusted, got %s", got)
	}
	if got := VerifyDocumentSigner(rogueDSC, store, "tolerate"); got != "invalid" {
		t.Fatalf("expected invalid for failing chain with available CSCA, got %s", got)
	}

	unknownCA, unknownKey := generateTestCert(t, "DZ", nil, nil)
	unknownDSC, _ := generateTestCert(t, "DZ", unknownCA, unknownKey)
	if got := VerifyDocumentSigner(unknownDSC, store, "tolerate"); got != "unmatched" {
		t.Fatalf("expected unmatched for missing CSCA under tolerate, got %s", got)
	}
	if got := VerifyDocumentSigner(unknownDSC, store, "enforce"); got != "invalid" {
		t.Fatalf("expected invalid for missing CSCA under enforce, got %s", got)
	}
}

func TestEvaluateEvidenceMissingDG15AndAttestationClamp(t *testing.T) {
	ev := AirportLDSEvidence{
		Version:              Version,
		SODB64:               base64.StdEncoding.EncodeToString([]byte("test-sod")),
		DeviceKeyAttestation: "android_hardware",
	}
	res, err := EvaluateEvidence(ev, true, "unmatched", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.AAStatus != "absent" {
		t.Fatalf("expected aa_status=absent, got %s", res.AAStatus)
	}
	if res.DeviceKeyAttestation != "none" {
		t.Fatalf("expected clamped attestation=none, got %s", res.DeviceKeyAttestation)
	}
	if res.AssuranceLevel != "unverified" {
		t.Fatalf("expected unverified for unmatched CSCA, got %s", res.AssuranceLevel)
	}
}

func TestDeriveChallengeAndLocalCourier(t *testing.T) {
	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	devPub := []byte{9, 10, 11, 12}
	ch := DeriveChallenge(nonce, devPub, 1734567890123)
	if len(ch) != 8 {
		t.Fatalf("expected 8-byte challenge, got %d", len(ch))
	}

	courier := boundary.NewLocalCourier()
	if err := courier.PutSessionRelay("s1", map[string]any{"qr": "ok"}); err != nil {
		t.Fatal(err)
	}
	got, err := courier.GetSessionRelay("s1")
	if err != nil || got["qr"] != "ok" {
		t.Fatalf("unexpected courier result: %v, %v", got, err)
	}
	courier.DeleteSessionRelay("s1")
}

func derEncodeTLV(tag byte, val []byte) []byte {
	l := len(val)
	var lenBytes []byte
	switch {
	case l < 0x80:
		lenBytes = []byte{byte(l)}
	case l <= 0xff:
		lenBytes = []byte{0x81, byte(l)}
	default:
		lenBytes = []byte{0x82, byte(l >> 8), byte(l)}
	}
	out := make([]byte, 0, 1+len(lenBytes)+l)
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, val...)
	return out
}

// buildNonStandardICAORsaSPKI builds an ICAO 9303 DG15-style RSA SubjectPublicKeyInfo
// omitting AlgorithmIdentifier NULL (05 00) and adding non-minimal leading zero bytes to E.
func buildNonStandardICAORsaSPKI(pub *rsa.PublicKey) []byte {
	oidBytes, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1})
	algID := derEncodeTLV(0x30, oidBytes) // omits 05 00 NULL

	nBytes := append([]byte{0x00}, pub.N.Bytes()...)
	eRaw := big.NewInt(int64(pub.E)).Bytes()
	eNonMinimal := append([]byte{0x00, 0x00}, eRaw...)

	rsaSeq := derEncodeTLV(0x30, append(derEncodeTLV(0x02, nBytes), derEncodeTLV(0x02, eNonMinimal)...))
	bitStr := derEncodeTLV(0x03, append([]byte{0x00}, rsaSeq...))
	return derEncodeTLV(0x30, append(algID, bitStr...))
}

func signISO9796_2Test(priv *rsa.PrivateKey, header byte, m1, challenge []byte, sha256Trailer bool) []byte {
	k := priv.Size()
	msg := append(append([]byte{}, m1...), challenge...)
	var digest []byte
	var trailer []byte
	if sha256Trailer {
		s := sha256.Sum256(msg)
		digest = s[:]
		trailer = []byte{0x34, 0xCC}
	} else {
		s := sha1.Sum(msg)
		digest = s[:]
		trailer = []byte{0xBC}
	}
	m := make([]byte, k)
	m[0] = header
	hashStart := k - len(trailer) - len(digest)
	if header == 0x6A {
		copy(m[1:hashStart], m1)
	} else {
		m1Start := hashStart - len(m1)
		for i := 1; i < m1Start-1; i++ {
			m[i] = 0xBB
		}
		m[m1Start-1] = 0xBA
		copy(m[m1Start:hashStart], m1)
	}
	copy(m[hashStart:hashStart+len(digest)], digest)
	copy(m[hashStart+len(digest):], trailer)

	mInt := new(big.Int).SetBytes(m)
	sigInt := new(big.Int).Exp(mInt, priv.D, priv.N)
	return sigInt.FillBytes(make([]byte, k))
}

func TestActiveAuthenticationRealShapeAndParity(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	nonStdSPKI := buildNonStandardICAORsaSPKI(&priv.PublicKey)
	if _, err := x509.ParsePKIXPublicKey(nonStdSPKI); err == nil {
		t.Fatal("expected strict x509.ParsePKIXPublicKey to reject non-standard ICAO SPKI")
	}

	k := priv.Size()
	challenge := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	m1SHA1 := make([]byte, k-1-20-1)
	for i := range m1SHA1 {
		m1SHA1[i] = 0xFF
	}
	sigSHA1 := signISO9796_2Test(priv, 0x6A, m1SHA1, challenge, false)
	validSOD := base64.StdEncoding.EncodeToString([]byte{0x77, 0x06, 0x02, 0x01, 0x01, 0x05, 0x00})

	// 1. Missing AA -> absent
	resAbsent, err := EvaluateEvidence(AirportLDSEvidence{
		Version: Version,
		SODB64:  validSOD,
	}, true, "invalid", false)
	if err != nil {
		t.Fatal(err)
	}
	if resAbsent.AAStatus != "absent" || resAbsent.AAReason != "absent" {
		t.Fatalf("expected absent/absent, got %s/%s", resAbsent.AAStatus, resAbsent.AAReason)
	}
	if resAbsent.CSCAOutcome != "invalid" || resAbsent.AssuranceLevel != "unverified" {
		t.Fatalf("expected CSCA invalid / unverified, got %s/%s", resAbsent.CSCAOutcome, resAbsent.AssuranceLevel)
	}

	// 2. Non-standard ICAO SPKI + 8-byte challenge + 128-byte ISO/IEC 9796-2 SHA-1 (0x6A..0xBC) -> verified
	baseEV := AirportLDSEvidence{
		Version:        Version,
		SODB64:         validSOD,
		AASPKIB64:      base64.StdEncoding.EncodeToString(nonStdSPKI),
		AANonceB64:     base64.StdEncoding.EncodeToString(make([]byte, 16)),
		AATimestampMs:  1797714421319,
		AAChallengeB64: base64.StdEncoding.EncodeToString(challenge),
		AASignatureB64: base64.StdEncoding.EncodeToString(sigSHA1),
	}
	resOK, err := EvaluateEvidence(baseEV, true, "invalid", false)
	if err != nil {
		t.Fatal(err)
	}
	if resOK.AAStatus != "verified" || resOK.AAReason != "verified_rsa_iso9796_2" {
		t.Fatalf("expected verified/verified_rsa_iso9796_2, got %s/%s", resOK.AAStatus, resOK.AAReason)
	}
	if resOK.CSCAOutcome != "invalid" || resOK.AssuranceLevel != "unverified" {
		t.Fatalf("expected CSCA invalid / unverified, got %s/%s", resOK.CSCAOutcome, resOK.AssuranceLevel)
	}

	// 3. ISO/IEC 9796-2 SHA-256 (0x34 0xCC) trailer -> verified
	m1SHA256 := make([]byte, k-2-32-1)
	for i := range m1SHA256 {
		m1SHA256[i] = 0xAA
	}
	sha256EV := baseEV
	sha256EV.AASignatureB64 = base64.StdEncoding.EncodeToString(signISO9796_2Test(priv, 0x6A, m1SHA256, challenge, true))
	res256, err := EvaluateEvidence(sha256EV, true, "invalid", false)
	if err != nil {
		t.Fatal(err)
	}
	if res256.AAStatus != "verified" || res256.AAReason != "verified_rsa_iso9796_2" {
		t.Fatalf("expected SHA-256 0x34 0xCC verified, got %s/%s", res256.AAStatus, res256.AAReason)
	}

	// 4. Corrupt SPKI -> failed / spki_parse_err
	badSPKIEV := baseEV
	badSPKIEV.AASPKIB64 = base64.StdEncoding.EncodeToString([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	resBadSPKI, err := EvaluateEvidence(badSPKIEV, true, "invalid", false)
	if err != nil {
		t.Fatal(err)
	}
	if resBadSPKI.AAStatus != "failed" || resBadSPKI.AAReason != "spki_parse_err" {
		t.Fatalf("expected failed/spki_parse_err, got %s/%s", resBadSPKI.AAStatus, resBadSPKI.AAReason)
	}

	// 5. Tampered challenge -> failed / rsa_hash_mismatch
	badChalEV := baseEV
	badChalEV.AAChallengeB64 = base64.StdEncoding.EncodeToString([]byte{9, 9, 9, 9, 9, 9, 9, 9})
	resBadChal, err := EvaluateEvidence(badChalEV, true, "invalid", false)
	if err != nil {
		t.Fatal(err)
	}
	if resBadChal.AAStatus != "failed" || resBadChal.AAReason != "rsa_hash_mismatch" {
		t.Fatalf("expected failed/rsa_hash_mismatch, got %s/%s", resBadChal.AAStatus, resBadChal.AAReason)
	}

	// 6. Tampered signature -> failed with non-empty distinct reason
	tamperedSig := append([]byte{}, sigSHA1...)
	tamperedSig[len(tamperedSig)-1] ^= 0xFF
	badSigEV := baseEV
	badSigEV.AASignatureB64 = base64.StdEncoding.EncodeToString(tamperedSig)
	resBadSig, err := EvaluateEvidence(badSigEV, true, "invalid", false)
	if err != nil {
		t.Fatal(err)
	}
	if resBadSig.AAStatus != "failed" || resBadSig.AAReason == "" || resBadSig.AAReason == "spki_parse_err" {
		t.Fatalf("expected failed with rsa reason for tampered sig, got %s/%s", resBadSig.AAStatus, resBadSig.AAReason)
	}

	// 7. CSCA enforce parity via EvaluateSODEvidencePayload -> invalid / unverified
	rawJSON := []byte(`{"version":"` + Version + `","sod_b64":"` + validSOD + `"}`)
	resPayload, recJSON, err := EvaluateSODEvidencePayload(rawJSON, nil, "enforce")
	if err != nil {
		t.Fatal(err)
	}
	if !resPayload.SODSignatureValid || resPayload.CSCAOutcome != "invalid" || resPayload.AssuranceLevel != "unverified" || resPayload.AAStatus != "absent" {
		t.Fatalf("unexpected enforce payload result: %+v", resPayload)
	}
	if recJSON == "" {
		t.Fatal("expected non-empty sod_verification_record JSON")
	}
}
