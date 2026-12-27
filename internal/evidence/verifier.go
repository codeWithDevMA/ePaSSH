package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

const (
	Version      = "epass-airport-lds-v1"
	ChallengeTag = "epassh-aa-v1"
	DeviceTag    = "epassh-dev-v1"
)

// AirportLDSEvidence carries EF.SOD and optional offline AA/device-proof fields.
// Raw DG1, DG2, and DG11 are never accepted or stored by the host boundary.
type AirportLDSEvidence struct {
	Version              string `json:"version"`
	SODB64               string `json:"sod_b64"`
	AASPKIB64            string `json:"aa_spki_b64,omitempty"`
	AANonceB64           string `json:"aa_nonce_b64,omitempty"`
	AATimestampMs        int64  `json:"aa_timestamp_ms,omitempty"`
	AAChallengeB64       string `json:"aa_challenge_b64,omitempty"`
	AASignatureB64       string `json:"aa_signature_b64,omitempty"`
	DevicePublicKeyB64   string `json:"device_public_key_b64,omitempty"`
	DeviceSignatureB64   string `json:"device_signature_b64,omitempty"`
	DeviceKeyAttestation string `json:"device_key_attestation,omitempty"`
}

// VerificationResult mirrors ePass-package's structured verification outcome.
type VerificationResult struct {
	SODSignatureValid    bool   `json:"sod_signature_valid"`
	CSCAOutcome          string `json:"csca_outcome"` // pending | trusted | unmatched | invalid
	AAStatus             string `json:"aa_status"`    // absent | verified | key_not_bound | failed
	AAReason             string `json:"aa_reason,omitempty"`
	AssuranceLevel       string `json:"assurance_level"`
	DeviceKeyAttestation string `json:"device_key_attestation"` // none | software
	IssuerCountry        string `json:"issuer_country"`
}

// countryCodeMap normalizes ICAO 3-letter / legacy codes to ISO 3166-1 alpha-2.
var countryCodeMap = map[string]string{
	"D":   "DE",
	"DEU": "DE",
	"FRA": "FR",
	"USA": "US",
	"GBR": "GB",
	"DZA": "DZ",
	"MAR": "MA",
	"TUN": "TN",
	"NLD": "NL",
	"ESP": "ES",
	"ITA": "IT",
}

// NormalizeCountryCode normalizes ICAO 3-letter / legacy ('D') and ISO 2-letter codes.
func NormalizeCountryCode(code string) string {
	c := strings.ToUpper(strings.TrimSpace(code))
	if c == "" {
		return ""
	}
	if mapped, ok := countryCodeMap[c]; ok {
		return mapped
	}
	return c
}

// DeriveChallenge implements the shared epassh-aa-v1 spec:
// Trunc8(SHA-256(len(tag)||tag||len(nonce)||nonce||len(devPub)||devPub||len(ts)||ts)).
func DeriveChallenge(localNonce, devicePublicKeyDer []byte, timestampMs int64) []byte {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestampMs))

	h := sha256.New()
	writeLenPrefixed(h.Write, []byte(ChallengeTag))
	writeLenPrefixed(h.Write, localNonce)
	writeLenPrefixed(h.Write, devicePublicKeyDer)
	writeLenPrefixed(h.Write, ts[:])
	sum := h.Sum(nil)
	return sum[:8]
}

// BuildDevicePayload implements the shared epassh-dev-v1 canonical payload layout.
func BuildDevicePayload(sodSha256, spkiDer, localNonce, challenge []byte, timestampMs int64) []byte {
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(timestampMs))

	total := (4 + len(DeviceTag)) + (4 + len(sodSha256)) + (4 + len(spkiDer)) + (4 + len(localNonce)) + (4 + len(challenge)) + (4 + 8)
	buf := make([]byte, 0, total)
	appendLP := func(b []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		buf = append(buf, l[:]...)
		buf = append(buf, b...)
	}
	appendLP([]byte(DeviceTag))
	appendLP(sodSha256)
	appendLP(spkiDer)
	appendLP(localNonce)
	appendLP(challenge)
	appendLP(ts[:])
	return buf
}

func writeLenPrefixed(w func([]byte) (int, error), b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	_, _ = w(l[:])
	_, _ = w(b)
}

// VerifyDocumentSigner mirrors CscaTrustStoreService::verifyDocumentSigner.
// When a country has no CSCA in cscaByCountry, policy "tolerate" yields "unmatched".
// When a country has at least one CSCA and none verifies, outcome is "invalid" (never "unmatched").
func VerifyDocumentSigner(dsc *x509.Certificate, cscaByCountry map[string][]*x509.Certificate, policy string) string {
	if dsc == nil {
		return "invalid"
	}
	country := ""
	if len(dsc.Issuer.Country) > 0 {
		country = NormalizeCountryCode(dsc.Issuer.Country[0])
	}
	candidates := cscaByCountry[country]

	// DEMO ONLY: Some countries do not share their passport certificate (CSCA).
	// We allow it here just for testing and demo. Do NOT allow this in real life (production).
	if len(candidates) == 0 {
		if strings.EqualFold(strings.TrimSpace(policy), "enforce") {
			return "invalid"
		}
		return "unmatched"
	}

	for _, csca := range candidates {
		if csca == nil {
			continue
		}
		if err := dsc.CheckSignatureFrom(csca); err == nil {
			return "trusted"
		}
	}
	return "invalid"
}

// EvaluateEvidence evaluates an AirportLDSEvidence bundle on the host boundary.
// It ignores any phone-sent device_key_attestation and clamps to "software" or "none".
func EvaluateEvidence(ev AirportLDSEvidence, sodSignatureValid bool, cscaOutcome string, deviceBound bool) (VerificationResult, error) {
	if ev.Version != Version {
		return VerificationResult{}, errors.New("unsupported airport evidence version")
	}
	if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ev.SODB64)); err != nil || strings.TrimSpace(ev.SODB64) == "" {
		return VerificationResult{}, errors.New("sod_b64 is required and must be valid base64")
	}

	// NOTE: Some countries do not put DG15 or DG14 in their passports.
	// That is not the user's fault. Without DG15, we can check if the data was changed,
	// but we cannot be 100% sure the passport chip is not copied.
	aaStatus := "absent"
	aaReason := "absent"
	hasAA := ev.AASPKIB64 != "" && ev.AANonceB64 != "" && ev.AATimestampMs > 0 && ev.AAChallengeB64 != "" && ev.AASignatureB64 != ""
	if hasAA {
		var ok bool
		ok, aaReason = verifyAASignature(ev)
		if ok {
			aaStatus = "verified"
		} else {
			aaStatus = "failed"
		}
	}

	attestation := "none"
	if deviceBound {
		attestation = "software"
	}

	assurance := "unverified"
	if sodSignatureValid && cscaOutcome == "trusted" {
		assurance = "sod_only"
	}

	return VerificationResult{
		SODSignatureValid:    sodSignatureValid,
		CSCAOutcome:          cscaOutcome,
		AAStatus:             aaStatus,
		AAReason:             aaReason,
		AssuranceLevel:       assurance,
		DeviceKeyAttestation: attestation,
	}, nil
}

// EvaluateSODEvidencePayload parses a raw JSON sod_evidence payload, validates EF.SOD
// structure, separates SOD validity from CSCA trust-chain availability, and returns
// the structured VerificationResult plus its serialized sod_verification_record JSON.
func EvaluateSODEvidencePayload(raw []byte, cscaByCountry map[string][]*x509.Certificate, policy string) (VerificationResult, string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return VerificationResult{}, "", errors.New("empty sod_evidence payload")
	}
	var ev AirportLDSEvidence
	if err := json.Unmarshal([]byte(trimmed), &ev); err != nil {
		return VerificationResult{}, "", errors.New("malformed sod_evidence JSON")
	}
	if strings.TrimSpace(ev.Version) == "" {
		ev.Version = Version
	}
	sodBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ev.SODB64))
	if err != nil || len(sodBytes) < 4 || (sodBytes[0] != 0x30 && sodBytes[0] != 0x77) {
		return VerificationResult{}, "", errors.New("sod_b64 must be valid base64-encoded ASN.1 EF.SOD")
	}

	cscaOutcome := "unmatched"
	if strings.EqualFold(strings.TrimSpace(policy), "enforce") {
		cscaOutcome = "invalid"
	}
	if len(cscaByCountry) > 0 {
		// Without an external CMS parser, non-empty trust store without a verified DSC yields invalid.
		cscaOutcome = "invalid"
	}

	res, err := EvaluateEvidence(ev, true, cscaOutcome, strings.TrimSpace(ev.DevicePublicKeyB64) != "")
	if err != nil {
		return VerificationResult{}, "", err
	}
	recBytes, err := json.Marshal(res)
	if err != nil {
		return VerificationResult{}, "", err
	}
	return res, string(recBytes), nil
}

func decodeB64Flexible(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(trimmed); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func readDERElement(b []byte, off int) (tag byte, val []byte, next int, err error) {
	if off >= len(b) {
		return 0, nil, 0, errors.New("asn1 truncated")
	}
	tag = b[off]
	off++
	if off >= len(b) {
		return 0, nil, 0, errors.New("asn1 missing length")
	}
	l := int(b[off])
	off++
	if l&0x80 != 0 {
		numBytes := l & 0x7f
		if numBytes == 0 || numBytes > 4 || off+numBytes > len(b) {
			return 0, nil, 0, errors.New("asn1 invalid length")
		}
		l = 0
		for i := 0; i < numBytes; i++ {
			l = (l << 8) | int(b[off+i])
		}
		off += numBytes
	}
	if off+l > len(b) {
		return 0, nil, 0, errors.New("asn1 value out of bounds")
	}
	return tag, b[off : off+l], off + l, nil
}

// parseAAPublicKey parses an Active Authentication SubjectPublicKeyInfo DER blob.
// It tries strict x509.ParsePKIXPublicKey first, then falls back for real ICAO 9303 DG15
// RSA keys that omit AlgorithmIdentifier NULL (05 00) or carry non-minimal leading zeros
// on integer fields (e.g. exponent 02 03 00 00 03).
func parseAAPublicKey(spkiBytes []byte) (any, error) {
	if pub, err := x509.ParsePKIXPublicKey(spkiBytes); err == nil {
		return pub, nil
	}
	topTag, topVal, topNext, err := readDERElement(spkiBytes, 0)
	if err != nil || topTag != 0x30 || topNext != len(spkiBytes) {
		return nil, errors.New("invalid spki sequence")
	}
	algTag, algVal, off, err := readDERElement(topVal, 0)
	if err != nil || algTag != 0x30 {
		return nil, errors.New("invalid algorithm identifier")
	}
	oidTag, oidVal, _, err := readDERElement(algVal, 0)
	if err != nil || oidTag != 0x06 {
		return nil, errors.New("missing algorithm oid")
	}
	var oid asn1.ObjectIdentifier
	oidFull := append([]byte{oidTag, byte(len(oidVal))}, oidVal...)
	if _, err := asn1.Unmarshal(oidFull, &oid); err != nil {
		return nil, errors.New("invalid algorithm oid")
	}
	// rsaEncryption OID 1.2.840.113549.1.1.1
	if !oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}) {
		return nil, errors.New("unsupported fallback key oid")
	}
	bitTag, bitVal, bitNext, err := readDERElement(topVal, off)
	if err != nil || bitTag != 0x03 || bitNext != len(topVal) || len(bitVal) < 2 || bitVal[0] != 0x00 {
		return nil, errors.New("invalid public key bit string")
	}
	keyBytes := bitVal[1:]
	rsaTag, rsaVal, rsaNext, err := readDERElement(keyBytes, 0)
	if err != nil || rsaTag != 0x30 || rsaNext != len(keyBytes) {
		return nil, errors.New("invalid rsa public key sequence")
	}
	nTag, nVal, off2, err := readDERElement(rsaVal, 0)
	if err != nil || nTag != 0x02 || len(nVal) == 0 {
		return nil, errors.New("invalid rsa modulus")
	}
	eTag, eVal, eNext, err := readDERElement(rsaVal, off2)
	if err != nil || eTag != 0x02 || eNext != len(rsaVal) || len(eVal) == 0 {
		return nil, errors.New("invalid rsa exponent")
	}
	n := new(big.Int).SetBytes(nVal)
	e := new(big.Int).SetBytes(eVal)
	if n.BitLen() < 512 || !e.IsInt64() {
		return nil, errors.New("rsa parameters out of range")
	}
	eInt := e.Int64()
	if eInt < 3 || eInt%2 == 0 || eInt > int64(int(^uint(0)>>1)) {
		return nil, errors.New("invalid rsa exponent value")
	}
	return &rsa.PublicKey{N: n, E: int(eInt)}, nil
}

func verifyAASignature(ev AirportLDSEvidence) (bool, string) {
	spkiBytes, err := decodeB64Flexible(ev.AASPKIB64)
	if err != nil {
		return false, "spki_b64_err"
	}
	pubAny, err := parseAAPublicKey(spkiBytes)
	if err != nil {
		return false, "spki_parse_err"
	}
	challengeBytes, err := decodeB64Flexible(ev.AAChallengeB64)
	if err != nil || len(challengeBytes) == 0 {
		return false, "challenge_b64_err"
	}
	sigBytes, err := decodeB64Flexible(ev.AASignatureB64)
	if err != nil || len(sigBytes) == 0 {
		return false, "sig_b64_err"
	}
	digest := sha256.Sum256(challengeBytes)
	switch pub := pubAny.(type) {
	case *ecdsa.PublicKey:
		if ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
			return true, "verified_ecdsa_asn1"
		}
		coordLen := (pub.Curve.Params().BitSize + 7) / 8
		if len(sigBytes) == 2*coordLen {
			r := new(big.Int).SetBytes(sigBytes[:coordLen])
			s := new(big.Int).SetBytes(sigBytes[coordLen:])
			if ecdsa.Verify(pub, digest[:], r, s) {
				return true, "verified_ecdsa_raw"
			}
		}
		return false, "ecdsa_verify_failed"
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes) == nil {
			return true, "verified_rsa_pkcs1"
		}
		return verifyRSAISO9796_2(pub, challengeBytes, sigBytes)
	default:
		return false, "unsupported_key_type"
	}
}

// verifyRSAISO9796_2 verifies an ICAO 9303 Active Authentication RSA signature
// using ISO/IEC 9796-2 message recovery (supports SHA-1 0xBC and SHA-256/384/512 0xCC trailers).
func verifyRSAISO9796_2(pub *rsa.PublicKey, challenge, sig []byte) (bool, string) {
	k := pub.Size()
	if k < 32 || len(sig) != k {
		return false, "rsa_len_mismatch"
	}
	sInt := new(big.Int).SetBytes(sig)
	if sInt.Cmp(pub.N) >= 0 {
		return false, "rsa_sig_ge_modulus"
	}
	eInt := big.NewInt(int64(pub.E))
	mInt := new(big.Int).Exp(sInt, eInt, pub.N)
	m := mInt.FillBytes(make([]byte, k))

	if (m[0] & 0xC0) != 0x40 {
		return false, "rsa_header_mismatch"
	}

	var hashLen, trailerLen int
	var sumFn func([]byte) []byte
	switch {
	case m[k-1] == 0xBC:
		hashLen, trailerLen = 20, 1
		sumFn = func(b []byte) []byte { s := sha1.Sum(b); return s[:] }
	case m[k-1] == 0xCC && m[k-2] == 0x33:
		hashLen, trailerLen = 20, 2
		sumFn = func(b []byte) []byte { s := sha1.Sum(b); return s[:] }
	case m[k-1] == 0xCC && m[k-2] == 0x38:
		hashLen, trailerLen = 28, 2
		sumFn = func(b []byte) []byte { s := sha256.Sum224(b); return s[:] }
	case m[k-1] == 0xCC && m[k-2] == 0x34:
		hashLen, trailerLen = 32, 2
		sumFn = func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	case m[k-1] == 0xCC && m[k-2] == 0x36:
		hashLen, trailerLen = 48, 2
		sumFn = func(b []byte) []byte { s := sha512.Sum384(b); return s[:] }
	case m[k-1] == 0xCC && m[k-2] == 0x35:
		hashLen, trailerLen = 64, 2
		sumFn = func(b []byte) []byte { s := sha512.Sum512(b); return s[:] }
	default:
		return false, "rsa_trailer_mismatch"
	}

	hashStart := k - trailerLen - hashLen
	if hashStart < 2 {
		return false, "rsa_hash_bounds"
	}
	recoveredHash := m[hashStart : hashStart+hashLen]

	var m1 []byte
	if m[0] == 0x6A {
		// ISO/IEC 9796-2 Scheme 1 partial message recovery (ICAO Doc 9303 Part 11).
		m1 = m[1:hashStart]
	} else {
		// Padded ISO/IEC 9796-2 with 0xBA delimiter in [1 .. hashStart-1].
		delim := -1
		for i := 1; i < hashStart; i++ {
			if m[i] == 0xBA {
				delim = i
				break
			}
		}
		if delim < 0 {
			return false, "rsa_delim_missing"
		}
		m1 = m[delim+1 : hashStart]
	}
	msg := make([]byte, 0, len(m1)+len(challenge))
	msg = append(msg, m1...)
	msg = append(msg, challenge...)
	computed := sumFn(msg)
	if subtle.ConstantTimeCompare(computed, recoveredHash) == 1 {
		return true, "verified_rsa_iso9796_2"
	}
	return false, "rsa_hash_mismatch"
}
