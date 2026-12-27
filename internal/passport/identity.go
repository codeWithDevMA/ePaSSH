package passport

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

var multiSpaceRe = regexp.MustCompile(`\s+`)

// RawPassport represents the decrypted passport JSON delivered by EPASS_AUTHENTICATOR.
type RawPassport struct {
	DocumentNumber    string `json:"document_number"`
	BirthDate         string `json:"birth_date"`
	ExpiryDate        string `json:"expiry_date"`
	CurrentExpiryDate string `json:"current_expiry_date,omitempty"`
	Surname           string `json:"surname"`
	GivenNames        string `json:"given_names"`
	FullName          string `json:"full_name,omitempty"`
	PlaceOfBirth      string `json:"place_of_birth"`
	Nationality       string `json:"nationality,omitempty"`
	Gender            string `json:"gender,omitempty"`
	IssuingCountry    string `json:"issuing_country,omitempty"`
	DeviceID          string `json:"device_id,omitempty"`
	ImageHashCap      string          `json:"image_Hash,omitempty"`
	ImageHashLower    string          `json:"image_hash,omitempty"`
	SODEvidence        json.RawMessage `json:"sod_evidence,omitempty"`
	AirportLDSEvidence json.RawMessage `json:"airport_lds_evidence,omitempty"`
}

func (r RawPassport) EffectiveImageHash() string {
	if s := strings.TrimSpace(r.ImageHashCap); s != "" {
		return s
	}
	return strings.TrimSpace(r.ImageHashLower)
}

// NormalizedPassport mirrors ePass-package's PassportIdentityService::normalizePassport output.
type NormalizedPassport struct {
	DocumentNumber       string
	DocumentNumberLookup string
	MRZKey               string
	MRZKeyLookup         string
	BirthDateMRZ         string
	BirthDateISO         string
	BirthDateLookup      string
	ExpiryDateMRZ        string
	ExpiryDateISO        string
	ExpiryDate           time.Time
	ExpiryDateLookup     string
	GivenNames           string
	Surname              string
	FullName             string
	PlaceOfBirth         string
	HolderProfileLookup  string
	PassportIdentityHash string
	ImageHash            string
	ImageHashLookup      string
	Nationality          string
	Gender               string
	DeviceID             string
}

// IdentityService normalizes MRZ/NFC passport data and derives HMAC-SHA256 lookup tokens.
type IdentityService struct {
	lookupKey []byte
}

// NewIdentityService parses EPASS_PASSPORT_LOOKUP_KEY (supporting "base64:..." prefix like Laravel).
func NewIdentityService(rawKey string) (*IdentityService, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return nil, errors.New("passport identity lookup key is required")
	}
	var keyBytes []byte
	if strings.HasPrefix(trimmed, "base64:") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(trimmed, "base64:"))
		if err != nil || len(decoded) == 0 {
			return nil, fmt.Errorf("invalid base64 lookup key: %w", err)
		}
		keyBytes = decoded
	} else {
		keyBytes = []byte(trimmed)
	}
	return &IdentityService{lookupKey: keyBytes}, nil
}

// LookupHash computes lowercase hex HMAC-SHA256(lookupKey, value).
func (s *IdentityService) LookupHash(value string) string {
	mac := hmac.New(sha256.New, s.lookupKey)
	_, _ = mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

// Normalize validates and normalizes RawPassport fields identically to PassportIdentityService.php.
func (s *IdentityService) Normalize(raw RawPassport, now time.Time) (*NormalizedPassport, error) {
	docNum := NormalizeDocumentNumber(raw.DocumentNumber)
	birthMRZ, birthISO, err := normalizeBirthDate(raw.BirthDate, now.UTC())
	if err != nil {
		return nil, fmt.Errorf("birth_date: %w", err)
	}

	expiryInput := strings.TrimSpace(raw.ExpiryDate)
	if expiryInput == "" {
		expiryInput = strings.TrimSpace(raw.CurrentExpiryDate)
	}
	expiryTime, expiryMRZ, expiryISO, err := normalizeExpiryDate(expiryInput)
	if err != nil {
		return nil, fmt.Errorf("expiry_date: %w", err)
	}

	givenRaw := raw.GivenNames
	if strings.TrimSpace(givenRaw) == "" {
		givenRaw = extractGivenNames(raw.FullName)
	}
	givenNames, err := NormalizeHumanText(givenRaw, "given_names")
	if err != nil {
		return nil, err
	}

	surnameRaw := raw.Surname
	if strings.TrimSpace(surnameRaw) == "" {
		surnameRaw = extractSurname(raw.FullName)
	}
	surname, err := NormalizeHumanText(surnameRaw, "surname")
	if err != nil {
		return nil, err
	}

	placeOfBirth, err := NormalizeHumanText(raw.PlaceOfBirth, "place_of_birth")
	if err != nil {
		return nil, err
	}

	holderProfileLookup := s.LookupHash(strings.Join([]string{surname, givenNames, birthMRZ, placeOfBirth}, "|"))

	var docLookup, mrzKey, mrzLookup string
	if docNum != "" {
		docLookup = s.LookupHash(docNum)
		mrzKey = strings.Join([]string{docNum, birthMRZ, expiryMRZ}, "|")
		mrzLookup = s.LookupHash(mrzKey)
	}

	identityDigest := sha256.Sum256([]byte(holderProfileLookup + "|" + expiryISO))
	imageHash := raw.EffectiveImageHash()
	var imageHashLookup string
	if imageHash != "" {
		imageHashLookup = s.LookupHash(imageHash)
	}

	return &NormalizedPassport{
		DocumentNumber:       docNum,
		DocumentNumberLookup: docLookup,
		MRZKey:               mrzKey,
		MRZKeyLookup:         mrzLookup,
		BirthDateMRZ:         birthMRZ,
		BirthDateISO:         birthISO,
		BirthDateLookup:      s.LookupHash(birthMRZ),
		ExpiryDateMRZ:        expiryMRZ,
		ExpiryDateISO:        expiryISO,
		ExpiryDate:           expiryTime,
		ExpiryDateLookup:     s.LookupHash(expiryISO),
		GivenNames:           givenNames,
		Surname:              surname,
		FullName:             strings.TrimSpace(givenNames + " " + surname),
		PlaceOfBirth:         placeOfBirth,
		HolderProfileLookup:  holderProfileLookup,
		PassportIdentityHash: hex.EncodeToString(identityDigest[:]),
		ImageHash:            imageHash,
		ImageHashLookup:      imageHashLookup,
		Nationality:          strings.ToUpper(strings.TrimSpace(raw.Nationality)),
		Gender:               strings.ToUpper(strings.TrimSpace(raw.Gender)),
		DeviceID:             strings.TrimSpace(raw.DeviceID),
	}, nil
}

// IsExpiryStillValid returns true if expiryDate (end of UTC day) is after now.
func IsExpiryStillValid(expiryDate time.Time, now time.Time) bool {
	endOfDay := time.Date(expiryDate.Year(), expiryDate.Month(), expiryDate.Day(), 23, 59, 59, 999999999, time.UTC)
	return endOfDay.After(now.UTC())
}

func NormalizeDocumentNumber(val string) string {
	s := strings.ToUpper(strings.TrimSpace(val))
	s = multiSpaceRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "<", "")
	return s
}

func NormalizeHumanText(val, field string) (string, error) {
	s := strings.TrimSpace(val)
	if s == "" {
		return "", fmt.Errorf("missing %s", field)
	}
	s = strings.ReplaceAll(s, "<", " ")
	s = multiSpaceRe.ReplaceAllString(s, " ")
	s = toASCIIUpper(s)
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("missing %s", field)
	}
	return s, nil
}

func toASCIIUpper(s string) string {
	decomposed := norm.NFKD.String(s)
	var b strings.Builder
	b.Grow(len(decomposed))
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		switch r {
		case 'ß':
			b.WriteString("SS")
			continue
		case 'Æ', 'æ':
			b.WriteString("AE")
			continue
		case 'Ø', 'ø':
			b.WriteRune('O')
			continue
		case 'Ł', 'ł':
			b.WriteRune('L')
			continue
		}
		if r <= unicode.MaxASCII {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	return b.String()
}

func normalizeBirthDate(raw string, now time.Time) (mrz string, iso string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", errors.New("missing birth_date")
	}
	if len(s) == 6 && isDigits(s) {
		yy := int(s[0]-'0')*10 + int(s[1]-'0')
		mm := int(s[2]-'0')*10 + int(s[3]-'0')
		dd := int(s[4]-'0')*10 + int(s[5]-'0')
		curYY := now.Year() % 100
		year := 1900 + yy
		if yy <= curYY {
			year = 2000 + yy
		}
		t := time.Date(year, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
		if t.Year() != year || int(t.Month()) != mm || t.Day() != dd {
			return "", "", fmt.Errorf("invalid yymmdd birth_date %q", s)
		}
		return s, t.Format("2006-01-02"), nil
	}
	t, err := parseCalendarDate(s)
	if err != nil {
		return "", "", err
	}
	return t.Format("060102"), t.Format("2006-01-02"), nil
}

func normalizeExpiryDate(raw string) (t time.Time, mrz string, iso string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, "", "", errors.New("missing expiry_date")
	}
	if len(s) == 6 && isDigits(s) {
		yy := int(s[0]-'0')*10 + int(s[1]-'0')
		mm := int(s[2]-'0')*10 + int(s[3]-'0')
		dd := int(s[4]-'0')*10 + int(s[5]-'0')
		year := 2000 + yy
		parsed := time.Date(year, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
		if parsed.Year() != year || int(parsed.Month()) != mm || parsed.Day() != dd {
			return time.Time{}, "", "", fmt.Errorf("invalid yymmdd expiry_date %q", s)
		}
		return parsed, s, parsed.Format("2006-01-02"), nil
	}
	parsed, err := parseCalendarDate(s)
	if err != nil {
		return time.Time{}, "", "", err
	}
	return parsed, parsed.Format("060102"), parsed.Format("2006-01-02"), nil
}

func parseCalendarDate(s string) (time.Time, error) {
	if len(s) == 8 && isDigits(s) {
		if t, err := time.ParseInLocation("20060102", s, time.UTC); err == nil {
			return t, nil
		}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid date %q", s)
}

func extractGivenNames(fullName string) string {
	parts := strings.Fields(strings.TrimSpace(fullName))
	if len(parts) <= 1 {
		return strings.TrimSpace(fullName)
	}
	return strings.Join(parts[1:], " ")
}

func extractSurname(fullName string) string {
	parts := strings.Fields(strings.TrimSpace(fullName))
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
