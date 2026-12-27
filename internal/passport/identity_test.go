package passport

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestIdentityNormalizationAndHashes(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	svc, err := NewIdentityService("base64:" + key)
	if err != nil {
		t.Fatalf("NewIdentityService: %v", err)
	}

	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	norm, err := svc.Normalize(RawPassport{
		DocumentNumber: " p123 456<7 ",
		BirthDate:      "900115",
		ExpiryDate:     "2035-12-31",
		Surname:        "ghazali<",
		GivenNames:     "mohamed   ali",
		PlaceOfBirth:   "takhemaret",
		ImageHashCap:   "3491e4b93c7491fc09f460e2a9f0c4e42921a1e9a15d6ea6e86a18c3f53f904a",
		Nationality:    "dza",
		Gender:         "m",
	}, now)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	if norm.DocumentNumber != "P1234567" {
		t.Fatalf("expected P1234567, got %q", norm.DocumentNumber)
	}
	if norm.BirthDateISO != "1990-01-15" || norm.BirthDateMRZ != "900115" {
		t.Fatalf("unexpected birth date: iso=%s mrz=%s", norm.BirthDateISO, norm.BirthDateMRZ)
	}
	if norm.ExpiryDateISO != "2035-12-31" || norm.ExpiryDateMRZ != "351231" {
		t.Fatalf("unexpected expiry date: iso=%s mrz=%s", norm.ExpiryDateISO, norm.ExpiryDateMRZ)
	}
	if norm.Surname != "GHAZALI" || norm.GivenNames != "MOHAMED ALI" || norm.PlaceOfBirth != "TAKHEMARET" {
		t.Fatalf("unexpected normalized names: %#v", norm)
	}
	if !IsExpiryStillValid(norm.ExpiryDate, now) {
		t.Fatal("expected 2035-12-31 passport to be valid in 2026")
	}

	// Same holder renewing passport (new doc number + new expiry) must produce identical HolderProfileLookup
	renewed, err := svc.Normalize(RawPassport{
		DocumentNumber: "P9999999",
		BirthDate:      "1990-01-15",
		ExpiryDate:     "2040-06-01",
		Surname:        "GHAZALI",
		GivenNames:     "MOHAMED ALI",
		PlaceOfBirth:   "TAKHEMARET",
		ImageHashLower: "new-face-hash",
	}, now)
	if err != nil {
		t.Fatalf("Normalize renewed: %v", err)
	}

	if renewed.HolderProfileLookup != norm.HolderProfileLookup {
		t.Fatal("holder profile lookup must remain stable across passport renewal")
	}
	if renewed.DocumentNumberLookup == norm.DocumentNumberLookup {
		t.Fatal("document number lookup must change on renewal")
	}
	if renewed.PassportIdentityHash == norm.PassportIdentityHash {
		t.Fatal("passport identity hash must change when expiry changes")
	}
}
