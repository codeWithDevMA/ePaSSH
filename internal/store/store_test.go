package store

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/ghazali/epassh/internal/crypto"
	"github.com/ghazali/epassh/internal/passport"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	lookupKey := make([]byte, 32)
	masterKey := make([]byte, 32)
	salt := make([]byte, 32)
	_, _ = rand.Read(lookupKey)
	_, _ = rand.Read(masterKey)
	_, _ = rand.Read(salt)

	idSvc, err := passport.NewIdentityService("base64:" + base64.StdEncoding.EncodeToString(lookupKey))
	if err != nil {
		t.Fatal(err)
	}
	fe, err := crypto.NewFieldEncryptor(
		base64.StdEncoding.EncodeToString(masterKey),
		base64.StdEncoding.EncodeToString(salt),
	)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Open(":memory:", idSvc, fe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func samplePassport() passport.RawPassport {
	return passport.RawPassport{
		DocumentNumber: "P1234567",
		BirthDate:      "900115",
		ExpiryDate:     "2035-12-31",
		Surname:        "GHAZALI",
		GivenNames:     "MOHAMED",
		PlaceOfBirth:   "TAKHEMARET",
		Nationality:    "DZA",
		Gender:         "M",
		ImageHashCap:   "3491e4b93c7491fc09f460e2a9f0c4e42921a1e9a15d6ea6e86a18c3f53f904a",
	}
}

func TestStoreLifecycleRegisterLoginUpdateDelete(t *testing.T) {
	st := testStore(t)

	// 1. Invite-gated registration rejects missing invite when allowOpenRegistration=false.
	_, _, err := st.Register(samplePassport(), "alice", "", false, false, time.Hour)
	var domErr *DomainError
	if !errors.As(err, &domErr) || domErr.Code != "REGISTRATION_INVITE_REQUIRED" {
		t.Fatalf("expected REGISTRATION_INVITE_REQUIRED, got %v", err)
	}

	invite, err := st.CreateInvite("alice", 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	user, tok1, err := st.Register(samplePassport(), "alice", invite, false, false, time.Hour)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if user.Surname != "GHAZALI" || len(user.SSHUsernames) != 1 || user.SSHUsernames[0] != "alice" {
		t.Fatalf("unexpected registered user: %#v", user)
	}

	// Verify DB columns on disk are actually encrypted (not plaintext).
	var rawSurname, rawDEK string
	if err := st.db.QueryRow(`SELECT surname, encrypted_dek FROM epass_users WHERE uuid = ?`, user.UUID).Scan(&rawSurname, &rawDEK); err != nil {
		t.Fatal(err)
	}
	if rawSurname == "GHAZALI" || rawDEK == "" {
		t.Fatalf("expected encrypted surname and non-empty wrapped DEK in DB")
	}

	// Invite cannot be reused.
	if _, _, err := st.Register(samplePassport(), "alice", invite, false, false, time.Hour); !errors.As(err, &domErr) || domErr.Code != "INVITE_USED" {
		t.Fatalf("expected INVITE_USED, got %v", err)
	}

	// Single-account enforcement: same passport cannot register a second SSH user, and a second passport cannot take "alice".
	if _, _, err := st.Register(samplePassport(), "bob", "", true, false, time.Hour); !errors.As(err, &domErr) || domErr.Code != "PASSPORT_ALREADY_REGISTERED" {
		t.Fatalf("expected PASSPORT_ALREADY_REGISTERED for second registration, got %v", err)
	}
	other := samplePassport()
	other.DocumentNumber = "P5554443"
	other.Surname = "OTHER"
	other.ImageHashCap = "9991e4b93c7491fc09f460e2a9f0c4e42921a1e9a15d6ea6e86a18c3f53f904b"
	if _, _, err := st.Register(other, "alice", "", true, false, time.Hour); !errors.As(err, &domErr) || domErr.Code != "SSH_USER_ALREADY_REGISTERED" {
		t.Fatalf("expected SSH_USER_ALREADY_REGISTERED for taken SSH username, got %v", err)
	}

	// 2. Login fails for unmapped SSH user "root", succeeds for "alice".
	if _, _, err := st.Login(samplePassport(), "root", false, time.Hour); !errors.As(err, &domErr) || domErr.Code != "HOST_USER_NOT_LINKED" {
		t.Fatalf("expected HOST_USER_NOT_LINKED, got %v", err)
	}

	loggedUser, tok2, err := st.Login(samplePassport(), "alice", false, time.Hour)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if loggedUser.UUID != user.UUID || tok2 == "" {
		t.Fatalf("unexpected login result")
	}
	if _, err := st.ValidateSessionToken(tok2); err != nil {
		t.Fatalf("ValidateSessionToken: %v", err)
	}

	// 3. Passport renewal fails on Login until UpdatePassport is run.
	renewed := samplePassport()
	renewed.DocumentNumber = "P9998887"
	renewed.ExpiryDate = "2040-05-20"

	if _, _, err := st.Login(renewed, "alice", false, time.Hour); !errors.As(err, &domErr) || domErr.Code != "PASSPORT_UPDATE_REQUIRED" {
		t.Fatalf("expected PASSPORT_UPDATE_REQUIRED, got %v", err)
	}

	// Target-user update guard blocks updating a user you do not own.
	if _, err := st.UpdatePassport(renewed, "", "bob", false); !errors.As(err, &domErr) || domErr.Code != "PASSPORT_UPDATE_UNAUTHORIZED" {
		t.Fatalf("expected PASSPORT_UPDATE_UNAUTHORIZED for wrong user, got %v", err)
	}

	// UpdatePassport rotates DEK, updates document/expiry, and revokes all active tokens.
	if _, err := st.UpdatePassport(renewed, user.UUID, "alice", false); err != nil {
		t.Fatalf("UpdatePassport: %v", err)
	}
	if _, err := st.ValidateSessionToken(tok1); err == nil {
		t.Fatal("expected tok1 revoked after UpdatePassport")
	}
	if _, err := st.ValidateSessionToken(tok2); err == nil {
		t.Fatal("expected tok2 revoked after UpdatePassport")
	}

	var newDEK string
	if err := st.db.QueryRow(`SELECT encrypted_dek FROM epass_users WHERE uuid = ?`, user.UUID).Scan(&newDEK); err != nil {
		t.Fatal(err)
	}
	if newDEK == rawDEK {
		t.Fatal("expected DEK rotation on UpdatePassport")
	}

	// Old passport must now fail login; renewed passport succeeds.
	if _, _, err := st.Login(samplePassport(), "alice", false, time.Hour); err == nil {
		t.Fatal("old passport should not login after update")
	}
	if _, tok3, err := st.Login(renewed, "alice", false, time.Hour); err != nil || tok3 == "" {
		t.Fatalf("renewed passport login failed: %v", err)
	}

	// 4. DeleteAccount requires matching holder & session UUID, then wipes user & sessions.
	if err := st.VerifyAndDeleteAccount(renewed, "wrong-uuid"); !errors.As(err, &domErr) || domErr.Code != "SESSION_PASSPORT_MISMATCH" {
		t.Fatalf("expected SESSION_PASSPORT_MISMATCH, got %v", err)
	}
	if err := st.VerifyAndDeleteAccount(renewed, user.UUID); err != nil {
		t.Fatalf("VerifyAndDeleteAccount: %v", err)
	}
	if _, err := st.GetUserByUUID(user.UUID); !errors.As(err, &domErr) || domErr.Code != "USER_NOT_FOUND" {
		t.Fatalf("expected USER_NOT_FOUND after deletion, got %v", err)
	}
}

func TestFreshResetRequiresActiveEpassSession(t *testing.T) {
	st := testStore(t)
	var domErr *DomainError

	// 1. Fresh reset fails on empty datastore (no active ePassh session).
	if _, err := st.FreshResetIfLoggedIn("alice", "alice", 10*time.Minute); !errors.As(err, &domErr) || domErr.Code != "EPASS_SESSION_REQUIRED" {
		t.Fatalf("expected EPASS_SESSION_REQUIRED when empty, got %v", err)
	}

	user, tok, err := st.Register(samplePassport(), "alice", "", true, false, time.Hour)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// 2. Wrong user or logged-out session cannot trigger fresh reset.
	if _, err := st.FreshResetIfLoggedIn("bob", "", 10*time.Minute); !errors.As(err, &domErr) || domErr.Code != "EPASS_SESSION_REQUIRED" {
		t.Fatalf("expected EPASS_SESSION_REQUIRED for non-logged-in user bob, got %v", err)
	}
	if err := st.RevokeSessionToken(tok); err != nil {
		t.Fatal(err)
	}
	if _, err := st.FreshResetIfLoggedIn("alice", "", 10*time.Minute); !errors.As(err, &domErr) || domErr.Code != "EPASS_SESSION_REQUIRED" {
		t.Fatalf("expected EPASS_SESSION_REQUIRED after logout, got %v", err)
	}

	// 3. Re-login cleanly -> FreshResetIfLoggedIn succeeds, wipes old user, and seeds invite.
	_, tok2, err := st.Login(samplePassport(), "alice", false, time.Hour)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	seedInvite, err := st.FreshResetIfLoggedIn("alice", "newceo", 15*time.Minute)
	if err != nil {
		t.Fatalf("FreshResetIfLoggedIn: %v", err)
	}
	if seedInvite == "" {
		t.Fatal("expected seeded invite token from FreshResetIfLoggedIn")
	}
	if _, err := st.GetUserByUUID(user.UUID); !errors.As(err, &domErr) || domErr.Code != "USER_NOT_FOUND" {
		t.Fatalf("expected old user wiped after fresh, got %v", err)
	}
	if _, err := st.ValidateSessionToken(tok2); err == nil {
		t.Fatal("expected active session revoked after fresh")
	}

	// Seeded invite works for new account registration cleanly.
	other := samplePassport()
	other.DocumentNumber = "P9876543"
	other.Surname = "NEWCEO"
	other.ImageHashCap = "7771e4b93c7491fc09f460e2a9f0c4e42921a1e9a15d6ea6e86a18c3f53f904b"
	if _, _, err := st.Register(other, "", seedInvite, false, false, time.Hour); err != nil {
		t.Fatalf("Register with fresh seeded invite failed: %v", err)
	}
}
