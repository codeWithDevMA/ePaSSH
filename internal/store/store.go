package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghazali/epassh/internal/crypto"
	"github.com/ghazali/epassh/internal/passport"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// DomainError carries HTTP status and machine-readable code matching ePass-package.
type DomainError struct {
	Status  int
	Code    string
	Message string
}

func (e *DomainError) Error() string {
	return e.Message
}

type UserRecord struct {
	UUID                  string
	Surname               string
	GivenNames            string
	PlaceOfBirth          string
	BirthDate             string
	CurrentExpiryDate     string
	Nationality           string
	Gender                string
	DeviceID              string
	ImageHash             string
	EpassRegisteredAt     string
	LinkedAccountsCount   int
	SODEvidence           string
	SODVerificationRecord string
	SODSignatureValid     bool
	CSCAOutcome           string
	AAStatus              string
	AssuranceLevel        string
	DeviceKeyAttestation  string
	PassportDedupeID      string
	DedupeKind            string
	EvidenceVerifiedAt    string
	SSHUsernames          []string
	CreatedAt             int64
	UpdatedAt             int64
}

type SessionRecord struct {
	EpassUUID   string
	SSHUsername string
	ExpiresAt   int64
}

type Store struct {
	db       *sql.DB
	identity *passport.IdentityService
	fieldEnc *crypto.FieldEncryptor
	nowFn    func() time.Time
}

func Open(dbPath string, identity *passport.IdentityService, fieldEnc *crypto.FieldEncryptor) (*Store, error) {
	if identity == nil {
		return nil, errors.New("identity service is required")
	}
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open datastore: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{
		db:       db,
		identity: identity,
		fieldEnc: fieldEnc,
		nowFn:    time.Now,
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA busy_timeout = 5000;`,
		`CREATE TABLE IF NOT EXISTS epass_users (
			uuid TEXT PRIMARY KEY,
			document_number_hash TEXT,
			current_document_number_lookup TEXT,
			current_mrz_key_lookup TEXT,
			holder_profile_lookup TEXT,
			nationality TEXT,
			gender TEXT,
			surname TEXT,
			given_names TEXT,
			place_of_birth TEXT,
			birth_date TEXT,
			current_expiry_date TEXT,
			device_id TEXT,
			epass_registered_at DATETIME,
			linked_accounts_count INTEGER NOT NULL DEFAULT 0,
			passport_identity_hash TEXT,
			image_hash TEXT,
			image_hash_lookup TEXT,
			encrypted_dek TEXT,
			sod_evidence TEXT,
			sod_verification_record TEXT,
			sod_signature_valid INTEGER NOT NULL DEFAULT 0,
			csca_outcome TEXT NOT NULL DEFAULT 'pending',
			aa_status TEXT NOT NULL DEFAULT 'absent',
			assurance_level TEXT NOT NULL DEFAULT 'unverified',
			device_public_key TEXT,
			device_key_attestation TEXT NOT NULL DEFAULT 'none',
			passport_dedupe_id TEXT,
			dedupe_kind TEXT,
			sod_retention_expires_at DATETIME,
			evidence_verified_at DATETIME,
			created_at DATETIME,
			updated_at DATETIME
		);`,
		`CREATE TABLE IF NOT EXISTS epass_ssh_mappings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			epass_uuid TEXT NOT NULL UNIQUE REFERENCES epass_users(uuid) ON DELETE CASCADE,
			ssh_username TEXT NOT NULL UNIQUE,
			created_at INTEGER NOT NULL
		);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_epass_ssh_mappings_uuid ON epass_ssh_mappings(epass_uuid);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_epass_ssh_mappings_user ON epass_ssh_mappings(ssh_username);`,
		`CREATE TABLE IF NOT EXISTS epass_sessions (
			token_hash TEXT PRIMARY KEY,
			epass_uuid TEXT NOT NULL REFERENCES epass_users(uuid) ON DELETE CASCADE,
			ssh_username TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_epass_sessions_user ON epass_sessions(epass_uuid);`,
		`CREATE TABLE IF NOT EXISTS epass_invites (
			token_hash TEXT PRIMARY KEY,
			ssh_username TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER,
			created_at INTEGER NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate datastore: %w", err)
		}
	}
	if err := s.migrateEpassUsersTable(); err != nil {
		return fmt.Errorf("migrate epass_users: %w", err)
	}
	idxStmts := []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_epass_users_passport_identity_hash ON epass_users(passport_identity_hash);`,
		`CREATE INDEX IF NOT EXISTS idx_epass_users_doc_num_lookup ON epass_users(current_document_number_lookup);`,
		`CREATE INDEX IF NOT EXISTS idx_epass_users_mrz_key_lookup ON epass_users(current_mrz_key_lookup);`,
		`CREATE INDEX IF NOT EXISTS idx_epass_users_holder_profile_lookup ON epass_users(holder_profile_lookup);`,
		`CREATE INDEX IF NOT EXISTS idx_epass_users_image_hash_lookup ON epass_users(image_hash_lookup);`,
		`CREATE INDEX IF NOT EXISTS idx_epass_users_passport_dedupe_id ON epass_users(passport_dedupe_id);`,
	}
	for _, stmt := range idxStmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate epass_users indexes: %w", err)
		}
	}
	return nil
}

func (s *Store) migrateEpassUsersTable() error {
	rows, err := s.db.Query(`PRAGMA table_info(epass_users)`)
	if err != nil {
		return err
	}
	cols := make(map[string]string)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		cols[strings.ToLower(name)] = strings.ToUpper(colType)
	}
	_ = rows.Close()

	needsRebuild := false
	requiredCols := []string{
		"epass_registered_at", "linked_accounts_count", "sod_evidence", "sod_verification_record",
		"sod_signature_valid", "csca_outcome", "aa_status", "assurance_level",
		"device_public_key", "device_key_attestation", "passport_dedupe_id", "dedupe_kind",
		"sod_retention_expires_at", "evidence_verified_at",
	}
	for _, c := range requiredCols {
		if _, ok := cols[c]; !ok {
			needsRebuild = true
			break
		}
	}
	if cols["created_at"] == "INTEGER" || cols["updated_at"] == "INTEGER" {
		needsRebuild = true
	}

	if !needsRebuild {
		idxRows, err := s.db.Query(`PRAGMA index_list(epass_users)`)
		if err != nil {
			return err
		}
		for idxRows.Next() {
			var seq int
			var name string
			var unique int
			var origin string
			var partial int
			if err := idxRows.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
				_ = idxRows.Close()
				return err
			}
			// Legacy inline UNIQUE constraints on lookup columns created sqlite_autoindex_epass_users_*
			if unique == 1 && strings.HasPrefix(name, "sqlite_autoindex_epass_users_") {
				needsRebuild = true
				break
			}
		}
		_ = idxRows.Close()
	}

	if !needsRebuild {
		return nil
	}

	if _, err := s.db.Exec(`PRAGMA foreign_keys = OFF;`); err != nil {
		return err
	}
	defer func() { _, _ = s.db.Exec(`PRAGMA foreign_keys = ON;`) }()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.Exec(`CREATE TABLE epass_users_new (
		uuid TEXT PRIMARY KEY,
		document_number_hash TEXT,
		current_document_number_lookup TEXT,
		current_mrz_key_lookup TEXT,
		holder_profile_lookup TEXT,
		nationality TEXT,
		gender TEXT,
		surname TEXT,
		given_names TEXT,
		place_of_birth TEXT,
		birth_date TEXT,
		current_expiry_date TEXT,
		device_id TEXT,
		epass_registered_at DATETIME,
		linked_accounts_count INTEGER NOT NULL DEFAULT 0,
		passport_identity_hash TEXT,
		image_hash TEXT,
		image_hash_lookup TEXT,
		encrypted_dek TEXT,
		sod_evidence TEXT,
		sod_verification_record TEXT,
		sod_signature_valid INTEGER NOT NULL DEFAULT 0,
		csca_outcome TEXT NOT NULL DEFAULT 'pending',
		aa_status TEXT NOT NULL DEFAULT 'absent',
		assurance_level TEXT NOT NULL DEFAULT 'unverified',
		device_public_key TEXT,
		device_key_attestation TEXT NOT NULL DEFAULT 'none',
		passport_dedupe_id TEXT,
		dedupe_kind TEXT,
		sod_retention_expires_at DATETIME,
		evidence_verified_at DATETIME,
		created_at DATETIME,
		updated_at DATETIME
	);`)
	if err != nil {
		return err
	}

	_, err = tx.Exec(`INSERT INTO epass_users_new (
		uuid, document_number_hash, current_document_number_lookup, current_mrz_key_lookup,
		holder_profile_lookup, nationality, gender, surname, given_names, place_of_birth,
		birth_date, current_expiry_date, device_id, epass_registered_at, linked_accounts_count,
		passport_identity_hash, image_hash, image_hash_lookup, encrypted_dek,
		created_at, updated_at
	)
	SELECT
		uuid, document_number_hash, current_document_number_lookup, current_mrz_key_lookup,
		holder_profile_lookup, nationality, gender, surname, given_names, place_of_birth,
		birth_date, current_expiry_date, device_id,
		CASE WHEN typeof(created_at) = 'integer' THEN strftime('%Y-%m-%dT%H:%M:%SZ', created_at, 'unixepoch') ELSE created_at END,
		COALESCE((SELECT COUNT(*) FROM epass_ssh_mappings m WHERE m.epass_uuid = epass_users.uuid), 0),
		passport_identity_hash, image_hash, image_hash_lookup, encrypted_dek,
		CASE WHEN typeof(created_at) = 'integer' THEN strftime('%Y-%m-%dT%H:%M:%SZ', created_at, 'unixepoch') ELSE created_at END,
		CASE WHEN typeof(updated_at) = 'integer' THEN strftime('%Y-%m-%dT%H:%M:%SZ', updated_at, 'unixepoch') ELSE updated_at END
	FROM epass_users;`)
	if err != nil {
		return err
	}

	if _, err := tx.Exec(`DROP TABLE epass_users;`); err != nil {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE epass_users_new RENAME TO epass_users;`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, _ = s.db.Exec(`PRAGMA foreign_key_check;`)
	return nil
}

// CreateInvite generates a single-use enrollment token bound to sshUsername.
func (s *Store) CreateInvite(sshUsername string, ttl time.Duration) (string, error) {
	u := strings.TrimSpace(sshUsername)
	if u == "" {
		return "", errors.New("ssh username is required for invite")
	}
	plain, err := randomHex(24)
	if err != nil {
		return "", err
	}
	now := s.nowFn().UTC().Unix()
	exp := now + int64(ttl.Seconds())
	_, err = s.db.Exec(
		`INSERT INTO epass_invites(token_hash, ssh_username, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		sha256Hex(plain), u, exp, now,
	)
	if err != nil {
		return "", err
	}
	return plain, nil
}

// EvidenceInput carries optional evaluated EF.SOD / LDS evidence for registration persistence.
type EvidenceInput struct {
	SODEvidenceJSON           string
	SODVerificationRecordJSON string
	SODSignatureValid         bool
	CSCAOutcome               string
	AAStatus                  string
	AssuranceLevel            string
	DeviceKeyAttestation      string
	EvidenceVerifiedAt        string
}

func (s *Store) Register(
	raw passport.RawPassport,
	requestedSSHUser string,
	inviteToken string,
	allowOpenRegistration bool,
	allowExpired bool,
	sessionTTL time.Duration,
) (*UserRecord, string, error) {
	return s.RegisterWithEvidence(raw, requestedSSHUser, inviteToken, allowOpenRegistration, allowExpired, sessionTTL, nil)
}

func (s *Store) RegisterWithEvidence(
	raw passport.RawPassport,
	requestedSSHUser string,
	inviteToken string,
	allowOpenRegistration bool,
	allowExpired bool,
	sessionTTL time.Duration,
	ev *EvidenceInput,
) (*UserRecord, string, error) {
	now := s.nowFn().UTC()
	norm, err := s.identity.Normalize(raw, now)
	if err != nil {
		return nil, "", &DomainError{Status: 422, Code: "INVALID_PASSPORT_PAYLOAD", Message: err.Error()}
	}
	if norm.ImageHash == "" {
		return nil, "", &DomainError{Status: 422, Code: "IMAGE_HASH_REQUIRED", Message: "Biometric image hash is required for registration."}
	}
	if norm.DocumentNumber == "" {
		return nil, "", &DomainError{Status: 422, Code: "DOCUMENT_NUMBER_REQUIRED", Message: "Document number is required for registration."}
	}
	if !allowExpired && !passport.IsExpiryStillValid(norm.ExpiryDate, now) {
		return nil, "", &DomainError{Status: 422, Code: "PASSPORT_EXPIRED", Message: "Expired passports cannot be registered."}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()

	effectiveSSHUser := strings.TrimSpace(requestedSSHUser)
	if trimmedInvite := strings.TrimSpace(inviteToken); trimmedInvite != "" {
		var inviteUser string
		var expiresAt int64
		var usedAt sql.NullInt64
		err := tx.QueryRow(
			`SELECT ssh_username, expires_at, used_at FROM epass_invites WHERE token_hash = ?`,
			sha256Hex(trimmedInvite),
		).Scan(&inviteUser, &expiresAt, &usedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", &DomainError{Status: 403, Code: "INVITE_INVALID", Message: "Enrollment invite token is invalid."}
		}
		if err != nil {
			return nil, "", err
		}
		if usedAt.Valid {
			return nil, "", &DomainError{Status: 409, Code: "INVITE_USED", Message: "Enrollment invite token has already been used."}
		}
		if expiresAt < now.Unix() {
			return nil, "", &DomainError{Status: 410, Code: "INVITE_EXPIRED", Message: "Enrollment invite token has expired."}
		}
		if effectiveSSHUser != "" && effectiveSSHUser != inviteUser {
			return nil, "", &DomainError{Status: 403, Code: "INVITE_USER_MISMATCH", Message: "Invite token does not authorize this SSH user."}
		}
		effectiveSSHUser = inviteUser
		if _, err := tx.Exec(`UPDATE epass_invites SET used_at = ? WHERE token_hash = ?`, now.Unix(), sha256Hex(trimmedInvite)); err != nil {
			return nil, "", err
		}
	} else if !allowOpenRegistration {
		return nil, "", &DomainError{Status: 403, Code: "REGISTRATION_INVITE_REQUIRED", Message: "Open registration is disabled. Provide an invite token from epassh-server invite."}
	}

	if effectiveSSHUser == "" {
		return nil, "", &DomainError{Status: 422, Code: "SSH_USER_REQUIRED", Message: "Target SSH username is required for registration."}
	}

	existing, err := s.findUserByHolderTx(tx, norm.HolderProfileLookup)
	if err != nil {
		return nil, "", err
	}
	if existing != nil {
		return nil, "", &DomainError{
			Status:  409,
			Code:    "PASSPORT_ALREADY_REGISTERED",
			Message: "This passport is already registered to an account. Multiple registrations are not allowed.",
		}
	}

	var existingOwner string
	err = tx.QueryRow(`SELECT epass_uuid FROM epass_ssh_mappings WHERE ssh_username = ?`, effectiveSSHUser).Scan(&existingOwner)
	if err == nil {
		return nil, "", &DomainError{
			Status:  409,
			Code:    "SSH_USER_ALREADY_REGISTERED",
			Message: "SSH account is already bound to a registered passport. Multiple registrations are not allowed.",
		}
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}

	if err := s.ensureOwnershipAvailableTx(tx, norm, ""); err != nil {
		return nil, "", err
	}
	docHash, err := bcrypt.GenerateFromPassword([]byte(norm.DocumentNumber), bcrypt.DefaultCost)
	if err != nil {
		return nil, "", err
	}

	userUUID := uuid.NewString()
	stored, wrappedDEK, err := s.encryptUserFields(norm)
	if err != nil {
		return nil, "", err
	}

	nowStr := now.UTC().Format(time.RFC3339)
	var sodEvidence, sodRecord, evidenceVerifiedAt string
	var sodSigInt int
	cscaOutcome, aaStatus, assuranceLevel, devAttest := "pending", "absent", "unverified", "none"
	if ev != nil {
		sodEvidence = ev.SODEvidenceJSON
		sodRecord = ev.SODVerificationRecordJSON
		if ev.SODSignatureValid {
			sodSigInt = 1
		}
		if strings.TrimSpace(ev.CSCAOutcome) != "" {
			cscaOutcome = ev.CSCAOutcome
		}
		if strings.TrimSpace(ev.AAStatus) != "" {
			aaStatus = ev.AAStatus
		}
		if strings.TrimSpace(ev.AssuranceLevel) != "" {
			assuranceLevel = ev.AssuranceLevel
		}
		if strings.TrimSpace(ev.DeviceKeyAttestation) != "" {
			devAttest = ev.DeviceKeyAttestation
		}
		evidenceVerifiedAt = ev.EvidenceVerifiedAt
	}
	_, err = tx.Exec(`
		INSERT INTO epass_users(
			uuid, document_number_hash, current_document_number_lookup, current_mrz_key_lookup,
			holder_profile_lookup, passport_identity_hash, image_hash_lookup,
			current_expiry_date, birth_date, surname, given_names, place_of_birth,
			nationality, gender, device_id, image_hash, encrypted_dek,
			sod_evidence, sod_verification_record, sod_signature_valid,
			csca_outcome, aa_status, assurance_level, device_key_attestation, evidence_verified_at,
			epass_registered_at, linked_accounts_count, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		userUUID, string(docHash), nullStr(norm.DocumentNumberLookup), nullStr(norm.MRZKeyLookup),
		norm.HolderProfileLookup, norm.PassportIdentityHash, nullStr(norm.ImageHashLookup),
		stored["current_expiry_date"], stored["birth_date"], stored["surname"], stored["given_names"], stored["place_of_birth"],
		nullStr(stored["nationality"]), nullStr(stored["gender"]), nullStr(stored["device_id"]), nullStr(stored["image_hash"]),
		nullStr(wrappedDEK), nullStr(sodEvidence), nullStr(sodRecord), sodSigInt,
		cscaOutcome, aaStatus, assuranceLevel, devAttest, nullStr(evidenceVerifiedAt),
		nowStr, nowStr, nowStr,
	)
	if err != nil {
		return nil, "", mapConstraintConflict(err)
	}

	if _, err := tx.Exec(
		`INSERT INTO epass_ssh_mappings(epass_uuid, ssh_username, created_at) VALUES (?, ?, ?)`,
		userUUID, effectiveSSHUser, now.Unix(),
	); err != nil {
		return nil, "", mapConstraintConflict(err)
	}

	plainSessionToken, err := s.issueSessionTx(tx, userUUID, effectiveSSHUser, now, sessionTTL)
	if err != nil {
		return nil, "", err
	}

	if err := tx.Commit(); err != nil {
		return nil, "", err
	}

	rec, err := s.GetUserByUUID(userUUID)
	if err != nil {
		return nil, "", err
	}
	return rec, plainSessionToken, nil
}

func (s *Store) Login(
	raw passport.RawPassport,
	targetSSHUser string,
	allowExpired bool,
	sessionTTL time.Duration,
) (*UserRecord, string, error) {
	now := s.nowFn().UTC()
	norm, err := s.identity.Normalize(raw, now)
	if err != nil {
		return nil, "", &DomainError{Status: 422, Code: "INVALID_PASSPORT_PAYLOAD", Message: err.Error()}
	}
	if norm.ImageHash == "" {
		return nil, "", &DomainError{Status: 422, Code: "IMAGE_HASH_REQUIRED", Message: "Biometric image hash is required for login."}
	}
	if !allowExpired && !passport.IsExpiryStillValid(norm.ExpiryDate, now) {
		return nil, "", &DomainError{Status: 422, Code: "PASSPORT_EXPIRED", Message: "This passport is expired."}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()

	rowUser, err := s.findUserByHolderTx(tx, norm.HolderProfileLookup)
	if err != nil {
		return nil, "", err
	}
	if rowUser == nil {
		return nil, "", &DomainError{Status: 401, Code: "INVALID_PASSPORT_CREDENTIALS", Message: "Invalid passport credentials."}
	}

	if rowUser.currentExpiryDate != norm.ExpiryDateISO {
		return nil, "", &DomainError{
			Status:  409,
			Code:    "PASSPORT_UPDATE_REQUIRED",
			Message: "This looks like the same holder with a renewed passport. Use -updatepassport first, then log in again.",
		}
	}
	if rowUser.imageHash != "" && subtle.ConstantTimeCompare([]byte(rowUser.imageHash), []byte(norm.ImageHash)) != 1 {
		return nil, "", &DomainError{
			Status:  401,
			Code:    "BIOMETRIC_MISMATCH",
			Message: "Biometric identity mismatch. Please use the original phone or update your passport.",
		}
	}
	if norm.DocumentNumber == "" || bcrypt.CompareHashAndPassword([]byte(rowUser.documentNumberHash), []byte(norm.DocumentNumber)) != nil {
		return nil, "", &DomainError{Status: 401, Code: "INVALID_PASSPORT_CREDENTIALS", Message: "Invalid passport credentials."}
	}

	sshUser := strings.TrimSpace(targetSSHUser)
	if sshUser == "" {
		mappings, err := s.getMappingsTx(tx, rowUser.uuid)
		if err != nil {
			return nil, "", err
		}
		if len(mappings) == 0 {
			return nil, "", &DomainError{Status: 403, Code: "HOST_USER_NOT_LINKED", Message: "This ePass is not linked to any SSH user."}
		}
		sshUser = mappings[0]
	} else {
		var exists int
		err := tx.QueryRow(
			`SELECT 1 FROM epass_ssh_mappings WHERE epass_uuid = ? AND ssh_username = ?`,
			rowUser.uuid, sshUser,
		).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", &DomainError{Status: 403, Code: "HOST_USER_NOT_LINKED", Message: "This ePass is not authorized for SSH user " + sshUser + "."}
		}
		if err != nil {
			return nil, "", err
		}
	}

	plainSessionToken, err := s.issueSessionTx(tx, rowUser.uuid, sshUser, now, sessionTTL)
	if err != nil {
		return nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}

	rec, err := s.GetUserByUUID(rowUser.uuid)
	if err != nil {
		return nil, "", err
	}
	return rec, plainSessionToken, nil
}

func (s *Store) UpdatePassport(raw passport.RawPassport, expectedEpassUUID, expectedSSHUser string, allowExpired bool) (*UserRecord, error) {
	if strings.TrimSpace(expectedEpassUUID) == "" && strings.TrimSpace(expectedSSHUser) == "" {
		return nil, &DomainError{Status: 401, Code: "UNAUTHENTICATED", Message: "Active session or target SSH user is required to update passport."}
	}
	now := s.nowFn().UTC()
	norm, err := s.identity.Normalize(raw, now)
	if err != nil {
		return nil, &DomainError{Status: 422, Code: "INVALID_PASSPORT_PAYLOAD", Message: err.Error()}
	}
	if norm.DocumentNumber == "" {
		return nil, &DomainError{Status: 422, Code: "DOCUMENT_NUMBER_REQUIRED", Message: "Document number is required."}
	}
	if !allowExpired && !passport.IsExpiryStillValid(norm.ExpiryDate, now) {
		return nil, &DomainError{Status: 422, Code: "PASSPORT_EXPIRED", Message: "The new passport is already expired. Use a valid passport to update the account."}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rowUser, err := s.findUserByHolderTx(tx, norm.HolderProfileLookup)
	if err != nil {
		return nil, err
	}
	if rowUser == nil {
		return nil, &DomainError{Status: 404, Code: "PASSPORT_UPDATE_TARGET_NOT_FOUND", Message: "No existing account matched this passport holder profile. Register first."}
	}
	if expectedEpassUUID != "" && subtle.ConstantTimeCompare([]byte(rowUser.uuid), []byte(expectedEpassUUID)) != 1 {
		return nil, &DomainError{Status: 403, Code: "SESSION_PASSPORT_MISMATCH", Message: "Active session does not belong to this passport holder."}
	}
	if trimmedSSH := strings.TrimSpace(expectedSSHUser); trimmedSSH != "" {
		var mapped int
		err := tx.QueryRow(
			`SELECT 1 FROM epass_ssh_mappings WHERE epass_uuid = ? AND ssh_username = ?`,
			rowUser.uuid, trimmedSSH,
		).Scan(&mapped)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, &DomainError{Status: 403, Code: "PASSPORT_UPDATE_UNAUTHORIZED", Message: "This passport is not linked to SSH account " + trimmedSSH + "."}
		}
		if err != nil {
			return nil, err
		}
	}
	if err := s.ensureOwnershipAvailableTx(tx, norm, rowUser.uuid); err != nil {
		return nil, err
	}

	docHash, err := bcrypt.GenerateFromPassword([]byte(norm.DocumentNumber), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	if norm.ImageHash == "" {
		norm.ImageHash = rowUser.imageHash
		if norm.ImageHash != "" {
			norm.ImageHashLookup = s.identity.LookupHash(norm.ImageHash)
		}
	}
	if norm.Nationality == "" {
		norm.Nationality = rowUser.nationality
	}
	if norm.Gender == "" {
		norm.Gender = rowUser.gender
	}
	if norm.DeviceID == "" {
		norm.DeviceID = rowUser.deviceID
	}

	stored, wrappedDEK, err := s.encryptUserFields(norm)
	if err != nil {
		return nil, err
	}

	_, err = tx.Exec(`
		UPDATE epass_users SET
			document_number_hash = ?,
			current_document_number_lookup = ?,
			current_mrz_key_lookup = ?,
			passport_identity_hash = ?,
			image_hash_lookup = ?,
			current_expiry_date = ?,
			birth_date = ?,
			surname = ?,
			given_names = ?,
			place_of_birth = ?,
			nationality = ?,
			gender = ?,
			device_id = ?,
			image_hash = ?,
			encrypted_dek = ?,
			updated_at = ?
		WHERE uuid = ?`,
		string(docHash), nullStr(norm.DocumentNumberLookup), nullStr(norm.MRZKeyLookup),
		norm.PassportIdentityHash, nullStr(norm.ImageHashLookup),
		stored["current_expiry_date"], stored["birth_date"], stored["surname"], stored["given_names"], stored["place_of_birth"],
		nullStr(stored["nationality"]), nullStr(stored["gender"]), nullStr(stored["device_id"]), nullStr(stored["image_hash"]),
		nullStr(wrappedDEK), now.UTC().Format(time.RFC3339), rowUser.uuid,
	)
	if err != nil {
		return nil, mapConstraintConflict(err)
	}

	// Revoke every session token for this identity after passport update.
	if _, err := tx.Exec(`DELETE FROM epass_sessions WHERE epass_uuid = ?`, rowUser.uuid); err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetUserByUUID(rowUser.uuid)
}

func (s *Store) VerifyAndDeleteAccount(raw passport.RawPassport, expectedEpassUUID string) error {
	now := s.nowFn().UTC()
	norm, err := s.identity.Normalize(raw, now)
	if err != nil {
		return &DomainError{Status: 422, Code: "INVALID_PASSPORT_PAYLOAD", Message: err.Error()}
	}
	if norm.ImageHash == "" {
		return &DomainError{Status: 422, Code: "IMAGE_HASH_REQUIRED", Message: "Biometric image hash is required."}
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rowUser, err := s.findUserByHolderTx(tx, norm.HolderProfileLookup)
	if err != nil {
		return err
	}
	if rowUser == nil {
		return &DomainError{Status: 401, Code: "INVALID_PASSPORT_CREDENTIALS", Message: "Invalid passport credentials."}
	}
	if expectedEpassUUID == "" || subtle.ConstantTimeCompare([]byte(rowUser.uuid), []byte(expectedEpassUUID)) != 1 {
		return &DomainError{Status: 403, Code: "SESSION_PASSPORT_MISMATCH", Message: "Passport does not match the active logged-in session."}
	}
	if rowUser.currentExpiryDate != norm.ExpiryDateISO {
		return &DomainError{Status: 409, Code: "PASSPORT_UPDATE_REQUIRED", Message: "Passport expiry does not match registered passport."}
	}
	if rowUser.imageHash != "" && subtle.ConstantTimeCompare([]byte(rowUser.imageHash), []byte(norm.ImageHash)) != 1 {
		return &DomainError{Status: 401, Code: "BIOMETRIC_MISMATCH", Message: "Biometric identity mismatch."}
	}
	if norm.DocumentNumber == "" || bcrypt.CompareHashAndPassword([]byte(rowUser.documentNumberHash), []byte(norm.DocumentNumber)) != nil {
		return &DomainError{Status: 401, Code: "INVALID_PASSPORT_CREDENTIALS", Message: "Invalid passport credentials."}
	}

	if _, err := tx.Exec(`DELETE FROM epass_sessions WHERE epass_uuid = ?`, rowUser.uuid); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM epass_ssh_mappings WHERE epass_uuid = ?`, rowUser.uuid); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM epass_users WHERE uuid = ?`, rowUser.uuid); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) ValidateSessionToken(plainToken string) (*SessionRecord, error) {
	trimmed := strings.TrimSpace(plainToken)
	if trimmed == "" {
		return nil, &DomainError{Status: 401, Code: "UNAUTHENTICATED", Message: "Session token is required."}
	}
	var rec SessionRecord
	err := s.db.QueryRow(
		`SELECT epass_uuid, ssh_username, expires_at FROM epass_sessions WHERE token_hash = ?`,
		sha256Hex(trimmed),
	).Scan(&rec.EpassUUID, &rec.SSHUsername, &rec.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, &DomainError{Status: 401, Code: "SESSION_INVALID", Message: "Invalid or revoked session token."}
	}
	if err != nil {
		return nil, err
	}
	if rec.ExpiresAt < s.nowFn().UTC().Unix() {
		_, _ = s.db.Exec(`DELETE FROM epass_sessions WHERE token_hash = ?`, sha256Hex(trimmed))
		return nil, &DomainError{Status: 401, Code: "SESSION_EXPIRED", Message: "Session token expired. Log in again."}
	}
	return &rec, nil
}

func (s *Store) RevokeSessionToken(plainToken string) error {
	trimmed := strings.TrimSpace(plainToken)
	if trimmed == "" {
		return nil
	}
	_, err := s.db.Exec(`DELETE FROM epass_sessions WHERE token_hash = ?`, sha256Hex(trimmed))
	return err
}

// FreshResetIfLoggedIn resets all registered identities, mappings, invites, and sessions,
// strictly requiring an active non-expired logged-in ePassh session (optionally bound to callerSSHUser).
// If seedSSHUser is non-empty, it creates and returns a single-use enrollment invite for seedSSHUser.
func (s *Store) FreshResetIfLoggedIn(callerSSHUser, seedSSHUser string, seedTTL time.Duration) (string, error) {
	now := s.nowFn().UTC().Unix()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	caller := strings.TrimSpace(callerSSHUser)
	var active int
	if caller != "" {
		err = tx.QueryRow(
			`SELECT 1 FROM epass_sessions WHERE ssh_username = ? AND expires_at >= ? LIMIT 1`,
			caller, now,
		).Scan(&active)
	} else {
		err = tx.QueryRow(
			`SELECT 1 FROM epass_sessions WHERE expires_at >= ? LIMIT 1`,
			now,
		).Scan(&active)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", &DomainError{
			Status:  401,
			Code:    "EPASS_SESSION_REQUIRED",
			Message: "fresh reset requires an active logged-in ePassh session (connect with 'epassh --login user@host' first).",
		}
	}
	if err != nil {
		return "", err
	}

	for _, table := range []string{"epass_sessions", "epass_ssh_mappings", "epass_invites", "epass_users"} {
		if _, err := tx.Exec(`DELETE FROM ` + table); err != nil {
			return "", err
		}
	}

	var inviteOut string
	if su := strings.TrimSpace(seedSSHUser); su != "" {
		if seedTTL <= 0 {
			seedTTL = 15 * time.Minute
		}
		plain, err := randomHex(24)
		if err != nil {
			return "", err
		}
		if _, err := tx.Exec(
			`INSERT INTO epass_invites(token_hash, ssh_username, expires_at, created_at) VALUES (?, ?, ?, ?)`,
			sha256Hex(plain), su, now+int64(seedTTL.Seconds()), now,
		); err != nil {
			return "", err
		}
		inviteOut = plain
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}
	return inviteOut, nil
}

func (s *Store) GetUserByUUID(userUUID string) (*UserRecord, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRow(`
		SELECT uuid, COALESCE(document_number_hash, ''), COALESCE(current_expiry_date, ''), COALESCE(birth_date, ''),
		       COALESCE(surname, ''), COALESCE(given_names, ''), COALESCE(place_of_birth, ''),
		       COALESCE(nationality, ''), COALESCE(gender, ''), COALESCE(device_id, ''), COALESCE(image_hash, ''),
		       COALESCE(encrypted_dek, ''), COALESCE(epass_registered_at, ''), linked_accounts_count,
		       sod_signature_valid, csca_outcome, aa_status, assurance_level,
		       device_key_attestation, COALESCE(passport_dedupe_id, ''), COALESCE(dedupe_kind, ''),
		       created_at, updated_at
		FROM epass_users WHERE uuid = ?`, userUUID)
	u, err := s.scanAndDecryptUserRow(row)
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, &DomainError{Status: 404, Code: "USER_NOT_FOUND", Message: "User not found."}
	}
	mappings, err := s.getMappingsTx(tx, u.uuid)
	if err != nil {
		return nil, err
	}
	return &UserRecord{
		UUID:                 u.uuid,
		Surname:              u.surname,
		GivenNames:           u.givenNames,
		PlaceOfBirth:         u.placeOfBirth,
		BirthDate:            u.birthDate,
		CurrentExpiryDate:    u.currentExpiryDate,
		Nationality:          u.nationality,
		Gender:               u.gender,
		DeviceID:             u.deviceID,
		ImageHash:            u.imageHash,
		EpassRegisteredAt:    u.epassRegisteredAt,
		LinkedAccountsCount:  u.linkedAccountsCount,
		SODSignatureValid:    u.sodSignatureValid,
		CSCAOutcome:          u.cscaOutcome,
		AAStatus:             u.aaStatus,
		AssuranceLevel:       u.assuranceLevel,
		DeviceKeyAttestation: u.deviceKeyAttestation,
		PassportDedupeID:     u.passportDedupeID,
		DedupeKind:           u.dedupeKind,
		SSHUsernames:         mappings,
		CreatedAt:            u.createdAt,
		UpdatedAt:            u.updatedAt,
	}, nil
}

func (s *Store) ListUsers() ([]UserRecord, error) {
	rows, err := s.db.Query(`
		SELECT uuid, COALESCE(document_number_hash, ''), COALESCE(current_expiry_date, ''), COALESCE(birth_date, ''),
		       COALESCE(surname, ''), COALESCE(given_names, ''), COALESCE(place_of_birth, ''),
		       COALESCE(nationality, ''), COALESCE(gender, ''), COALESCE(device_id, ''), COALESCE(image_hash, ''),
		       COALESCE(encrypted_dek, ''), COALESCE(epass_registered_at, ''), linked_accounts_count,
		       sod_signature_valid, csca_outcome, aa_status, assurance_level,
		       device_key_attestation, COALESCE(passport_dedupe_id, ''), COALESCE(dedupe_kind, ''),
		       created_at, updated_at
		FROM epass_users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []UserRecord
	for rows.Next() {
		u, err := s.scanAndDecryptUserRows(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, UserRecord{
			UUID:                 u.uuid,
			Surname:              u.surname,
			GivenNames:           u.givenNames,
			PlaceOfBirth:         u.placeOfBirth,
			BirthDate:            u.birthDate,
			CurrentExpiryDate:    u.currentExpiryDate,
			Nationality:          u.nationality,
			Gender:               u.gender,
			DeviceID:             u.deviceID,
			ImageHash:            u.imageHash,
			EpassRegisteredAt:    u.epassRegisteredAt,
			LinkedAccountsCount:  u.linkedAccountsCount,
			SODSignatureValid:    u.sodSignatureValid,
			CSCAOutcome:          u.cscaOutcome,
			AAStatus:             u.aaStatus,
			AssuranceLevel:       u.assuranceLevel,
			DeviceKeyAttestation: u.deviceKeyAttestation,
			PassportDedupeID:     u.passportDedupeID,
			DedupeKind:           u.dedupeKind,
			CreatedAt:            u.createdAt,
			UpdatedAt:            u.updatedAt,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range list {
		mappings, err := s.getMappingsDB(list[i].UUID)
		if err != nil {
			return nil, err
		}
		list[i].SSHUsernames = mappings
	}
	return list, nil
}

func (s *Store) MapSSHUser(epassUUID, sshUsername string) error {
	_, err := s.db.Exec(
		`INSERT INTO epass_ssh_mappings(epass_uuid, ssh_username, created_at) VALUES (?, ?, ?)`,
		epassUUID, strings.TrimSpace(sshUsername), s.nowFn().UTC().Unix(),
	)
	if err != nil {
		return mapConstraintConflict(err)
	}
	return nil
}

func (s *Store) DeleteByUUID(epassUUID string) error {
	res, err := s.db.Exec(`DELETE FROM epass_users WHERE uuid = ?`, epassUUID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return &DomainError{Status: 404, Code: "USER_NOT_FOUND", Message: "User not found."}
	}
	return nil
}

type rawUserRow struct {
	uuid               string
	documentNumberHash string
	currentExpiryDate  string
	birthDate          string
	surname            string
	givenNames         string
	placeOfBirth       string
	nationality        string
	gender             string
	deviceID           string
	imageHash          string
	encryptedDEK         string
	epassRegisteredAt    string
	linkedAccountsCount  int
	sodSignatureValid    bool
	cscaOutcome          string
	aaStatus             string
	assuranceLevel       string
	deviceKeyAttestation string
	passportDedupeID     string
	dedupeKind           string
	createdAt            int64
	updatedAt            int64
}

func (s *Store) findUserByHolderTx(tx *sql.Tx, holderLookup string) (*rawUserRow, error) {
	row := tx.QueryRow(`
		SELECT uuid, COALESCE(document_number_hash, ''), COALESCE(current_expiry_date, ''), COALESCE(birth_date, ''),
		       COALESCE(surname, ''), COALESCE(given_names, ''), COALESCE(place_of_birth, ''),
		       COALESCE(nationality, ''), COALESCE(gender, ''), COALESCE(device_id, ''), COALESCE(image_hash, ''),
		       COALESCE(encrypted_dek, ''), COALESCE(epass_registered_at, ''), linked_accounts_count,
		       sod_signature_valid, csca_outcome, aa_status, assurance_level,
		       device_key_attestation, COALESCE(passport_dedupe_id, ''), COALESCE(dedupe_kind, ''),
		       created_at, updated_at
		FROM epass_users WHERE holder_profile_lookup = ?`, holderLookup)
	return s.scanAndDecryptUserRow(row)
}

func parseSQLiteTimestamp(raw any) int64 {
	switch v := raw.(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	case time.Time:
		return v.UTC().Unix()
	case []byte:
		return parseSQLiteTimestamp(string(v))
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC().Unix()
			}
		}
	}
	return 0
}

func (s *Store) scanAndDecryptUserRow(row *sql.Row) (*rawUserRow, error) {
	var u rawUserRow
	var sodInt int
	var rawCreated, rawUpdated any
	err := row.Scan(
		&u.uuid, &u.documentNumberHash, &u.currentExpiryDate, &u.birthDate,
		&u.surname, &u.givenNames, &u.placeOfBirth, &u.nationality, &u.gender,
		&u.deviceID, &u.imageHash, &u.encryptedDEK, &u.epassRegisteredAt, &u.linkedAccountsCount,
		&sodInt, &u.cscaOutcome, &u.aaStatus, &u.assuranceLevel,
		&u.deviceKeyAttestation, &u.passportDedupeID, &u.dedupeKind,
		&rawCreated, &rawUpdated,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.sodSignatureValid = sodInt != 0
	u.createdAt = parseSQLiteTimestamp(rawCreated)
	u.updatedAt = parseSQLiteTimestamp(rawUpdated)
	if err := s.decryptRawUser(&u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) scanAndDecryptUserRows(rows *sql.Rows) (*rawUserRow, error) {
	var u rawUserRow
	var sodInt int
	var rawCreated, rawUpdated any
	err := rows.Scan(
		&u.uuid, &u.documentNumberHash, &u.currentExpiryDate, &u.birthDate,
		&u.surname, &u.givenNames, &u.placeOfBirth, &u.nationality, &u.gender,
		&u.deviceID, &u.imageHash, &u.encryptedDEK, &u.epassRegisteredAt, &u.linkedAccountsCount,
		&sodInt, &u.cscaOutcome, &u.aaStatus, &u.assuranceLevel,
		&u.deviceKeyAttestation, &u.passportDedupeID, &u.dedupeKind,
		&rawCreated, &rawUpdated,
	)
	if err != nil {
		return nil, err
	}
	u.sodSignatureValid = sodInt != 0
	u.createdAt = parseSQLiteTimestamp(rawCreated)
	u.updatedAt = parseSQLiteTimestamp(rawUpdated)
	if err := s.decryptRawUser(&u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *Store) decryptRawUser(u *rawUserRow) error {
	if s.fieldEnc == nil || !s.fieldEnc.IsEnabled() || strings.TrimSpace(u.encryptedDEK) == "" {
		return nil
	}
	fields := map[string]*string{
		"current_expiry_date": &u.currentExpiryDate,
		"birth_date":          &u.birthDate,
		"surname":             &u.surname,
		"given_names":         &u.givenNames,
		"place_of_birth":      &u.placeOfBirth,
		"nationality":         &u.nationality,
		"gender":              &u.gender,
		"device_id":           &u.deviceID,
		"image_hash":          &u.imageHash,
	}
	return s.fieldEnc.DecryptFields(fields, u.encryptedDEK)
}

func (s *Store) encryptUserFields(norm *passport.NormalizedPassport) (map[string]string, string, error) {
	vals := map[string]string{
		"current_expiry_date": norm.ExpiryDateISO,
		"birth_date":          norm.BirthDateISO,
		"surname":             norm.Surname,
		"given_names":         norm.GivenNames,
		"place_of_birth":      norm.PlaceOfBirth,
		"nationality":         norm.Nationality,
		"gender":              norm.Gender,
		"device_id":           norm.DeviceID,
		"image_hash":          norm.ImageHash,
	}
	if s.fieldEnc == nil || !s.fieldEnc.IsEnabled() {
		return vals, "", nil
	}
	ptrs := make(map[string]*string, len(vals))
	for k, v := range vals {
		cp := v
		ptrs[k] = &cp
	}
	wrappedDEK, err := s.fieldEnc.EncryptFields(ptrs)
	if err != nil {
		return nil, "", err
	}
	for k, p := range ptrs {
		vals[k] = *p
	}
	return vals, wrappedDEK, nil
}

func (s *Store) ensureOwnershipAvailableTx(tx *sql.Tx, norm *passport.NormalizedPassport, exceptUUID string) error {
	check := func(col, val string) error {
		if val == "" {
			return nil
		}
		var found string
		query := fmt.Sprintf(`SELECT uuid FROM epass_users WHERE %s = ? AND uuid != ? LIMIT 1`, col)
		err := tx.QueryRow(query, val, exceptUUID).Scan(&found)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return &DomainError{
			Status:  409,
			Code:    "PASSPORT_ALREADY_LINKED_TO_ANOTHER_ACCOUNT",
			Message: "This passport is already linked to another account. One ePass can only belong to one account.",
		}
	}

	if err := check("passport_identity_hash", norm.PassportIdentityHash); err != nil {
		return err
	}
	if err := check("current_mrz_key_lookup", norm.MRZKeyLookup); err != nil {
		return err
	}
	if err := check("current_document_number_lookup", norm.DocumentNumberLookup); err != nil {
		return err
	}
	if err := check("image_hash_lookup", norm.ImageHashLookup); err != nil {
		return err
	}
	return nil
}

func (s *Store) issueSessionTx(tx *sql.Tx, epassUUID, sshUsername string, now time.Time, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	plain, err := randomHex(32)
	if err != nil {
		return "", err
	}
	expiresAt := now.Unix() + int64(ttl.Seconds())
	_, err = tx.Exec(
		`INSERT INTO epass_sessions(token_hash, epass_uuid, ssh_username, expires_at, created_at) VALUES (?, ?, ?, ?, ?)`,
		sha256Hex(plain), epassUUID, sshUsername, expiresAt, now.Unix(),
	)
	if err != nil {
		return "", err
	}
	return plain, nil
}

func (s *Store) getMappingsTx(tx *sql.Tx, epassUUID string) ([]string, error) {
	rows, err := tx.Query(`SELECT ssh_username FROM epass_ssh_mappings WHERE epass_uuid = ? ORDER BY ssh_username`, epassUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, rows.Err()
}

func (s *Store) getMappingsDB(epassUUID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT ssh_username FROM epass_ssh_mappings WHERE epass_uuid = ? ORDER BY ssh_username`, epassUUID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var res []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, rows.Err()
}

func mapConstraintConflict(err error) error {
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique") {
		return &DomainError{
			Status:  409,
			Code:    "PASSPORT_ALREADY_LINKED_TO_ANOTHER_ACCOUNT",
			Message: "This passport or biometric identity is already registered.",
		}
	}
	return err
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func nullStr(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}
