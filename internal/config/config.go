package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ServerConfig holds configuration for epasshd.
type ServerConfig struct {
	ListenAddr            string `json:"listen_addr"`
	PublicURL             string `json:"public_url"`
	GatewayPath           string `json:"gateway_path"`
	PAMSocketPath         string `json:"pam_socket_path"`
	DBPath                string `json:"db_path"`
	LogFile               string `json:"log_file"`
	AntiQCP               bool   `json:"anti_qcp"`
	AirportMode           bool   `json:"airport_mode"`
	AttestationMode       string `json:"attestation_mode"` // "standard" or "verified"
	AllowOpenRegistration bool   `json:"allow_open_registration"`
	AllowExpiredPassports bool   `json:"allow_expired_passports"`
	SessionTTLSeconds     int    `json:"session_ttl_seconds"`
	ChallengeTTLSeconds   int    `json:"challenge_ttl_seconds"`
	HandoffTTLSeconds     int    `json:"handoff_ttl_seconds"`

	// Crypto & lookup keys (same semantics as ePass-package)
	PassportLookupKey   string `json:"passport_lookup_key"`
	FieldEncryptionKey  string `json:"field_encryption_key"`
	FieldEncryptionSalt string `json:"field_encryption_salt"`

	// SDK caller identity fields required by EPASS_AUTHENTICATOR
	SDKAPIKey      string `json:"sdk_api_key,omitempty"`
	SDKAPIKeyHash  string `json:"sdk_api_key_hash"`
	SDKPlatform    string `json:"sdk_platform"`
	SDKPackageName string `json:"sdk_package_name"`
	SDKCertHash    string `json:"sdk_cert_hash"`
	SDKLabel       string `json:"sdk_label"`
	SDKBackendURL  string `json:"sdk_backend_url"`

	// Attestation / Play Integrity settings (for EPASS_ATTESTATION_MODE=verified)
	AttestationSigningPublicB64     string   `json:"attestation_signing_public_b64,omitempty"`
	AttestationPackageName          string   `json:"attestation_package_name,omitempty"`
	PlayIntegrityCloudProjectNumber string   `json:"play_integrity_cloud_project_number,omitempty"`
	TrustedProxies                  []string `json:"trusted_proxies,omitempty"`
	AllowCrossNetworkPhone          bool     `json:"allow_cross_network_phone,omitempty"`

	// Optional TLS listener settings when epasshd terminates TLS directly
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		ListenAddr:            "127.0.0.1:8443",
		PublicURL:             "",
		GatewayPath:           "/epassh/gateway",
		PAMSocketPath:         "/run/epassh/pam.sock",
		DBPath:                "/var/lib/epassh/epassh.db",
		LogFile:               "/var/log/epassh/epassh.log",
		AntiQCP:               false,
		AirportMode:           false,
		AttestationMode:       "standard",
		AllowOpenRegistration: false,
		AllowExpiredPassports: false,
		SessionTTLSeconds:     43200, // 12 hours
		ChallengeTTLSeconds:   300,   // 5 minutes
		HandoffTTLSeconds:     30,    // 30 seconds single-use
		SDKPlatform:           "android",
		SDKLabel:              "ePassh SSH",
		SDKBackendURL:         "https://epassauthenticator.com",
	}
}

func LoadServerConfig(path string) (ServerConfig, error) {
	// Load .env from explicit EPASS_ENV_FILE, <config_dir>/.env, /etc/epassh/.env, or ./.env
	var envCandidates []string
	if v := strings.TrimSpace(os.Getenv("EPASSH_ENV_FILE")); v != "" {
		envCandidates = append(envCandidates, v)
	}
	if strings.TrimSpace(path) != "" {
		envCandidates = append(envCandidates, filepath.Join(filepath.Dir(path), ".env"))
	}
	envCandidates = append(envCandidates, "/etc/epassh/.env", ".env")
	for _, envPath := range envCandidates {
		if _, err := os.Stat(envPath); err == nil {
			_ = LoadDotEnv(envPath)
			break
		}
	}

	cfg := DefaultServerConfig()
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read server config %s: %w", path, err)
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return cfg, fmt.Errorf("parse server config %s: %w", path, err)
		}
	}
	cfg.ApplyEnvOverrides()
	cfg.Normalize()
	return cfg, nil
}

func (c *ServerConfig) ApplyEnvOverrides() {
	if v := strings.TrimSpace(os.Getenv("EPASSH_LISTEN_ADDR")); v != "" {
		c.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_PUBLIC_URL")); v != "" {
		c.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_GATEWAY_PATH")); v != "" {
		c.GatewayPath = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_PAM_SOCKET")); v != "" {
		c.PAMSocketPath = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_DB_PATH")); v != "" {
		c.DBPath = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_LOG_FILE")); v != "" {
		c.LogFile = v
	}
	if v := strings.TrimSpace(os.Getenv("ANTI_QCP")); v != "" {
		c.AntiQCP = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_AIRPORT_MODE")); v != "" {
		c.AirportMode = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_ATTESTATION_MODE")); v != "" {
		c.AttestationMode = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_ALLOW_OPEN_REGISTRATION")); v != "" {
		c.AllowOpenRegistration = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_ALLOW_EXPIRED_PASSPORTS")); v != "" {
		c.AllowExpiredPassports = strings.EqualFold(v, "true") || v == "1"
	} else if v := strings.TrimSpace(os.Getenv("EPASS_ALLOW_EXPIRED_PASSPORTS")); v != "" {
		c.AllowExpiredPassports = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_PASSPORT_LOOKUP_KEY")); v != "" {
		c.PassportLookupKey = v
	} else if strings.TrimSpace(c.PassportLookupKey) == "" {
		if appKey := strings.TrimSpace(os.Getenv("APP_KEY")); appKey != "" {
			c.PassportLookupKey = appKey
		}
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_FIELD_ENCRYPTION_KEY")); v != "" {
		c.FieldEncryptionKey = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_FIELD_ENCRYPTION_SALT")); v != "" {
		c.FieldEncryptionSalt = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_API_KEY")); v != "" {
		c.SDKAPIKey = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_API_KEY_HASH")); v != "" {
		c.SDKAPIKeyHash = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_PLATFORM")); v != "" {
		c.SDKPlatform = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_PACKAGE_NAME")); v != "" {
		c.SDKPackageName = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_CERT_HASH")); v != "" {
		c.SDKCertHash = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_LABEL")); v != "" {
		c.SDKLabel = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_SDK_BACKEND_URL")); v != "" {
		c.SDKBackendURL = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_ATTESTATION_SIGNING_PUBLIC_B64")); v != "" {
		c.AttestationSigningPublicB64 = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_ATTESTATION_PACKAGE_NAME")); v != "" {
		c.AttestationPackageName = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER")); v != "" {
		c.PlayIntegrityCloudProjectNumber = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASS_ATTESTATION_TRUSTED_PROXIES")); v != "" {
		c.TrustedProxies = splitCSV(v)
	} else if v := strings.TrimSpace(os.Getenv("EPASSH_TRUSTED_PROXIES")); v != "" {
		c.TrustedProxies = splitCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_ALLOW_CROSS_NETWORK_PHONE")); v != "" {
		c.AllowCrossNetworkPhone = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_TLS_CERT")); v != "" {
		c.TLSCertFile = v
	}
	if v := strings.TrimSpace(os.Getenv("EPASSH_TLS_KEY")); v != "" {
		c.TLSKeyFile = v
	}
}

func (c *ServerConfig) Normalize() {
	c.PublicURL = strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	gp := "/" + strings.Trim(strings.TrimSpace(c.GatewayPath), "/")
	if gp == "/" {
		gp = "/epassh/gateway"
	}
	c.GatewayPath = gp

	if strings.TrimSpace(c.SDKAPIKeyHash) == "" && strings.TrimSpace(c.SDKAPIKey) != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(c.SDKAPIKey)))
		c.SDKAPIKeyHash = hex.EncodeToString(sum[:])
	}
	c.SDKAPIKeyHash = strings.ToLower(strings.TrimSpace(c.SDKAPIKeyHash))
	c.SDKPlatform = strings.ToLower(strings.TrimSpace(c.SDKPlatform))
	if c.SDKPlatform == "" {
		c.SDKPlatform = "android"
	}
	if strings.TrimSpace(c.SDKLabel) == "" {
		c.SDKLabel = "ePassh SSH"
	}
	if strings.TrimSpace(c.SDKBackendURL) == "" {
		c.SDKBackendURL = "https://epassauthenticator.com"
	}
	c.SDKBackendURL = strings.TrimRight(c.SDKBackendURL, "/")

	if c.AttestationMode == "" {
		c.AttestationMode = "standard"
	}
	if c.SessionTTLSeconds <= 0 {
		c.SessionTTLSeconds = 43200
	}
	if c.ChallengeTTLSeconds <= 0 {
		c.ChallengeTTLSeconds = 300
	}
	if c.HandoffTTLSeconds <= 0 {
		c.HandoffTTLSeconds = 30
	}
	var cleanedProxies []string
	for _, p := range c.TrustedProxies {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			cleanedProxies = append(cleanedProxies, trimmed)
		}
	}
	c.TrustedProxies = cleanedProxies
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (c *ServerConfig) GatewayURL(fallbackBase string) string {
	base := strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(fallbackBase), "/")
	}
	return base + c.GatewayPath
}

func (c *ServerConfig) ValidateSDKIdentity() error {
	if len(c.SDKAPIKeyHash) != 64 {
		return errors.New("sdk_api_key_hash (or sdk_api_key) must produce a 64-char sha256 hex digest")
	}
	if c.SDKPlatform != "android" && c.SDKPlatform != "ios" {
		return fmt.Errorf("sdk_platform must be android or ios, got %q", c.SDKPlatform)
	}
	if strings.TrimSpace(c.SDKPackageName) == "" {
		return errors.New("sdk_package_name is required")
	}
	if strings.TrimSpace(c.SDKCertHash) == "" {
		return errors.New("sdk_cert_hash is required")
	}
	return nil
}

// ClientSession represents a cached bearer session token for a server (NO SSH keys, NO passport data).
type ClientSession struct {
	ServerURL   string `json:"server_url"`
	SSHHost     string `json:"ssh_host,omitempty"`
	SSHUsername string `json:"ssh_username"`
	EpassUUID   string `json:"epass_uuid"`
	Token       string `json:"token"`
	SavedAt     int64  `json:"saved_at"`
}

type ClientSessionStore struct {
	path string
}

func DefaultClientSessionStore() (*ClientSessionStore, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return &ClientSessionStore{
		path: filepath.Join(home, ".epassh", "sessions.json"),
	}, nil
}

func NewClientSessionStore(path string) *ClientSessionStore {
	return &ClientSessionStore{path: path}
}

func (s *ClientSessionStore) loadAll() (map[string]ClientSession, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]ClientSession{}, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]ClientSession
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]ClientSession{}
	}
	return m, nil
}

func (s *ClientSessionStore) saveAll(m map[string]ClientSession) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, raw, 0o600)
}

func NormalizeServerKey(serverOrHost string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(serverOrHost), "/")
	if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
		p := strings.TrimRight(u.Path, "/")
		if p == "" {
			p = "/epassh/gateway"
		}
		return strings.ToLower(u.Scheme + "://" + u.Host + p)
	}
	return strings.ToLower(trimmed)
}

func (s *ClientSessionStore) Save(sess ClientSession) error {
	m, err := s.loadAll()
	if err != nil {
		return err
	}
	sess.SavedAt = time.Now().Unix()
	key := NormalizeServerKey(sess.ServerURL)
	m[key] = sess
	if sess.SSHHost != "" {
		m["host:"+strings.ToLower(strings.TrimSpace(sess.SSHHost))] = sess
	}
	return s.saveAll(m)
}

func (s *ClientSessionStore) Find(serverOrHost string) (*ClientSession, error) {
	m, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	norm := NormalizeServerKey(serverOrHost)
	if sess, ok := m[norm]; ok {
		return &sess, nil
	}
	if sess, ok := m["host:"+strings.ToLower(strings.TrimSpace(serverOrHost))]; ok {
		return &sess, nil
	}
	// If only one session exists and no selector passed, return it.
	if strings.TrimSpace(serverOrHost) == "" {
		var only *ClientSession
		for _, v := range m {
			cp := v
			if only != nil && only.Token != cp.Token {
				return nil, errors.New("multiple cached sessions exist; pass --server")
			}
			only = &cp
		}
		return only, nil
	}
	return nil, nil
}

func (s *ClientSessionStore) DeleteForServer(serverOrHost string) error {
	m, err := s.loadAll()
	if err != nil {
		return err
	}
	norm := NormalizeServerKey(serverOrHost)
	targetToken := ""
	if sess, ok := m[norm]; ok {
		targetToken = sess.Token
	}
	for k, v := range m {
		if k == norm || k == "host:"+strings.ToLower(strings.TrimSpace(serverOrHost)) || (targetToken != "" && v.Token == targetToken) {
			delete(m, k)
		}
	}
	return s.saveAll(m)
}

// UniqueSessions returns deduplicated cached client sessions keyed by normalized server URL.
func (s *ClientSessionStore) UniqueSessions() ([]ClientSession, error) {
	m, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var out []ClientSession
	for _, sess := range m {
		key := NormalizeServerKey(sess.ServerURL) + "|" + sess.Token
		if key == "|" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, sess)
	}
	return out, nil
}
