package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadServerConfigReadsDotEnvAndJSON(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	cfgPath := filepath.Join(dir, "epassh.json")

	// Isolate env vars for this test
	for _, k := range []string{"EPASS_PASSPORT_LOOKUP_KEY", "EPASSH_LOG_FILE", "ANTI_QCP", "EPASS_SDK_PACKAGE_NAME"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	if err := os.WriteFile(envPath, []byte(`
# sample dotenv
EPASS_PASSPORT_LOOKUP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
EPASSH_LOG_FILE=/tmp/epassh-test.log
ANTI_QCP=true
EPASS_SDK_PACKAGE_NAME="io.github.codewithdevma.epassauthenticator"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(cfgPath, []byte(`{
  "listen_addr": "127.0.0.1:9443",
  "sdk_api_key_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "sdk_cert_hash": "AA:BB"
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadServerConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9443" {
		t.Fatalf("expected JSON listen_addr, got %q", cfg.ListenAddr)
	}
	if cfg.LogFile != "/tmp/epassh-test.log" || !cfg.AntiQCP || cfg.SDKPackageName != "io.github.codewithdevma.epassauthenticator" {
		t.Fatalf("unexpected .env overrides: %#v", cfg)
	}
	if err := cfg.ValidateSDKIdentity(); err != nil {
		t.Fatalf("ValidateSDKIdentity: %v", err)
	}
}
