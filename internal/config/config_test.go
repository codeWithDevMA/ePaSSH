package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClientSessionStoreSaveFindDelete(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sessions.json")
	st := NewClientSessionStore(p)

	sess := ClientSession{
		ServerURL:   "https://ssh.example.com/epassh/gateway/",
		SSHHost:     "ssh.example.com",
		SSHUsername: "ubuntu",
		EpassUUID:   "uuid-123",
		Token:       "tok-abc",
	}
	if err := st.Save(sess); err != nil {
		t.Fatalf("Save: %v", err)
	}

	got, err := st.Find("https://ssh.example.com/epassh/gateway")
	if err != nil || got == nil || got.Token != "tok-abc" {
		t.Fatalf("Find by URL failed: got=%#v err=%v", got, err)
	}

	gotBase, err := st.Find("https://ssh.example.com")
	if err != nil || gotBase == nil || gotBase.Token != "tok-abc" {
		t.Fatalf("Find by base URL failed: got=%#v err=%v", gotBase, err)
	}

	gotHost, err := st.Find("ssh.example.com")
	if err != nil || gotHost == nil || gotHost.Token != "tok-abc" {
		t.Fatalf("Find by host failed: got=%#v err=%v", gotHost, err)
	}

	gotDefault, err := st.Find("")
	if err != nil || gotDefault == nil || gotDefault.Token != "tok-abc" {
		t.Fatalf("Find single default failed: got=%#v err=%v", gotDefault, err)
	}

	if err := st.DeleteForServer("https://ssh.example.com"); err != nil {
		t.Fatalf("DeleteForServer by base URL: %v", err)
	}
	after, err := st.Find("")
	if err != nil || after != nil {
		t.Fatalf("expected nil after delete, got=%#v err=%v", after, err)
	}
}

func TestAirportModeConfigParsingAndDefaultFalse(t *testing.T) {
	emptyEnv := filepath.Join(t.TempDir(), "empty.env")
	_ = os.WriteFile(emptyEnv, []byte(""), 0o600)
	t.Setenv("EPASSH_ENV_FILE", emptyEnv)
	t.Setenv("EPASS_AIRPORT_MODE", "")

	cfg, err := LoadServerConfig("")
	if err != nil {
		t.Fatalf("LoadServerConfig default: %v", err)
	}
	if cfg.AirportMode {
		t.Fatal("expected AirportMode to default to false")
	}

	for _, val := range []string{"true", "1", "TRUE"} {
		t.Setenv("EPASS_AIRPORT_MODE", val)
		cfg, err := LoadServerConfig("")
		if err != nil {
			t.Fatalf("LoadServerConfig(%q): %v", val, err)
		}
		if !cfg.AirportMode {
			t.Fatalf("expected AirportMode=true for EPASS_AIRPORT_MODE=%q", val)
		}
	}

	t.Setenv("EPASS_AIRPORT_MODE", "false")
	cfg, err = LoadServerConfig("")
	if err != nil {
		t.Fatalf("LoadServerConfig(false): %v", err)
	}
	if cfg.AirportMode {
		t.Fatal("expected AirportMode=false for EPASS_AIRPORT_MODE=false")
	}
	_ = os.Getenv("EPASS_AIRPORT_MODE")
}
