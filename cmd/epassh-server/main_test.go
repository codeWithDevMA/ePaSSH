package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBuildDaemonArgsAutoEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "epassh.json")
	envPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("EPASSH_LISTEN_ADDR=127.0.0.1:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := buildDaemonArgs(cfgPath, "")
	want := []string{"--config", cfgPath, "--env", envPath}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestBuildDaemonArgsWithoutEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "epassh.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := buildDaemonArgs(cfgPath, "")
	want := []string{"--config", cfgPath}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestResolveDaemonBinaryExplicit(t *testing.T) {
	got, err := resolveDaemonBinary("/custom/epasshd")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "/custom/epasshd" {
		t.Fatalf("got %q, want /custom/epasshd", got)
	}
}
