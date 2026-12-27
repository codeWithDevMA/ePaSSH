//go:build windows

package sshwrap

import (
	"strings"
	"testing"
)

func TestResolveSSHBinaryPreservesExplicitPath(t *testing.T) {
	const explicit = `C:\Tools\OpenSSH\ssh.exe`

	got, err := resolveSSHBinary(explicit)
	if err != nil {
		t.Fatalf("resolveSSHBinary(%q) returned an error: %v", explicit, err)
	}
	if got != explicit {
		t.Fatalf("resolveSSHBinary(%q) = %q, want the explicit path", explicit, got)
	}
}

func TestResolveSSHBinaryFailsWithoutOpenSSHOnPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	_, err := resolveSSHBinary("")
	if err == nil {
		t.Fatal("resolveSSHBinary(\"\") succeeded without ssh.exe on PATH")
	}
	if !strings.Contains(err.Error(), "required on PATH") {
		t.Fatalf("resolveSSHBinary(\"\") error = %q, want an explicit PATH error", err)
	}
}
