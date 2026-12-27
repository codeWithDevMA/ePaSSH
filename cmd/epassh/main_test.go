package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseConnectFlagsPreservesRemoteCommandAndExtractsFlags(t *testing.T) {
	cfg, err := parseConnectFlags([]string{
		"--login",
		"--logout",
		"-p", "2222",
		"deploy@ssh.example.com",
		"./deploy.sh --login --logout",
	})
	if err != nil {
		t.Fatalf("parseConnectFlags failed: %v", err)
	}
	if !cfg.explicitLogin || !cfg.autoLogout {
		t.Fatalf("expected explicitLogin and autoLogout true, got %+v", cfg)
	}
	wantSSH := []string{"-p", "2222", "deploy@ssh.example.com", "./deploy.sh --login --logout"}
	if strings.Join(cfg.sshArgs, "|") != strings.Join(wantSSH, "|") {
		t.Fatalf("sshArgs mismatch: got %v want %v", cfg.sshArgs, wantSSH)
	}

	cfgUser, err := parseConnectFlags([]string{
		"-loginpassport",
		"--user", "ghaza",
		"-p", "2222",
		"192.168.118.129",
	})
	if err != nil {
		t.Fatalf("parseConnectFlags with --user failed: %v", err)
	}
	if !cfgUser.explicitLogin {
		t.Fatal("expected -loginpassport to set explicitLogin")
	}
	wantUserSSH := []string{"-l", "ghaza", "-p", "2222", "192.168.118.129"}
	if strings.Join(cfgUser.sshArgs, "|") != strings.Join(wantUserSSH, "|") {
		t.Fatalf("sshArgs with --user mismatch: got %v want %v", cfgUser.sshArgs, wantUserSSH)
	}

	for _, bad := range []string{"--server", "--unknown-flag"} {
		if _, err := parseConnectFlags([]string{bad, "ghaza@192.168.118.129"}); err == nil {
			t.Fatalf("expected %q before destination to fail cleanly", bad)
		}
	}
}

func TestDecideConnectModeNoFallbackOrDefaulting(t *testing.T) {
	var out bytes.Buffer

	// Non-TTY without --login MUST fail (never default to login).
	if _, err := decideConnectMode(strings.NewReader(""), &out, false, false, "ubuntu", "1.2.3.4"); err == nil {
		t.Fatal("expected error in non-TTY mode without --login")
	}

	// Non-TTY WITH --login succeeds cleanly.
	mode, err := decideConnectMode(strings.NewReader(""), &out, false, true, "ubuntu", "1.2.3.4")
	if err != nil || mode != "login" {
		t.Fatalf("expected login mode when explicitLogin=true, got mode=%q err=%v", mode, err)
	}

	// Interactive empty Enter or invalid choice MUST fail (never defaults to 1).
	for _, input := range []string{"\n", "4\n", "abc\n"} {
		out.Reset()
		if _, err := decideConnectMode(strings.NewReader(input), &out, true, false, "ubuntu", "1.2.3.4"); err == nil {
			t.Fatalf("expected invalid choice error for input %q", input)
		}
	}

	// Valid choices 1, 2, 3 map cleanly.
	cases := map[string]string{"1\n": "login", "2\n": "register", "3\n": "update"}
	for input, want := range cases {
		out.Reset()
		got, err := decideConnectMode(strings.NewReader(input), &out, true, false, "ubuntu", "1.2.3.4")
		if err != nil || got != want {
			t.Fatalf("input %q: got (%q, %v), want %q", input, got, err, want)
		}
	}

	if normalizeCommand("ci-token") != "citoken" || normalizeCommand("--ci-token") != "citoken" {
		t.Fatal("expected ci-token command normalization")
	}
}
