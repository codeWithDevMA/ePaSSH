package sshwrap

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseChallengeAcrossAnsiAndLineWrap(t *testing.T) {
	url := "https://my-vps.example.com/epassh/gateway"
	b64 := base64.RawURLEncoding.EncodeToString([]byte(url))
	// Simulate ConPTY ANSI CSI codes + 80-col line wrap right inside the marker.
	raw := "\x1b[2K(ubuntu@my-vps) [EPASSH-\r\n\x1b[1GCHALLENGE:v1:abc123def456:" +
		b64[:12] + "\r\n" + b64[12:] + "] ePassh handoff token: "

	marker, ok := ParseChallenge(raw)
	if !ok {
		t.Fatal("expected ParseChallenge to match wrapped ANSI marker")
	}
	if marker.ChallengeID != "abc123def456" {
		t.Fatalf("unexpected challenge ID: %q", marker.ChallengeID)
	}
	if marker.PublicURL != url {
		t.Fatalf("expected %q, got %q", url, marker.PublicURL)
	}
}

func TestResolveSSHArgs(t *testing.T) {
	u, h, args := ResolveSSHArgs([]string{"-p", "2222", "alice@vps.example.com", "uname", "-a"}, "fallback")
	if u != "alice" || h != "vps.example.com" {
		t.Fatalf("got user=%q host=%q", u, h)
	}
	if len(args) < 10 || args[1] != "PreferredAuthentications=keyboard-interactive" {
		t.Fatalf("unexpected sshArgs: %#v", args)
	}

	u2, h2, _ := ResolveSSHArgs([]string{"-l", "deploy", "10.0.0.10"}, "fallback")
	if u2 != "deploy" || h2 != "10.0.0.10" {
		t.Fatalf("got user=%q host=%q", u2, h2)
	}
}

func TestPrintSessionSecurityNotice(t *testing.T) {
	var buf bytes.Buffer
	printSessionSecurityNotice(&buf, "192.168.118.129")
	out := buf.String()
	for _, want := range []string{
		"epassh logout --host 192.168.118.129",
		"epassh logout --all --force",
		"set EPASSH_TOKEN=",
		".gitignore",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("security notice missing %q:\n%s", want, out)
		}
	}
}
