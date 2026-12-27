package sshwrap

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var (
	ansiEscapeRe   = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][AB012]`)
	challengeTagRe = regexp.MustCompile(`\[EPASSH-CHALLENGE:v1:([A-Za-z0-9_-]+):([A-Za-z0-9_-]*)\]`)
)

// ChallengeMarker represents the PAM prompt challenge emitted inside OpenSSH keyboard-interactive.
type ChallengeMarker struct {
	ChallengeID string
	PublicURL   string
}

// ParseChallenge extracts a ChallengeMarker from raw PTY/ConPTY output even if
// ANSI cursor codes or terminal line wrapping split the marker across lines.
func ParseChallenge(raw string) (*ChallengeMarker, bool) {
	cleaned := ansiEscapeRe.ReplaceAllString(raw, "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")

	m := challengeTagRe.FindStringSubmatch(cleaned)
	if len(m) != 3 {
		return nil, false
	}

	var pubURL string
	if m[2] != "" {
		if decoded, err := base64.RawURLEncoding.DecodeString(m[2]); err == nil {
			pubURL = strings.TrimSpace(string(decoded))
		}
	}

	return &ChallengeMarker{
		ChallengeID: m[1],
		PublicURL:   pubURL,
	}, true
}

// ResolveSSHArgs extracts the target user@host (for binding PAM + session tracking)
// and builds safe OpenSSH arguments that never touch ssh-agent or SSH_ASKPASS.
func ResolveSSHArgs(userArgs []string, defaultUser string) (targetUser string, targetHost string, sshArgs []string) {
	targetUser = defaultUser
	var explicitUser string

	// Inspect SSH flags to locate -l <user> and the destination host / user@host.
	flagsWithValue := map[string]bool{
		"-b": true, "-c": true, "-D": true, "-E": true, "-e": true,
		"-F": true, "-I": true, "-i": true, "-J": true, "-L": true,
		"-l": true, "-m": true, "-O": true, "-o": true, "-p": true,
		"-Q": true, "-R": true, "-S": true, "-W": true, "-w": true,
	}

	for i := 0; i < len(userArgs); i++ {
		arg := userArgs[i]
		if flagsWithValue[arg] {
			if arg == "-l" && i+1 < len(userArgs) {
				explicitUser = strings.TrimSpace(userArgs[i+1])
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if strings.HasPrefix(arg, "-l") && len(arg) > 2 {
				explicitUser = strings.TrimSpace(arg[2:])
			}
			continue
		}
		// First non-flag token is destination ([user@]host).
		if strings.Contains(arg, "@") {
			parts := strings.SplitN(arg, "@", 2)
			if strings.TrimSpace(parts[0]) != "" {
				targetUser = strings.TrimSpace(parts[0])
			}
			targetHost = strings.TrimSpace(parts[1])
		} else {
			targetHost = strings.TrimSpace(arg)
		}
		break
	}
	if explicitUser != "" {
		targetUser = explicitUser
	}

	// Enforce keyboard-interactive only without touching ssh-agent or askpass.
	sshArgs = append([]string{
		"-o", "PreferredAuthentications=keyboard-interactive",
		"-o", "PubkeyAuthentication=no",
		"-o", "PasswordAuthentication=no",
		"-o", "IdentityAgent=none",
		"-o", "NumberOfPasswordPrompts=1",
	}, userArgs...)
	return targetUser, targetHost, sshArgs
}
