package sshwrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/user"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ghazali/epassh/internal/client"
	"github.com/ghazali/epassh/internal/config"
	"golang.org/x/term"
)

// PTYSession abstracts a platform PTY (ConPTY on Windows, POSIX PTY on Unix).
type PTYSession interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
	Wait(ctx context.Context) (int, error)
}

type ConnectOptions struct {
	SSHBinary    string
	SSHArgs      []string
	ServerURL    string // Optional override for gateway URL
	BearerToken  string // Optional EPASSH_TOKEN for CI token handoff (falls back to QR if invalid/expired)
	InsecureTLS  bool
	QRDumpPath   string // Optional test/CI path to record QR1/QR2 JSON lines
	SessionStore *config.ClientSessionStore
	Stdin        *os.File
	Stdout       io.Writer
	Stderr       io.Writer
	OnSession    func(gatewayURL, sessionToken, sshHost, sshUser, epassUUID string)
}

func DefaultUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		parts := strings.Split(u.Username, `\`)
		return parts[len(parts)-1]
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	if v := os.Getenv("USERNAME"); v != "" {
		return v
	}
	return "root"
}

func NormalizeGatewayURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return strings.TrimRight(trimmed, "/")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/epassh/gateway"
	} else {
		u.Path = strings.TrimRight(u.Path, "/")
	}
	return u.String()
}

func CleanChildEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "SSH_AUTH_SOCK=") ||
			strings.HasPrefix(upper, "SSH_ASKPASS=") ||
			strings.HasPrefix(upper, "SSH_ASKPASS_REQUIRE=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// RunSSH wraps the OS native ssh binary in a PTY/ConPTY without ssh-agent or askpass,
// intercepts the ePassh PAM challenge marker, runs the QR flow out-of-band, and submits
// only the one-time handoff token to SSH's keyboard-interactive prompt.
func RunSSH(ctx context.Context, opts ConnectOptions) (int, error) {
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	enableConsoleVT()

	targetUser, targetHost, sshArgs := ResolveSSHArgs(opts.SSHArgs, DefaultUsername())
	if targetHost == "" {
		return 2, errors.New("missing remote host (usage: epassh [ssh-options] user@host)")
	}

	cols, rows := 120, 40
	if opts.Stdin != nil && term.IsTerminal(int(opts.Stdin.Fd())) {
		if w, h, err := term.GetSize(int(opts.Stdin.Fd())); err == nil && w > 0 && h > 0 {
			cols, rows = w, h
		}
	}

	ptySess, err := startSSHPTY(opts.SSHBinary, sshArgs, cols, rows, CleanChildEnv())
	if err != nil {
		return 1, err
	}
	defer ptySess.Close()

	var (
		authInProgress atomic.Bool
		authDone       atomic.Bool
		stdinMu        sync.Mutex
		rawState       *term.State
	)

	restoreTerm := func() {
		stdinMu.Lock()
		defer stdinMu.Unlock()
		if rawState != nil && opts.Stdin != nil {
			_ = term.Restore(int(opts.Stdin.Fd()), rawState)
			rawState = nil
		}
	}
	defer restoreTerm()

	// Watch terminal window size changes once interactive shell begins.
	stopResize := watchResize(opts.Stdin, ptySess)
	defer stopResize()

	// Forward stdin -> PTY (suppressed during QR flow except Ctrl+C abort).
	stdinErrCh := make(chan struct{})
	if opts.Stdin != nil {
		go func() {
			defer close(stdinErrCh)
			buf := make([]byte, 1024)
			for {
				n, rerr := opts.Stdin.Read(buf)
				if n > 0 {
					chunk := buf[:n]
					if authInProgress.Load() && !authDone.Load() {
						if bytes.ContainsRune(chunk, 3) { // Ctrl+C
							_ = ptySess.Close()
							return
						}
						continue
					}
					_, _ = ptySess.Write(chunk)
				}
				if rerr != nil {
					return
				}
			}
		}()
	}

	// Wait for the child ssh process in parallel so Windows ConPTY drains & closes cleanly on exit.
	type waitResult struct {
		code int
		err  error
	}
	waitCh := make(chan waitResult, 1)
	go func() {
		code, werr := ptySess.Wait(ctx)
		waitCh <- waitResult{code: code, err: werr}
		time.Sleep(150 * time.Millisecond)
		_ = ptySess.Close()
	}()

	httpClient := client.NewHTTPClient(opts.InsecureTLS)
	var rolling strings.Builder
	buf := make([]byte, 4096)

	for {
		n, rerr := ptySess.Read(buf)
		if n > 0 {
			chunk := string(buf[:n])
			if authDone.Load() {
				_, _ = io.WriteString(opts.Stdout, chunk)
			} else {
				rolling.WriteString(chunk)
				current := rolling.String()
				if marker, ok := ParseChallenge(current); ok {
					authInProgress.Store(true)
					rolling.Reset()

					gatewayURL := NormalizeGatewayURL(opts.ServerURL)
					if gatewayURL == "" {
						gatewayURL = NormalizeGatewayURL(marker.PublicURL)
					}
					if gatewayURL == "" {
						return 1, errors.New("server PAM challenge did not include public gateway URL; pass --server https://...")
					}

					var handoffToken, sessionTok, epassUUID string
					usedBearer := false
					if tok := strings.TrimSpace(opts.BearerToken); tok != "" && marker.ChallengeID != "" {
						tokCtx, tokCancel := context.WithTimeout(ctx, 30*time.Second)
						ht, uid, herr := httpClient.RequestPAMTokenHandoff(tokCtx, gatewayURL, tok, marker.ChallengeID, targetUser)
						tokCancel()
						if herr == nil && ht != "" {
							handoffToken = ht
							sessionTok = tok
							epassUUID = uid
							usedBearer = true
							fmt.Fprintf(opts.Stdout, "\r\n[ePassh] Authenticated via EPASSH_TOKEN for %s@%s.\r\n", targetUser, targetHost)
						} else {
							fmt.Fprintf(opts.Stdout, "\r\n[ePassh] EPASSH_TOKEN rejected (%v); falling back to QR verification...\r\n", herr)
						}
					}

					if !usedBearer {
						fmt.Fprintf(opts.Stdout, "\r\n[ePassh] Starting out-of-band passport verification for %s@%s...\r\n", targetUser, targetHost)
						authCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
						res, ferr := httpClient.RunQRFlow(authCtx, client.FlowRequest{
							GatewayURL:     gatewayURL,
							Mode:           "login",
							TargetUser:     targetUser,
							PAMChallengeID: marker.ChallengeID,
							Output:         opts.Stdout,
							InsecureTLS:    opts.InsecureTLS,
							QRDumpPath:     opts.QRDumpPath,
						})
						cancel()
						if ferr != nil {
							fmt.Fprintf(opts.Stderr, "\r\n[ePassh] Authentication failed: %v\r\n", ferr)
							_ = ptySess.Close()
							return 1, ferr
						}
						handoffToken = res.HandoffToken
						sessionTok = res.SessionToken
						epassUUID = res.EpassUUID
					}

					if !usedBearer && opts.SessionStore != nil && sessionTok != "" {
						_ = opts.SessionStore.Save(config.ClientSession{
							ServerURL:   gatewayURL,
							SSHHost:     targetHost,
							SSHUsername: targetUser,
							EpassUUID:   epassUUID,
							Token:       sessionTok,
						})
					}
					if opts.OnSession != nil && sessionTok != "" {
						opts.OnSession(gatewayURL, sessionTok, targetHost, targetUser, epassUUID)
					}

					isInteractiveTTY := opts.Stdin != nil && term.IsTerminal(int(opts.Stdin.Fd()))
					if !usedBearer && isInteractiveTTY {
						printSessionSecurityNotice(opts.Stdout, targetHost)
					}

					// Enter raw terminal mode before passing handoff token so PTY handles shell keys cleanly.
					if isInteractiveTTY {
						if w, h, gerr := term.GetSize(int(opts.Stdin.Fd())); gerr == nil && w > 0 && h > 0 {
							_ = ptySess.Resize(w, h)
						}
						stdinMu.Lock()
						if st, mErr := term.MakeRaw(int(opts.Stdin.Fd())); mErr == nil {
							rawState = st
						}
						stdinMu.Unlock()
					}

					fmt.Fprintf(opts.Stdout, "[ePassh] Verified. Unlocking SSH session...\r\n")
					authDone.Store(true)
					authInProgress.Store(false)

					// Submit ONLY the one-time handoff token to ssh's keyboard-interactive prompt.
					if _, werr := io.WriteString(ptySess, handoffToken+"\r"); werr != nil {
						return 1, werr
					}
				} else {
					// Flush safe prefix immediately (e.g. host key prompt) while holding partial "[EPASSH" tag.
					stripped := ansiEscapeRe.ReplaceAllString(current, "")
					if idx := strings.Index(stripped, "[EPASSH"); idx == -1 {
						// Also check trailing partial prefix like "[EPAS"
						if tailIdx := findPartialTagStart(current); tailIdx >= 0 {
							if tailIdx > 0 {
								_, _ = io.WriteString(opts.Stdout, current[:tailIdx])
								rolling.Reset()
								rolling.WriteString(current[tailIdx:])
							}
						} else {
							_, _ = io.WriteString(opts.Stdout, current)
							rolling.Reset()
						}
					}
				}
			}
		}
		if rerr != nil {
			if rolling.Len() > 0 && !authDone.Load() {
				_, _ = io.WriteString(opts.Stdout, rolling.String())
			}
			break
		}
	}

	wr := <-waitCh
	return wr.code, wr.err
}

func findPartialTagStart(s string) int {
	idx := strings.LastIndexByte(s, '[')
	if idx == -1 {
		return -1
	}
	tail := s[idx:]
	const prefix = "[EPASSH-CHALLENGE:v1:"
	if len(tail) < len(prefix) && strings.HasPrefix(prefix, tail) {
		return idx
	}
	if strings.HasPrefix(tail, "[EPASSH") {
		return idx
	}
	return -1
}

func printSessionSecurityNotice(w io.Writer, targetHost string) {
	if w == nil {
		return
	}
	host := strings.TrimSpace(targetHost)
	if host == "" {
		host = "<host>"
	}
	fmt.Fprintf(w, "\r\n[ePassh] Security Notice:\r\n")
	fmt.Fprintf(w, "  - On local machines, remember to log out when done: epassh logout --host %s\r\n", host)
	fmt.Fprintf(w, "  - If automating deployments with EPASSH_TOKEN, clear terminal session storage afterward:\r\n")
	fmt.Fprintf(w, "      epassh logout --all --force   &&   set EPASSH_TOKEN=  (cmd)  |  unset EPASSH_TOKEN  (bash)\r\n")
	fmt.Fprintf(w, "  - Before pushing to GitHub, add local workflow/secret overrides to .gitignore and remove EPASSH_TOKEN from any script.\r\n")
}

// DiscoverGatewayURL starts a short-lived SSH PTY handshake solely to read the server's
// [EPASSH-CHALLENGE:v1:...] banner PublicURL and closes immediately before any login.
func DiscoverGatewayURL(ctx context.Context, opts ConnectOptions) (string, error) {
	_, targetHost, sshArgs := ResolveSSHArgs(opts.SSHArgs, DefaultUsername())
	if targetHost == "" {
		return "", errors.New("missing remote host (usage: epassh [ssh-options] user@host)")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	ptySess, err := startSSHPTY(opts.SSHBinary, sshArgs, 80, 24, CleanChildEnv())
	if err != nil {
		return "", err
	}
	defer ptySess.Close()

	go func() {
		_, _ = ptySess.Wait(probeCtx)
		_ = ptySess.Close()
	}()
	go func() {
		<-probeCtx.Done()
		_ = ptySess.Close()
	}()

	var rolling strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := ptySess.Read(buf)
		if n > 0 {
			rolling.Write(buf[:n])
			if marker, ok := ParseChallenge(rolling.String()); ok {
				_ = ptySess.Close()
				gw := NormalizeGatewayURL(marker.PublicURL)
				if gw == "" {
					return "", errors.New("server PAM challenge did not include public gateway URL; pass --server https://...")
				}
				return gw, nil
			}
		}
		if rerr != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			return "", errors.New("could not discover ePassh gateway URL from SSH server; pass --server https://...")
		}
	}
}
