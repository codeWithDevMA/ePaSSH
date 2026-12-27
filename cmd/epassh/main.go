package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ghazali/epassh/internal/client"
	"github.com/ghazali/epassh/internal/config"
	"github.com/ghazali/epassh/internal/sshwrap"
	"golang.org/x/term"
)

var version = "0.1.0"

func main() {
	sshwrap.EnableConsoleVT()

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sessStore, err := config.DefaultClientSessionStore()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] session store warning: %v\n", err)
	}

	first := os.Args[1]
	switch normalizeCommand(first) {
	case "help":
		printUsage()
	case "version":
		fmt.Printf("epassh %s\n", version)
	case "registerpassport":
		os.Exit(runRegister(ctx, os.Args[2:], sessStore))
	case "loginpassport":
		os.Exit(runLoginPassport(ctx, os.Args[2:], sessStore))
	case "citoken":
		os.Exit(runCIToken(ctx, os.Args[2:]))
	case "updatepassport":
		os.Exit(runUpdate(ctx, os.Args[2:], sessStore))
	case "deleteaccount":
		os.Exit(runDeleteAccount(ctx, os.Args[2:], sessStore))
	case "status":
		os.Exit(runStatus(ctx, os.Args[2:], sessStore))
	case "logout":
		os.Exit(runLogout(ctx, os.Args[2:], sessStore))
	default:
		os.Exit(runConnect(ctx, os.Args[1:], sessStore))
	}
}

func normalizeCommand(arg string) string {
	s := strings.TrimLeft(strings.TrimSpace(arg), "-")
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	switch s {
	case "h", "help":
		return "help"
	case "v", "version":
		return "version"
	case "registerpassport", "register":
		return "registerpassport"
	case "loginpassport":
		return "loginpassport"
	case "citoken":
		return "citoken"
	case "updatepassport", "update":
		return "updatepassport"
	case "deleteaccount":
		return "deleteaccount"
	case "status":
		return "status"
	case "logout":
		return "logout"
	default:
		return ""
	}
}

func printUsage() {
	fmt.Println(`epassh — Passwordless / Keyless SSH with ePass Authenticator (Zero ssh-agent, Zero askpass)

Connect to a remote server (uses system ssh untouched):
  epassh [ssh-options] user@host              Interactive action menu (1 Login, 2 Register, 3 Update)
  epassh --login [ssh-options] user@host    Explicit login (auto-revokes laptop token on SSH exit; uses EPASSH_TOKEN if set)
  epassh --login --logout user@host "cmd"   Run remote command and revoke session token on exit

Passport & Account Commands (discovers gateway via SSH user@host):
  epassh -registerpassport [ssh-options] user@host [--invite <token>]
  epassh ci-token          [ssh-options] user@host   Issue one-time EPASSH_TOKEN for GitHub Actions (never saved locally)
  epassh -updatepassport   [ssh-options] [user@host]
  epassh deleteAccount     [--host <host>] [--yes]   (requires active logged-in session)
  epassh status            [--host <host>]
  epassh logout            [--host <host>] [--all] [--force]`)
}

func resolveHostAndToken(hostOrTarget string, sessStore *config.ClientSessionStore, requireToken bool) (string, string, error) {
	selector := strings.TrimSpace(hostOrTarget)
	if idx := strings.LastIndex(selector, "@"); idx >= 0 {
		selector = selector[idx+1:]
	}
	var cached *config.ClientSession
	if sessStore != nil {
		s, err := sessStore.Find(selector)
		if err != nil {
			return "", "", err
		}
		cached = s
	}

	gatewayURL := ""
	if cached != nil {
		gatewayURL = cached.ServerURL
	}
	if gatewayURL == "" {
		return "", "", errors.New("no active logged-in session found; connect with 'epassh --login user@host' first")
	}

	token := ""
	if cached != nil {
		token = cached.Token
	}
	if requireToken && token == "" {
		return "", "", fmt.Errorf("not logged in to %s; connect with 'epassh --login user@host' first", gatewayURL)
	}
	return gatewayURL, token, nil
}

func executeQRFlow(
	ctx context.Context,
	gatewayURL, mode, targetUser, inviteToken, bearerToken string,
	insecure bool,
	qrDumpPath string,
	sessStore *config.ClientSessionStore,
) (*client.FlowResult, error) {
	c := client.NewHTTPClient(insecure)
	flowCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	res, err := c.RunQRFlow(flowCtx, client.FlowRequest{
		GatewayURL:  gatewayURL,
		Mode:        mode,
		TargetUser:  strings.TrimSpace(targetUser),
		InviteToken: strings.TrimSpace(inviteToken),
		BearerToken: strings.TrimSpace(bearerToken),
		Output:      os.Stdout,
		InsecureTLS: insecure,
		QRDumpPath:  qrDumpPath,
	})
	if err != nil {
		return nil, err
	}

	switch mode {
	case "update", "verify_passport":
		if sessStore != nil {
			_ = sessStore.DeleteForServer(gatewayURL)
		}
	}
	return res, nil
}

func runRegister(ctx context.Context, args []string, sessStore *config.ClientSessionStore) int {
	cfg, err := parseConnectFlags(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 2
	}
	targetUser, targetHost, _ := sshwrap.ResolveSSHArgs(cfg.sshArgs, sshwrap.DefaultUsername())
	if targetHost == "" {
		fmt.Fprintln(os.Stderr, "[epassh] registration requires user@host (usage: epassh -registerpassport [-p PORT] user@host [--invite <token>])")
		return 2
	}

	gatewayURL, existingToken, err := resolveConnectGatewayURL(ctx, cfg, targetHost, sessStore)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 1
	}

	res, err := executeQRFlow(ctx, gatewayURL, "register", targetUser, cfg.inviteToken, existingToken, cfg.insecureTLS, cfg.qrDump, sessStore)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] Registration failed: %v\n", err)
		return 1
	}

	fmt.Printf("\n[ePassh] Passport registered successfully for SSH user %q (UUID: %s).\n", res.SSHUsername, res.EpassUUID)
	return 0
}

func runLoginPassport(ctx context.Context, args []string, sessStore *config.ClientSessionStore) int {
	cfg, perr := parseConnectFlags(append([]string{"--login"}, args...))
	if perr != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", perr)
		return 2
	}
	if _, host, _ := sshwrap.ResolveSSHArgs(cfg.sshArgs, ""); host == "" {
		fmt.Fprintln(os.Stderr, "[epassh] login requires user@host (usage: epassh --login [-p PORT] user@host)")
		return 2
	}
	return runConnect(ctx, append([]string{"--login"}, args...), sessStore)
}

func runCIToken(ctx context.Context, args []string) int {
	cfg, err := parseConnectFlags(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 2
	}
	targetUser, targetHost, _ := sshwrap.ResolveSSHArgs(cfg.sshArgs, sshwrap.DefaultUsername())
	if targetHost == "" {
		fmt.Fprintln(os.Stderr, "[epassh] ci-token requires user@host (usage: epassh ci-token [-p PORT] user@host)")
		return 2
	}

	gatewayURL, _, err := resolveConnectGatewayURL(ctx, cfg, targetHost, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 1
	}

	// Pass sessStore=nil so the CI token is NEVER written to disk on this laptop.
	res, err := executeQRFlow(ctx, gatewayURL, "login", targetUser, "", "", cfg.insecureTLS, cfg.qrDump, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] CI token generation failed: %v\n", err)
		return 1
	}

	fmt.Printf("\n[ePassh] CI session token issued for SSH user %q (UUID: %s).\n", res.SSHUsername, res.EpassUUID)
	fmt.Println("[ePassh] Nothing was saved to this laptop. Save this in GitHub Secrets as EPASSH_TOKEN:")
	fmt.Printf("\nEPASSH_TOKEN=%s\n", res.SessionToken)
	return 0
}

func runUpdate(ctx context.Context, args []string, sessStore *config.ClientSessionStore) int {
	cfg, err := parseConnectFlags(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 2
	}
	targetUser, targetHost, _ := sshwrap.ResolveSSHArgs(cfg.sshArgs, "")
	var gatewayURL, token string
	if targetHost != "" {
		gatewayURL, token, err = resolveConnectGatewayURL(ctx, cfg, targetHost, sessStore)
	} else {
		gatewayURL, token, err = resolveHostAndToken("", sessStore, true)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 1
	}

	res, err := executeQRFlow(ctx, gatewayURL, "update", targetUser, "", token, cfg.insecureTLS, cfg.qrDump, sessStore)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] Update passport failed: %v\n", err)
		return 1
	}

	fmt.Printf("\n[ePassh] %s\n", res.Message)
	return 0
}

func runDeleteAccount(ctx context.Context, args []string, sessStore *config.ClientSessionStore) int {
	fs := flag.NewFlagSet("deleteAccount", flag.ExitOnError)
	hostFlag := fs.String("host", "", "Target SSH host")
	yes := fs.Bool("yes", false, "Skip confirmation prompt")
	insecure := fs.Bool("insecure-skip-verify", false, "Allow self-signed TLS certs in dev")
	qrDump := fs.String("qr-dump", "", "Optional file to append QR JSON lines (for automated tests)")
	_ = fs.Parse(args)

	selector := strings.TrimSpace(*hostFlag)
	if selector == "" && fs.NArg() > 0 {
		selector = fs.Arg(0)
	}
	gatewayURL, token, err := resolveHostAndToken(selector, sessStore, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 1
	}

	// Verify active session server-side BEFORE prompting DELETE or starting QR flow.
	c := client.NewHTTPClient(*insecure)
	if _, err := c.FetchMe(ctx, gatewayURL, token); err != nil {
		if sessStore != nil {
			_ = sessStore.DeleteForServer(gatewayURL)
		}
		fmt.Fprintf(os.Stderr, "[epassh] Account deletion requires an active logged-in session (%v). Connect with 'epassh --login user@host' first.\n", err)
		return 1
	}

	if !*yes {
		fmt.Printf("This will permanently delete your ePassh account on %s.\nType DELETE to continue: ", gatewayURL)
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		if strings.TrimSpace(line) != "DELETE" {
			fmt.Println("Aborted.")
			return 1
		}
	}

	res, err := executeQRFlow(ctx, gatewayURL, "verify_passport", "", "", token, *insecure, *qrDump, sessStore)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] Account deletion failed: %v\n", err)
		return 1
	}

	fmt.Printf("\n[ePassh] %s\n", res.Message)
	return 0
}

func runStatus(ctx context.Context, args []string, sessStore *config.ClientSessionStore) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	hostFlag := fs.String("host", "", "Target SSH host")
	insecure := fs.Bool("insecure-skip-verify", false, "Allow self-signed TLS certs in dev")
	_ = fs.Parse(args)

	selector := strings.TrimSpace(*hostFlag)
	if selector == "" && fs.NArg() > 0 {
		selector = fs.Arg(0)
	}
	gatewayURL, token, err := resolveHostAndToken(selector, sessStore, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 1
	}

	c := client.NewHTTPClient(*insecure)
	me, err := c.FetchMe(ctx, gatewayURL, token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] Session invalid: %v\n", err)
		return 1
	}
	fmt.Printf("Server:        %s\nSSH User:      %v\nePass UUID:    %v\nSession Token: %s\n",
		gatewayURL, me["ssh_username"], me["epass_uuid"], token)
	return 0
}

func revokeAndClearSession(ctx context.Context, insecure bool, sessStore *config.ClientSessionStore, gatewayURL, token string, forceLocal bool) error {
	c := client.NewHTTPClient(insecure)
	if err := c.Logout(ctx, gatewayURL, token); err != nil {
		if !forceLocal {
			return err
		}
		fmt.Fprintf(os.Stderr, "[epassh] warning: server logout for %s failed (%v); clearing local session due to --force\n", gatewayURL, err)
	}
	if sessStore != nil {
		if err := sessStore.DeleteForServer(gatewayURL); err != nil {
			return err
		}
	}
	return nil
}

func runLogout(ctx context.Context, args []string, sessStore *config.ClientSessionStore) int {
	fs := flag.NewFlagSet("logout", flag.ExitOnError)
	hostFlag := fs.String("host", "", "Target SSH host to log out from")
	allFlag := fs.Bool("all", false, "Log out from all cached ePassh servers")
	forceFlag := fs.Bool("force", false, "Remove local cached token even if server revocation fails")
	insecure := fs.Bool("insecure-skip-verify", false, "Allow self-signed TLS certs in dev")
	_ = fs.Parse(args)

	if *allFlag {
		if sessStore == nil {
			fmt.Fprintln(os.Stderr, "[epassh] session store unavailable")
			return 1
		}
		sessions, err := sessStore.UniqueSessions()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
			return 1
		}
		if len(sessions) == 0 {
			fmt.Fprintln(os.Stderr, "[epassh] no active cached sessions")
			return 1
		}
		exitCode := 0
		for _, s := range sessions {
			if err := revokeAndClearSession(ctx, *insecure, sessStore, s.ServerURL, s.Token, *forceFlag); err != nil {
				fmt.Fprintf(os.Stderr, "[epassh] logout failed for %s: %v\n", s.ServerURL, err)
				exitCode = 1
				continue
			}
			fmt.Printf("[ePassh] Logged out from %s (session revoked).\n", s.ServerURL)
		}
		return exitCode
	}

	selector := strings.TrimSpace(*hostFlag)
	if selector == "" && fs.NArg() > 0 {
		arg := strings.TrimSpace(fs.Arg(0))
		if idx := strings.LastIndex(arg, "@"); idx >= 0 {
			arg = arg[idx+1:]
		}
		selector = arg
	}

	var gatewayURL, token string
	if sessStore != nil {
		cached, err := sessStore.Find(selector)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
			return 1
		}
		if cached != nil {
			token = cached.Token
			gatewayURL = cached.ServerURL
		}
	}
	if gatewayURL == "" {
		fmt.Fprintln(os.Stderr, "[epassh] no cached session found; pass --host <host> or --all")
		return 1
	}
	if token == "" {
		fmt.Fprintf(os.Stderr, "[epassh] not logged in to %s\n", gatewayURL)
		return 1
	}

	if err := revokeAndClearSession(ctx, *insecure, sessStore, gatewayURL, token, *forceFlag); err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] logout failed for %s: %v\n", gatewayURL, err)
		return 1
	}
	fmt.Printf("[ePassh] Logged out from %s (session revoked).\n", gatewayURL)
	return 0
}

type connectConfig struct {
	sshArgs       []string
	inviteToken   string
	explicitLogin bool
	autoLogout    bool
	insecureTLS   bool
	qrDump        string
}

func parseConnectFlags(rawArgs []string) (connectConfig, error) {
	var cfg connectConfig
	flagsWithValue := map[string]bool{
		"-b": true, "-c": true, "-D": true, "-E": true, "-e": true,
		"-F": true, "-I": true, "-i": true, "-J": true, "-L": true,
		"-l": true, "-m": true, "-O": true, "-o": true, "-p": true,
		"-Q": true, "-R": true, "-S": true, "-W": true, "-w": true,
	}

	seenDest := false
	inRemoteCmd := false

	for i := 0; i < len(rawArgs); i++ {
		arg := rawArgs[i]
		if inRemoteCmd {
			cfg.sshArgs = append(cfg.sshArgs, arg)
			continue
		}

		switch {
		case arg == "--login" || arg == "-login" || arg == "--loginpassport" || arg == "-loginpassport":
			cfg.explicitLogin = true
		case arg == "--logout" || arg == "-logout":
			cfg.autoLogout = true
		case arg == "--user" || arg == "-user":
			if i+1 >= len(rawArgs) || strings.TrimSpace(rawArgs[i+1]) == "" {
				return cfg, errors.New("--user requires a username value")
			}
			cfg.sshArgs = append(cfg.sshArgs, "-l", strings.TrimSpace(rawArgs[i+1]))
			i++
		case strings.HasPrefix(arg, "--user="):
			u := strings.TrimSpace(strings.TrimPrefix(arg, "--user="))
			if u == "" {
				return cfg, errors.New("--user requires a username value")
			}
			cfg.sshArgs = append(cfg.sshArgs, "-l", u)
		case strings.HasPrefix(arg, "-user="):
			u := strings.TrimSpace(strings.TrimPrefix(arg, "-user="))
			if u == "" {
				return cfg, errors.New("--user requires a username value")
			}
			cfg.sshArgs = append(cfg.sshArgs, "-l", u)
		case arg == "--invite" || arg == "-invite":
			if i+1 >= len(rawArgs) {
				return cfg, errors.New("--invite requires a token value")
			}
			cfg.inviteToken = rawArgs[i+1]
			i++
		case strings.HasPrefix(arg, "--invite="):
			cfg.inviteToken = strings.TrimPrefix(arg, "--invite=")
		case arg == "--qr-dump":
			if i+1 >= len(rawArgs) {
				return cfg, errors.New("--qr-dump requires a path")
			}
			cfg.qrDump = rawArgs[i+1]
			i++
		case strings.HasPrefix(arg, "--qr-dump="):
			cfg.qrDump = strings.TrimPrefix(arg, "--qr-dump=")
		case arg == "--insecure-skip-verify":
			cfg.insecureTLS = true
		default:
			if !seenDest && strings.HasPrefix(arg, "--") {
				return cfg, fmt.Errorf("unknown option %q (use epassh flags before user@host, and single-dash OpenSSH flags like -p 2222)", arg)
			}
			cfg.sshArgs = append(cfg.sshArgs, arg)
			if seenDest {
				inRemoteCmd = true
				continue
			}
			if flagsWithValue[arg] && i+1 < len(rawArgs) {
				i++
				cfg.sshArgs = append(cfg.sshArgs, rawArgs[i])
				continue
			}
			if !strings.HasPrefix(arg, "-") {
				seenDest = true
			}
		}
	}
	return cfg, nil
}

func promptActionChoice(in io.Reader, out io.Writer, targetUser, targetHost string) (string, error) {
	fmt.Fprintf(out, "\n[ePassh] Select action for %s@%s:\n", targetUser, targetHost)
	fmt.Fprintln(out, "  1) Login with ePass")
	fmt.Fprintln(out, "  2) Register with ePass")
	fmt.Fprintln(out, "  3) Update passport")
	fmt.Fprint(out, "Enter choice (1, 2, or 3): ")

	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && len(strings.TrimSpace(line)) == 0 {
		return "", errors.New("no choice entered; enter 1, 2, or 3 (or specify --login)")
	}
	switch strings.TrimSpace(line) {
	case "1":
		return "login", nil
	case "2":
		return "register", nil
	case "3":
		return "update", nil
	default:
		return "", errors.New("invalid choice; enter 1, 2, or 3 (no default fallback)")
	}
}

func decideConnectMode(in io.Reader, out io.Writer, isTTY bool, explicitLogin bool, targetUser, targetHost string) (string, error) {
	if explicitLogin {
		return "login", nil
	}
	if !isTTY {
		return "", errors.New("non-interactive session requires explicit --login (or use -registerpassport, -updatepassport, deleteAccount)")
	}
	return promptActionChoice(in, out, targetUser, targetHost)
}

func resolveConnectGatewayURL(ctx context.Context, cfg connectConfig, targetHost string, sessStore *config.ClientSessionStore) (string, string, error) {
	var gatewayURL, cachedToken string
	if sessStore != nil && targetHost != "" {
		if cached, err := sessStore.Find(targetHost); err == nil && cached != nil {
			cachedToken = cached.Token
			gatewayURL = cached.ServerURL
		}
	}
	if gatewayURL != "" {
		return gatewayURL, cachedToken, nil
	}
	discovered, err := sshwrap.DiscoverGatewayURL(ctx, sshwrap.ConnectOptions{
		SSHArgs: cfg.sshArgs,
	})
	if err != nil {
		return "", "", err
	}
	return discovered, cachedToken, nil
}

func runConnect(ctx context.Context, rawArgs []string, sessStore *config.ClientSessionStore) int {
	cfg, err := parseConnectFlags(rawArgs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 2
	}

	targetUser, targetHost, _ := sshwrap.ResolveSSHArgs(cfg.sshArgs, sshwrap.DefaultUsername())
	if targetHost == "" {
		fmt.Fprintln(os.Stderr, "[epassh] missing remote host (usage: epassh [--login] [ssh-options] user@host)")
		return 2
	}

	isTTY := os.Stdin != nil && term.IsTerminal(int(os.Stdin.Fd()))
	mode, err := decideConnectMode(os.Stdin, os.Stdout, isTTY, cfg.explicitLogin, targetUser, targetHost)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
		return 2
	}

	switch mode {
	case "register":
		gatewayURL, existingToken, gerr := resolveConnectGatewayURL(ctx, cfg, targetHost, sessStore)
		if gerr != nil {
			fmt.Fprintf(os.Stderr, "[epassh] %v\n", gerr)
			return 1
		}
		invite := strings.TrimSpace(cfg.inviteToken)
		if invite == "" {
			fmt.Print("Enrollment invite token (press Enter if open registration is enabled): ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			invite = strings.TrimSpace(line)
		}
		res, rerr := executeQRFlow(ctx, gatewayURL, "register", targetUser, invite, existingToken, cfg.insecureTLS, cfg.qrDump, sessStore)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "[epassh] Registration failed: %v\n", rerr)
			return 1
		}
		fmt.Printf("\n[ePassh] Passport registered successfully for SSH user %q (UUID: %s).\n", res.SSHUsername, res.EpassUUID)
		return 0

	case "update":
		gatewayURL, existingToken, gerr := resolveConnectGatewayURL(ctx, cfg, targetHost, sessStore)
		if gerr != nil {
			fmt.Fprintf(os.Stderr, "[epassh] %v\n", gerr)
			return 1
		}
		res, uerr := executeQRFlow(ctx, gatewayURL, "update", targetUser, "", existingToken, cfg.insecureTLS, cfg.qrDump, sessStore)
		if uerr != nil {
			fmt.Fprintf(os.Stderr, "[epassh] Update passport failed: %v\n", uerr)
			return 1
		}
		fmt.Printf("\n[ePassh] %s\n", res.Message)
		return 0
	}

	ciToken := strings.TrimSpace(os.Getenv("EPASSH_TOKEN"))
	var sessionGateway, sessionToken string
	code, err := sshwrap.RunSSH(ctx, sshwrap.ConnectOptions{
		SSHArgs:      cfg.sshArgs,
		BearerToken:  ciToken,
		InsecureTLS:  cfg.insecureTLS,
		QRDumpPath:   cfg.qrDump,
		SessionStore: sessStore,
		Stdin:        os.Stdin,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		OnSession: func(gatewayURL, tok, _, _, _ string) {
			sessionGateway = gatewayURL
			sessionToken = tok
		},
	})
	if err != nil && code == 0 {
		code = 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[epassh] %v\n", err)
	}

	// Interactive laptops always revoke fresh QR tokens when SSH exits so nothing remains on disk.
	// When reusing EPASSH_TOKEN, keep it valid for future deploys unless --logout was explicitly passed.
	reusedCIToken := ciToken != "" && sessionToken == ciToken
	shouldLogout := (cfg.autoLogout && sessionToken != "") || (!reusedCIToken && isTTY && sessionToken != "")
	if shouldLogout && sessionGateway != "" {
		logoutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if lerr := revokeAndClearSession(logoutCtx, cfg.insecureTLS, sessStore, sessionGateway, sessionToken, false); lerr != nil {
			fmt.Fprintf(os.Stderr, "[epassh] auto-logout failed for %s: %v\n", sessionGateway, lerr)
			if code == 0 {
				code = 1
			}
		} else {
			fmt.Printf("[ePassh] Logged out from %s (session revoked).\n", sessionGateway)
		}
		cancel()
	}

	return code
}
