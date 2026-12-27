package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/ghazali/epassh/internal/config"
	"github.com/ghazali/epassh/internal/crypto"
	"github.com/ghazali/epassh/internal/passport"
	"github.com/ghazali/epassh/internal/store"
)

const defaultConfigPath = "/etc/epassh/epassh.json"

func resolveExistingConfig(flagVal string) string {
	if _, err := os.Stat(flagVal); err == nil {
		return flagVal
	}
	for _, c := range []string{"/etc/epassh/epassh.json", "/etc/epassh/server.json", "config/epassh.json"} {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	switch sub {
	case "init":
		cmdInit(os.Args[2:])
	case "invite":
		cmdInvite(os.Args[2:])
	case "users":
		cmdUsers(os.Args[2:])
	case "map":
		cmdMap(os.Args[2:])
	case "delete":
		cmdDelete(os.Args[2:])
	case "fresh":
		cmdFresh(os.Args[2:])
	case "logs":
		cmdLogs(os.Args[2:])
	case "restart", "reload":
		cmdRestart(os.Args[2:])
	case "enable":
		cmdToggleSSH(true, os.Args[2:])
	case "disable":
		cmdToggleSSH(false, os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`epassh-server — server provisioning & administration CLI

Usage:
  epassh-server init    [--config /etc/epassh/epassh.json] [--env /etc/epassh/.env] [--public-url https://...]
  epassh-server invite  [--config /etc/epassh/epassh.json] --user <ssh_user> [--ttl 15m]
  epassh-server users   [--config /etc/epassh/epassh.json]
  epassh-server map     [--config /etc/epassh/epassh.json] --uuid <epass_uuid> --user <ssh_user>
  epassh-server delete  [--config /etc/epassh/epassh.json] --uuid <epass_uuid>
  epassh-server fresh   [--config /etc/epassh/epassh.json] [--seed-user <ssh_user>] [--yes]
  epassh-server logs    [--config /etc/epassh/epassh.json] [--lines 50]
  epassh-server restart [--config /etc/epassh/epassh.json] [--env /etc/epassh/.env] [--log-file /var/log/epassh/epasshd.out.log]
  epassh-server enable  [--dropin /etc/ssh/sshd_config.d/99-epassh.conf] [--no-reload]
  epassh-server disable [--dropin /etc/ssh/sshd_config.d/99-epassh.conf] [--no-reload]`)
}

func randomB64(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Config JSON output path (analogous to config/epass.php)")
	envPath := fs.String("env", "", "Environment file output path (defaults to <config_dir>/.env)")
	publicURL := fs.String("public-url", "", "Public HTTPS base URL (e.g. https://ssh.example.com)")
	listenAddr := fs.String("listen", "127.0.0.1:8443", "Listen address")
	dbPath := fs.String("db", "/var/lib/epassh/epassh.db", "Encrypted datastore path")
	logFile := fs.String("log-file", "/var/log/epassh/epassh.log", "Structured log file path")
	pamSock := fs.String("pam-socket", "/run/epassh/pam.sock", "PAM Unix socket path")
	antiQCP := fs.Bool("anti-qcp", false, "Enable ML-KEM-768 post-quantum crypto")
	openReg := fs.Bool("allow-open-registration", false, "Allow registration without an invite token")
	sdkAPIKey := fs.String("sdk-api-key", "", "SDK API key (hashed with SHA-256)")
	sdkAPIKeyHash := fs.String("sdk-api-key-hash", "", "SDK API key SHA-256 hex")
	sdkPlatform := fs.String("sdk-platform", "android", "SDK platform (android|ios)")
	sdkPackage := fs.String("sdk-package", "", "SDK package name")
	sdkCert := fs.String("sdk-cert", "", "SDK certificate SHA-256 fingerprint")
	sdkLabel := fs.String("sdk-label", "ePassh SSH", "Display label in Authenticator")
	_ = fs.Parse(args)

	cfg := config.DefaultServerConfig()
	cfg.ListenAddr = *listenAddr
	cfg.PublicURL = *publicURL
	cfg.DBPath = *dbPath
	cfg.LogFile = *logFile
	cfg.PAMSocketPath = *pamSock
	cfg.AntiQCP = *antiQCP
	cfg.AllowOpenRegistration = *openReg
	cfg.PassportLookupKey = "base64:" + randomB64(32)
	cfg.FieldEncryptionKey = randomB64(32)
	cfg.FieldEncryptionSalt = randomB64(32)
	cfg.SDKAPIKey = *sdkAPIKey
	cfg.SDKAPIKeyHash = *sdkAPIKeyHash
	cfg.SDKPlatform = *sdkPlatform
	cfg.SDKPackageName = *sdkPackage
	cfg.SDKCertHash = *sdkCert
	cfg.SDKLabel = *sdkLabel
	cfg.Normalize()
	cfg.SDKAPIKey = ""

	targetEnv := strings.TrimSpace(*envPath)
	if targetEnv == "" {
		targetEnv = filepath.Join(filepath.Dir(*cfgPath), ".env")
	}

	if err := os.MkdirAll(filepath.Dir(*cfgPath), 0o750); err != nil {
		log.Fatalf("create config dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(targetEnv), 0o750); err != nil {
		log.Fatalf("create env dir: %v", err)
	}

	// Write .env holding secrets & environment flags (like Laravel .env)
	envBody := fmt.Sprintf(`# ePassh Environment Configuration
EPASSH_PUBLIC_URL=%s
EPASSH_LISTEN_ADDR=%s
EPASSH_GATEWAY_PATH=%s
EPASSH_PAM_SOCKET=%s
EPASSH_DB_PATH=%s
EPASSH_LOG_FILE=%s

EPASS_ATTESTATION_MODE=%s
ANTI_QCP=%t
EPASS_AIRPORT_MODE=%t
EPASSH_ALLOW_OPEN_REGISTRATION=%t
EPASSH_ALLOW_EXPIRED_PASSPORTS=%t

EPASS_PASSPORT_LOOKUP_KEY=%s
EPASS_FIELD_ENCRYPTION_KEY=%s
EPASS_FIELD_ENCRYPTION_SALT=%s

EPASS_SDK_API_KEY_HASH=%s
EPASS_SDK_PLATFORM=%s
EPASS_SDK_PACKAGE_NAME=%s
EPASS_SDK_CERT_HASH=%s
EPASS_SDK_LABEL=%q
EPASS_SDK_BACKEND_URL=%s
`,
		cfg.PublicURL, cfg.ListenAddr, cfg.GatewayPath, cfg.PAMSocketPath, cfg.DBPath, cfg.LogFile,
		cfg.AttestationMode, cfg.AntiQCP, cfg.AirportMode, cfg.AllowOpenRegistration, cfg.AllowExpiredPassports,
		cfg.PassportLookupKey, cfg.FieldEncryptionKey, cfg.FieldEncryptionSalt,
		cfg.SDKAPIKeyHash, cfg.SDKPlatform, cfg.SDKPackageName, cfg.SDKCertHash, cfg.SDKLabel, cfg.SDKBackendURL,
	)
	if err := os.WriteFile(targetEnv, []byte(envBody), 0o600); err != nil {
		log.Fatalf("write .env: %v", err)
	}

	// Write epassh.json non-secret structural config (secrets live in .env, loaded automatically!)
	publicCfg := cfg
	publicCfg.PassportLookupKey = ""
	publicCfg.FieldEncryptionKey = ""
	publicCfg.FieldEncryptionSalt = ""
	publicCfg.SDKAPIKeyHash = ""
	raw, err := json.MarshalIndent(publicCfg, "", "  ")
	if err != nil {
		log.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(*cfgPath, raw, 0o640); err != nil {
		log.Fatalf("write config: %v", err)
	}

	fmt.Printf("Generated epassh .env   at %s (mode 0600)\n", targetEnv)
	fmt.Printf("Generated epassh config at %s (mode 0640)\n", *cfgPath)
}

func openStoreFromConfig(cfgPath string) (*store.Store, config.ServerConfig) {
	resolved := resolveExistingConfig(cfgPath)
	cfg, err := config.LoadServerConfig(resolved)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	idSvc, err := passport.NewIdentityService(cfg.PassportLookupKey)
	if err != nil {
		log.Fatalf("identity service: %v", err)
	}
	fe, err := crypto.NewFieldEncryptor(cfg.FieldEncryptionKey, cfg.FieldEncryptionSalt)
	if err != nil {
		log.Fatalf("field encryptor: %v", err)
	}
	st, err := store.Open(cfg.DBPath, idSvc, fe)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	return st, cfg
}

func cmdInvite(args []string) {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Server config path")
	user := fs.String("user", "", "Target Linux/SSH username")
	ttl := fs.Duration("ttl", 15*time.Minute, "Invite TTL")
	_ = fs.Parse(args)

	if strings.TrimSpace(*user) == "" {
		log.Fatal("--user is required")
	}
	st, _ := openStoreFromConfig(*cfgPath)
	defer st.Close()

	tok, err := st.CreateInvite(*user, *ttl)
	if err != nil {
		log.Fatalf("create invite: %v", err)
	}
	fmt.Printf("Invite created for SSH user %q (expires in %s):\n%s\n", *user, ttl.String(), tok)
	fmt.Printf("\nUser command:\n  epassh -registerpassport --user %s --invite %s\n", *user, tok)
}

func cmdUsers(args []string) {
	fs := flag.NewFlagSet("users", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Server config path")
	_ = fs.Parse(args)

	st, _ := openStoreFromConfig(*cfgPath)
	defer st.Close()

	users, err := st.ListUsers()
	if err != nil {
		log.Fatalf("list users: %v", err)
	}
	if len(users) == 0 {
		fmt.Println("No registered ePassh users.")
		return
	}
	for _, u := range users {
		fmt.Printf("%s  %-24s  SSH=%v  expires=%s\n",
			u.UUID, strings.TrimSpace(u.GivenNames+" "+u.Surname), u.SSHUsernames, u.CurrentExpiryDate)
	}
}

func cmdMap(args []string) {
	fs := flag.NewFlagSet("map", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Server config path")
	uuidStr := fs.String("uuid", "", "ePass UUID")
	user := fs.String("user", "", "SSH username")
	_ = fs.Parse(args)

	if strings.TrimSpace(*uuidStr) == "" || strings.TrimSpace(*user) == "" {
		log.Fatal("--uuid and --user are required")
	}
	st, _ := openStoreFromConfig(*cfgPath)
	defer st.Close()
	if err := st.MapSSHUser(*uuidStr, *user); err != nil {
		log.Fatalf("map user: %v", err)
	}
	fmt.Printf("Mapped %s -> SSH user %s\n", *uuidStr, *user)
}

func cmdDelete(args []string) {
	fs := flag.NewFlagSet("delete", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Server config path")
	uuidStr := fs.String("uuid", "", "ePass UUID")
	_ = fs.Parse(args)

	if strings.TrimSpace(*uuidStr) == "" {
		log.Fatal("--uuid is required")
	}
	st, _ := openStoreFromConfig(*cfgPath)
	defer st.Close()
	if err := st.DeleteByUUID(*uuidStr); err != nil {
		log.Fatalf("delete user: %v", err)
	}
	fmt.Printf("Deleted ePass UUID %s\n", *uuidStr)
}

func resolveActiveCallerSSHUser(explicit string) string {
	if u := strings.TrimSpace(explicit); u != "" {
		return u
	}
	if u := strings.TrimSpace(os.Getenv("SUDO_USER")); u != "" {
		return u
	}
	if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
		return u
	}
	return strings.TrimSpace(os.Getenv("USERNAME"))
}

func cmdFresh(args []string) {
	fs := flag.NewFlagSet("fresh", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Server config path")
	user := fs.String("user", "", "Logged-in SSH username (defaults to active SUDO_USER/USER)")
	seedUser := fs.String("seed-user", "", "Optional SSH username to issue a fresh enrollment invite for")
	ttl := fs.Duration("ttl", 15*time.Minute, "Seeded invite TTL")
	yes := fs.Bool("yes", false, "Skip interactive confirmation prompt")
	_ = fs.Parse(args)

	caller := resolveActiveCallerSSHUser(*user)
	if !*yes {
		fmt.Printf("This will wipe all registered ePassh identities and sessions (active user: %s).\nType FRESH to continue: ", caller)
		var line string
		_, _ = fmt.Scanln(&line)
		if strings.TrimSpace(line) != "FRESH" {
			log.Fatal("aborted")
		}
	}

	st, _ := openStoreFromConfig(*cfgPath)
	defer st.Close()

	invite, err := st.FreshResetIfLoggedIn(caller, *seedUser, *ttl)
	if err != nil {
		log.Fatalf("fresh reset blocked: %v", err)
	}
	fmt.Println("ePassh datastore reset complete.")
	if invite != "" {
		fmt.Printf("Seeded single-use invite for %q (expires in %s):\n%s\n", strings.TrimSpace(*seedUser), ttl.String(), invite)
	}
}

func cmdLogs(args []string) {
	fs := flag.NewFlagSet("logs", flag.ExitOnError)
	cfgPath := fs.String("config", defaultConfigPath, "Server config path")
	lines := fs.Int("lines", 50, "Number of trailing log lines to print")
	_ = fs.Parse(args)

	cfg, err := config.LoadServerConfig(resolveExistingConfig(*cfgPath))
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	f, err := os.Open(cfg.LogFile)
	if err != nil {
		log.Fatalf("open log file %s: %v", cfg.LogFile, err)
	}
	defer f.Close()

	all, err := io.ReadAll(f)
	if err != nil {
		log.Fatalf("read log file: %v", err)
	}
	parts := strings.Split(strings.TrimRight(string(all), "\r\n"), "\n")
	start := 0
	if *lines > 0 && len(parts) > *lines {
		start = len(parts) - *lines
	}
	for _, line := range parts[start:] {
		fmt.Println(line)
	}
}

const epasshDropinConf = `# Managed by epassh-server — leaves /usr/sbin/sshd binary and /etc/ssh/sshd_config untouched.
UsePAM yes
KbdInteractiveAuthentication yes
AuthenticationMethods keyboard-interactive
PasswordAuthentication no
PubkeyAuthentication no
LoginGraceTime 180
`

func cmdToggleSSH(enable bool, args []string) {
	action := "disable"
	if enable {
		action = "enable"
	}
	fs := flag.NewFlagSet(action, flag.ExitOnError)
	dropinPath := fs.String("dropin", "/etc/ssh/sshd_config.d/99-epassh.conf", "OpenSSH drop-in config path")
	noReload := fs.Bool("no-reload", false, "Skip sshd -t and systemctl reload")
	_ = fs.Parse(args)

	if enable {
		if err := os.MkdirAll(filepath.Dir(*dropinPath), 0o755); err != nil {
			log.Fatalf("create drop-in dir: %v", err)
		}
		if err := os.WriteFile(*dropinPath, []byte(epasshDropinConf), 0o644); err != nil {
			log.Fatalf("write %s: %v", *dropinPath, err)
		}
		fmt.Printf("Enabled ePassh OpenSSH drop-in at %s\n", *dropinPath)
	} else {
		if err := os.Remove(*dropinPath); err != nil && !os.IsNotExist(err) {
			log.Fatalf("remove %s: %v", *dropinPath, err)
		}
		fmt.Printf("Disabled ePassh OpenSSH drop-in at %s\n", *dropinPath)
	}

	if *noReload {
		return
	}
	if _, err := exec.LookPath("sshd"); err == nil {
		out, err := exec.Command("sshd", "-t").CombinedOutput()
		if err != nil {
			log.Fatalf("sshd -t failed: %v\n%s", err, string(out))
		}
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "reload", "ssh").Run()
		}
	}
}

func resolveDaemonBinary(explicit string) (string, error) {
	resolved := strings.TrimSpace(explicit)
	if resolved == "" {
		if _, err := os.Stat("/usr/local/bin/epasshd"); err == nil {
			resolved = "/usr/local/bin/epasshd"
		} else if p, err := exec.LookPath("epasshd"); err == nil {
			resolved = p
		}
	}
	if resolved == "" {
		return "", fmt.Errorf("epasshd binary not found in /usr/local/bin/epasshd or PATH")
	}
	if strings.EqualFold(filepath.Base(resolved), "epassh-server") {
		return "", fmt.Errorf("refusing to run CLI binary %q as epasshd daemon", resolved)
	}
	return resolved, nil
}

func buildDaemonArgs(cfgPath, envPath string) []string {
	args := []string{"--config", cfgPath}
	if strings.TrimSpace(envPath) == "" {
		candidate := filepath.Join(filepath.Dir(cfgPath), ".env")
		if _, err := os.Stat(candidate); err == nil {
			envPath = candidate
		}
	}
	if strings.TrimSpace(envPath) != "" {
		args = append(args, "--env", envPath)
	}
	return args
}

func systemdServiceInstalled() bool {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return false
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	for _, unit := range []string{"/etc/systemd/system/epasshd.service", "/lib/systemd/system/epasshd.service"} {
		if _, err := os.Stat(unit); err == nil {
			return true
		}
	}
	return false
}

func cmdRestart(args []string) {
	fs := flag.NewFlagSet("restart", flag.ExitOnError)
	cfgFlag := fs.String("config", defaultConfigPath, "Server config path")
	envFlag := fs.String("env", "", "Environment file path (defaults to <config_dir>/.env if present)")
	logFlag := fs.String("log-file", "/var/log/epassh/epasshd.out.log", "Daemon stdout/stderr log file when systemd is not running")
	daemonFlag := fs.String("daemon", "", "Path to epasshd binary (defaults to /usr/local/bin/epasshd or PATH)")
	_ = fs.Parse(args)

	if systemdServiceInstalled() {
		out, err := exec.Command("systemctl", "restart", "epasshd").CombinedOutput()
		if err != nil {
			log.Fatalf("systemctl restart epasshd failed: %v\n%s", err, strings.TrimSpace(string(out)))
		}
		fmt.Println("Restarted epasshd via systemd")
		return
	}

	cfgPath := resolveExistingConfig(*cfgFlag)
	if cfgPath == "" {
		log.Fatalf("server config not found (checked %s)", *cfgFlag)
	}
	daemonPath, err := resolveDaemonBinary(*daemonFlag)
	if err != nil {
		log.Fatalf("%v", err)
	}

	_ = exec.Command("pkill", "-x", "epasshd").Run()
	time.Sleep(300 * time.Millisecond)

	_ = os.MkdirAll("/run/epassh", 0o755)
	_ = os.MkdirAll(filepath.Dir(*logFlag), 0o755)
	logFile, err := os.OpenFile(*logFlag, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatalf("open daemon log %s: %v", *logFlag, err)
	}

	cmd := exec.Command(daemonPath, buildDaemonArgs(cfgPath, *envFlag)...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		log.Fatalf("start %s: %v", daemonPath, err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case err := <-done:
		_ = logFile.Close()
		tail, _ := os.ReadFile(*logFlag)
		log.Fatalf("epasshd exited immediately (%v)\n%s", err, strings.TrimSpace(string(tail)))
	case <-time.After(400 * time.Millisecond):
		pid := cmd.Process.Pid
		_ = cmd.Process.Release()
		_ = logFile.Close()
		fmt.Printf("Restarted epasshd (pid %d, log %s)\n", pid, *logFlag)
	}
}
