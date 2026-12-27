package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ghazali/epassh/internal/config"
	"github.com/ghazali/epassh/internal/crypto"
	"github.com/ghazali/epassh/internal/logging"
	"github.com/ghazali/epassh/internal/pamipc"
	"github.com/ghazali/epassh/internal/passport"
	"github.com/ghazali/epassh/internal/protocol"
	"github.com/ghazali/epassh/internal/store"
)

func resolveDefaultConfigPath(flagVal string) string {
	if _, err := os.Stat(flagVal); err == nil {
		return flagVal
	}
	for _, candidate := range []string{"/etc/epassh/epassh.json", "/etc/epassh/server.json", "config/epassh.json"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

func main() {
	cfgFlag := flag.String("config", "/etc/epassh/epassh.json", "Path to server JSON configuration")
	envFlag := flag.String("env", "", "Optional path to .env file")
	flag.Parse()

	if *envFlag != "" {
		_ = os.Setenv("EPASSH_ENV_FILE", *envFlag)
	}
	cfgPath := resolveDefaultConfigPath(*cfgFlag)

	cfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		log.Fatalf("[epasshd] failed to load config: %v", err)
	}

	appLog, err := logging.Open(cfg.LogFile)
	if err != nil {
		log.Printf("[epasshd] warning: could not open log file %q (%v); falling back to stderr", cfg.LogFile, err)
		appLog, _ = logging.Open("")
	} else {
		defer appLog.Close()
	}

	if err := cfg.ValidateSDKIdentity(); err != nil {
		appLog.Error("EPASSHD", "invalid SDK identity config", "error", err)
		os.Exit(1)
	}

	idSvc, err := passport.NewIdentityService(cfg.PassportLookupKey)
	if err != nil {
		appLog.Error("EPASSHD", "invalid passport_lookup_key", "error", err)
		os.Exit(1)
	}
	fieldEnc, err := crypto.NewFieldEncryptor(cfg.FieldEncryptionKey, cfg.FieldEncryptionSalt)
	if err != nil {
		appLog.Error("EPASSHD", "invalid field encryption config", "error", err)
		os.Exit(1)
	}

	st, err := store.Open(cfg.DBPath, idSvc, fieldEnc)
	if err != nil {
		appLog.Error("EPASSHD", "failed to open database", "db_path", cfg.DBPath, "error", err)
		os.Exit(1)
	}
	defer st.Close()

	pamMgr := pamipc.NewManager(
		cfg.PublicURL,
		time.Duration(cfg.ChallengeTTLSeconds)*time.Second,
		time.Duration(cfg.HandoffTTLSeconds)*time.Second,
	)

	var ipcLn interface{ Close() error }
	if cfg.PAMSocketPath != "" {
		ln, err := pamipc.ServeSocket(cfg.PAMSocketPath, pamMgr, cfg.GatewayURL(""))
		if err != nil {
			appLog.Error("EPASSHD", "failed to bind PAM IPC socket", "socket", cfg.PAMSocketPath, "error", err)
			os.Exit(1)
		}
		ipcLn = ln
		defer ipcLn.Close()
		appLog.Info("EPASSHD", "PAM IPC listening", "socket", cfg.PAMSocketPath)
	}

	gw := protocol.NewGateway(cfg, st, pamMgr)
	gw.SetLogger(appLog)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          appLog.StdLogger(),
	}

	appLog.Info("EPASSHD", "starting daemon",
		"config", cfgPath,
		"log_file", cfg.LogFile,
		"anti_qcp", cfg.AntiQCP,
		"attestation_mode", cfg.AttestationMode,
		"listen", cfg.ListenAddr,
		"gateway", cfg.GatewayPath,
	)

	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSCertFile != "" && cfg.TLSKeyFile != "" {
			appLog.Info("EPASSHD", "HTTPS listening", "addr", cfg.ListenAddr)
			errCh <- srv.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			appLog.Info("EPASSHD", "HTTP listening (terminate TLS via reverse proxy or tunnel for mobile)", "addr", cfg.ListenAddr)
			errCh <- srv.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		appLog.Info("EPASSHD", "shutting down on signal", "signal", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			appLog.Error("EPASSHD", "server error", "error", err)
			os.Exit(1)
		}
	}
}
