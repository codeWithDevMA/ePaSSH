//go:build windows

package sshwrap

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/UserExistsError/conpty"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

type windowsPTY struct {
	cpty      *conpty.ConPty
	closeOnce sync.Once
	closeErr  error
}

func (w *windowsPTY) Read(p []byte) (int, error)  { return w.cpty.Read(p) }
func (w *windowsPTY) Write(p []byte) (int, error) { return w.cpty.Write(p) }
func (w *windowsPTY) Close() error {
	w.closeOnce.Do(func() {
		w.closeErr = w.cpty.Close()
	})
	return w.closeErr
}
func (w *windowsPTY) Resize(cols, rows int) error      { return w.cpty.Resize(cols, rows) }
func (w *windowsPTY) Wait(ctx context.Context) (int, error) {
	code, err := w.cpty.Wait(ctx)
	return int(code), err
}

func startSSHPTY(sshBinary string, args []string, cols, rows int, env []string) (PTYSession, error) {
	bin, err := resolveSSHBinary(sshBinary)
	if err != nil {
		return nil, err
	}

	cmdLine := quoteWindowsArg(bin)
	for _, a := range args {
		cmdLine += " " + quoteWindowsArg(a)
	}

	cpty, err := conpty.Start(
		cmdLine,
		conpty.ConPtyDimensions(cols, rows),
		conpty.ConPtyEnv(env),
	)
	if err != nil {
		return nil, fmt.Errorf("start Windows ConPTY for %s: %w", bin, err)
	}
	return &windowsPTY{cpty: cpty}, nil
}

func resolveSSHBinary(sshBinary string) (string, error) {
	if bin := strings.TrimSpace(sshBinary); bin != "" {
		return bin, nil
	}

	resolved, err := exec.LookPath("ssh.exe")
	if err != nil {
		return "", fmt.Errorf("Windows OpenSSH client ssh.exe is required on PATH; install the Windows OpenSSH Client: %w", err)
	}
	return resolved, nil
}

func quoteWindowsArg(arg string) string {
	if arg == "" {
		return `""`
	}
	if !strings.ContainsAny(arg, " \t\n\v\"") {
		return arg
	}
	return windows.EscapeArg(arg)
}

// EnableConsoleVT enables ANSI virtual-terminal escape processing and processed
// output on Windows Console Host (cmd.exe / PowerShell) so bright-white QR backgrounds
// and interactive prompts render properly across all epassh subcommands.
func EnableConsoleVT() {
	for _, h := range []windows.Handle{windows.Stdout, windows.Stderr} {
		var mode uint32
		if err := windows.GetConsoleMode(h, &mode); err == nil {
			_ = windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT)
		}
	}
}

func enableConsoleVT() {
	EnableConsoleVT()
}

func watchResize(stdin *os.File, sess PTYSession) func() {
	if stdin == nil || !term.IsTerminal(int(stdin.Fd())) {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		prevW, prevH, _ := term.GetSize(int(stdin.Fd()))
		t := time.NewTicker(350 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				w, h, err := term.GetSize(int(stdin.Fd()))
				if err == nil && w > 0 && h > 0 && (w != prevW || h != prevH) {
					prevW, prevH = w, h
					_ = sess.Resize(w, h)
				}
			}
		}
	}()
	return func() { close(done) }
}
