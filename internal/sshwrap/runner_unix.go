//go:build !windows

package sshwrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/creack/pty"
	"golang.org/x/term"
)

type unixPTY struct {
	ptmx      *os.File
	cmd       *exec.Cmd
	closeOnce sync.Once
	closeErr  error
}

func (u *unixPTY) Read(p []byte) (int, error)  { return u.ptmx.Read(p) }
func (u *unixPTY) Write(p []byte) (int, error) { return u.ptmx.Write(p) }
func (u *unixPTY) Close() error {
	u.closeOnce.Do(func() {
		u.closeErr = u.ptmx.Close()
	})
	return u.closeErr
}
func (u *unixPTY) Resize(cols, rows int) error {
	return pty.Setsize(u.ptmx, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}
func (u *unixPTY) Wait(ctx context.Context) (int, error) {
	err := u.cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func startSSHPTY(sshBinary string, args []string, cols, rows int, env []string) (PTYSession, error) {
	bin := strings.TrimSpace(sshBinary)
	if bin == "" {
		resolved, err := exec.LookPath("ssh")
		if err != nil {
			bin = "/usr/bin/ssh"
		} else {
			bin = resolved
		}
	}

	cmd := exec.Command(bin, args...)
	cmd.Env = env
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(cols),
		Rows: uint16(rows),
	})
	if err != nil {
		return nil, fmt.Errorf("start POSIX PTY for %s: %w", bin, err)
	}
	return &unixPTY{ptmx: ptmx, cmd: cmd}, nil
}

// EnableConsoleVT is a no-op on POSIX terminals (VT processing is native).
func EnableConsoleVT() {}

func enableConsoleVT() {}

func watchResize(stdin *os.File, sess PTYSession) func() {
	if stdin == nil || !term.IsTerminal(int(stdin.Fd())) {
		return func() {}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				signal.Stop(ch)
				return
			case <-ch:
				if w, h, err := term.GetSize(int(stdin.Fd())); err == nil && w > 0 && h > 0 {
					_ = sess.Resize(w, h)
				}
			}
		}
	}()
	return func() { close(done) }
}
