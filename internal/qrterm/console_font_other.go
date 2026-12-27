//go:build !windows

package qrterm

import (
	"io"
	"os"

	"golang.org/x/term"
)

// ConsoleFitter clears interactive non-Windows terminals around centered QR flows.
type ConsoleFitter struct {
	out      io.Writer
	rendered bool
}

func NewConsoleFitter(w io.Writer) *ConsoleFitter {
	f, ok := w.(*os.File)
	if !ok || f == nil || !term.IsTerminal(int(f.Fd())) {
		return &ConsoleFitter{}
	}
	return &ConsoleFitter{out: w}
}

func (*ConsoleFitter) CanScale() bool { return false }

func (*ConsoleFitter) CurrentFontSize() (int, int, bool) { return 0, 0, false }

func (*ConsoleFitter) FitForQR(_, _ int) bool { return false }

func (cf *ConsoleFitter) ClearScreen() bool {
	if cf == nil || cf.out == nil {
		return false
	}
	cf.rendered = true
	_, _ = io.WriteString(cf.out, "\x1b[0m\x1b[2J\x1b[H")
	return true
}

func (cf *ConsoleFitter) Restore() {
	if cf == nil || !cf.rendered || cf.out == nil {
		return
	}
	_, _ = io.WriteString(cf.out, "\x1b[0m\x1b[2J\x1b[H")
	cf.rendered = false
}
