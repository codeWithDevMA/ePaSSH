package qrterm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/term"
)

const (
	// StyleBrightWhiteANSI uses standard 16-color bright-white background (107) and black ink (30).
	StyleBrightWhiteANSI = "\x1b[107;30m"
)

const qrQuietModules = 2

// RenderHalfBlock renders data as a fixed, compact ~500px-class square UTF-8 half-block QR
// on a bright-white background. Every cell inside the QR (including white quiet modules and
// solid black pairs) uses printable block runes ('█' / '▀') instead of ASCII U+0020 spaces
// so Windows cmd.exe window resizing/Maximize (TextBuffer::Reflow) never truncates right-edge
// finder bars or smears stripes across widened columns.
func RenderHalfBlock(data string) (string, int, int, error) {
	return RenderHalfBlockWithStyle(data, StyleBrightWhiteANSI)
}

// RenderHalfBlockWithStyle renders data as a UTF-8 half-block QR code. When sgrPrefix matches
// StyleBrightWhiteANSI, it emits non-space '█'/'▀' cells with matched fg/bg pairs so terminal
// resize reflow cannot strip or smear trailing cells.
func RenderHalfBlockWithStyle(data, sgrPrefix string) (string, int, int, error) {
	return RenderHalfBlockScaled(data, sgrPrefix, 1)
}

// RenderHalfBlockScaled renders data as a UTF-8 half-block QR code where each QR module is
// rendered as a scale x scale square block of modules (scale >= 1). When scale=2, each QR
// module is 2 terminal columns wide and 1 full terminal row tall, doubling physical dimensions.
func RenderHalfBlockScaled(data, sgrPrefix string, scale int) (string, int, int, error) {
	return RenderHalfBlockScaledXY(data, sgrPrefix, scale, scale)
}

// RenderHalfBlockScaledXY renders data as a UTF-8 half-block QR code where each QR module is
// scaleX columns wide and scaleY half-block units tall (2 half-block units = 1 terminal row).
func RenderHalfBlockScaledXY(data, sgrPrefix string, scaleX, scaleY int) (string, int, int, error) {
	if scaleX < 1 {
		scaleX = 1
	}
	if scaleY < 1 {
		scaleY = 1
	}
	qr, err := qrcode.New(data, qrcode.Low)
	if err != nil {
		return "", 0, 0, fmt.Errorf("encode qr: %w", err)
	}
	bitmap := qr.Bitmap()
	n := len(bitmap)
	if n == 0 {
		return "", 0, 0, fmt.Errorf("empty qr bitmap")
	}
	if strings.TrimSpace(sgrPrefix) == "" {
		sgrPrefix = StyleBrightWhiteANSI
	}

	totalX := (n + qrQuietModules*2) * scaleX
	totalY := (n + qrQuietModules*2) * scaleY
	isDark := func(r, c int) bool {
		rr := r/scaleY - qrQuietModules
		cc := c/scaleX - qrQuietModules
		if rr < 0 || rr >= n || cc < 0 || cc >= n {
			return false
		}
		return bitmap[rr][cc]
	}

	useCustomPrefix := sgrPrefix != StyleBrightWhiteANSI

	var b strings.Builder
	for r := 0; r < totalY; r += 2 {
		if useCustomPrefix {
			b.WriteString(sgrPrefix)
			for c := 0; c < totalX; c++ {
				top := isDark(r, c)
				bot := r+1 < totalY && isDark(r+1, c)
				switch {
				case top && bot:
					b.WriteRune('█')
				case top && !bot:
					b.WriteRune('▀')
				case !top && bot:
					b.WriteRune('▄')
				default:
					b.WriteRune(' ')
				}
			}
			b.WriteString("\x1b[0m\n")
			continue
		}

		// Non-space block pairs:
		//  (B, B) -> black fg (30) + black bg (40) + '█'
		//  (W, W) -> bright-white fg (97) + bright-white bg (107) + '█'
		//  (B, W) -> black fg (30) + bright-white bg (107) + '▀'
		//  (W, B) -> bright-white fg (97) + black bg (40) + '▀'
		const (
			seqBB = "\x1b[40;30m"
			seqWW = "\x1b[107;97m"
			seqBW = "\x1b[107;30m"
			seqWB = "\x1b[40;97m"
		)

		lastSeq := ""
		writeCell := func(seq string, ch rune) {
			if seq != lastSeq {
				b.WriteString(seq)
				lastSeq = seq
			}
			b.WriteRune(ch)
		}
		for c := 0; c < totalX; c++ {
			top := isDark(r, c)
			bot := r+1 < totalY && isDark(r+1, c)
			switch {
			case top && bot:
				writeCell(seqBB, '█')
			case !top && !bot:
				writeCell(seqWW, '█')
			case top && !bot:
				writeCell(seqBW, '▀')
			default:
				writeCell(seqWB, '▀')
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	rows := (totalY + 1) / 2
	return b.String(), totalX, rows, nil
}

// RenderSolidScaled renders data as a solid-block ('█'-only) QR code where each QR module
// is scaleX terminal columns wide and scaleY terminal rows tall. Used for web log viewers
// like GitHub Actions where line-height is ~2.6-3x char width and half-blocks ('▀') leave seams.
func RenderSolidScaled(data, sgrPrefix string, scaleX, scaleY int) (string, int, int, error) {
	if scaleX < 1 {
		scaleX = 1
	}
	if scaleY < 1 {
		scaleY = 1
	}
	qr, err := qrcode.New(data, qrcode.Low)
	if err != nil {
		return "", 0, 0, fmt.Errorf("encode qr: %w", err)
	}
	bitmap := qr.Bitmap()
	n := len(bitmap)
	if n == 0 {
		return "", 0, 0, fmt.Errorf("empty qr bitmap")
	}

	totalModules := n + qrQuietModules*2
	seqBB := "\x1b[40;30m"
	seqWW := "\x1b[107;97m"
	if totalModules > 100 {
		// Dense ML-KEM payloads (>100 modules) exceed GitHub Actions' per-line ANSI limit
		// when emitting fg+bg codes per transition; compact fg-only codes prevent truncation.
		seqBB = "\x1b[30m"
		seqWW = "\x1b[97m"
	}
	cols := totalModules * scaleX
	rows := totalModules * scaleY
	block := strings.Repeat("█", scaleX)

	var b strings.Builder
	for mr := 0; mr < totalModules; mr++ {
		rr := mr - qrQuietModules
		var rowBuf strings.Builder
		lastSeq := ""
		for mc := 0; mc < totalModules; mc++ {
			cc := mc - qrQuietModules
			dark := rr >= 0 && rr < n && cc >= 0 && cc < n && bitmap[rr][cc]
			seq := seqWW
			if dark {
				seq = seqBB
			}
			if seq != lastSeq {
				rowBuf.WriteString(seq)
				lastSeq = seq
			}
			rowBuf.WriteString(block)
		}
		rowBuf.WriteString("\x1b[0m\n")
		rowStr := rowBuf.String()
		for sy := 0; sy < scaleY; sy++ {
			b.WriteString(rowStr)
		}
	}
	return b.String(), cols, rows, nil
}

func centerPad(termW, contentWidth int) string {
	if termW <= contentWidth {
		return ""
	}
	return strings.Repeat(" ", (termW-contentWidth)/2)
}

// TerminalSize returns the terminal width and height if w is an interactive terminal.
func TerminalSize(w io.Writer) (int, int, bool) {
	f, ok := w.(*os.File)
	if !ok || f == nil || !term.IsTerminal(int(f.Fd())) {
		return 0, 0, false
	}
	tw, th, err := term.GetSize(int(f.Fd()))
	if err != nil || tw <= 0 {
		return 0, 0, false
	}
	return tw, th, true
}

// WriteCenteredLine writes line horizontally centered when w is an interactive terminal,
// or unpadded otherwise, followed by CRLF.
func WriteCenteredLine(w io.Writer, line string) {
	pad := ""
	if tw, _, ok := TerminalSize(w); ok {
		pad = centerPad(tw, utf8.RuneCountInString(line))
	}
	_, _ = io.WriteString(w, pad+line+"\r\n")
}

func bestQRScaleForFont(baseTotal, termW, termH, fontY int) int {
	if baseTotal <= 0 || termW <= 0 || termH <= 0 {
		return 1
	}
	if fontY <= 0 {
		fontY = 16
	}
	scale := 1
	for {
		next := scale + 1
		nextCols := baseTotal * next
		nextRows := (baseTotal*next + 1) / 2
		if nextCols+2 > termW || nextRows+8 > termH || nextRows*fontY > 600 {
			break
		}
		scale = next
	}
	return scale
}

func bestQRScale(baseTotal, termW, termH int, fitter *ConsoleFitter) int {
	fontY := 16
	if fitter != nil {
		if _, fy, ok := fitter.CurrentFontSize(); ok && fy > 0 {
			fontY = fy
		}
	}
	return bestQRScaleForFont(baseTotal, termW, termH, fontY)
}

// RenderJSON encodes payload as compact JSON and renders it as a fixed compact square
// terminal QR framed by a default-background border so cmd.exe Maximize never leaks stripes.
func RenderJSON(w io.Writer, title string, payload any) error {
	return RenderJSONFitted(w, title, payload, nil)
}

// RenderJSONFitted renders payload as a centered terminal QR, optionally scaling the console font
// via fitter (and upscaling sparse QR2 modules when the font is scaled down) so both QR1 and QR2
// fit centered at ~500-600px inside the terminal.
func RenderJSONFitted(w io.Writer, title string, payload any, fitter *ConsoleFitter) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, baseCols, baseRows, err := RenderHalfBlock(string(raw))
	if err != nil {
		return err
	}

	if fitter != nil {
		fitCols, fitRows := baseCols, baseRows
		if fitter.CanScale() && baseCols <= 95 {
			// Upscale sparser QR payloads (e.g. ANTI_QCP=false QR1 and QR2) to 2x2 modules
			// alongside a ~7px console font so every row uses solid full-height '█' blocks with
			// zero Consolas half-block ('▀') horizontal gaps, keeping all QRs ~510-540px.
			fitCols = baseCols * 2
			fitRows = baseCols
		}
		fitter.FitForQR(fitCols, fitRows)
	}

	termW, termH, isTTY := TerminalSize(w)

	var (
		art  string
		cols int
		rows int
	)
	if !isTTY && os.Getenv("GITHUB_ACTIONS") == "true" {
		// GitHub Actions log viewer uses ~1:3 char-width:line-height CSS cells; 3x1 solid '█'
		// modules produce a 1:1 square QR for both ECDH and ML-KEM without glyph-width drift.
		art, cols, rows, err = RenderSolidScaled(string(raw), StyleBrightWhiteANSI, 3, 1)
	} else {
		scale := 1
		if isTTY {
			scale = bestQRScale(baseCols, termW, termH, fitter)
		}
		art, cols, rows, err = RenderHalfBlockScaled(string(raw), StyleBrightWhiteANSI, scale)
	}
	if err != nil {
		return err
	}

	var margin string
	if isTTY {
		margin = centerPad(termW, cols+2)
		if fitter != nil {
			if !fitter.ClearScreen() {
				_, _ = io.WriteString(w, "\x1b[0m\x1b[2J\x1b[H")
			}
			totalBlockRows := rows + 8
			if title == "" {
				totalBlockRows = rows + 6
			}
			if termH > totalBlockRows+1 {
				topPad := (termH - totalBlockRows) / 2
				_, _ = io.WriteString(w, strings.Repeat("\r\n", topPad))
			}
		}
	}

	if title != "" {
		titleLine := fmt.Sprintf("%s (%dx%d terminal cells)", title, cols, rows)
		titlePad := margin
		if isTTY {
			titlePad = centerPad(termW, utf8.RuneCountInString(titleLine))
		}
		if _, werr := fmt.Fprintf(w, "\r\n%s%s\r\n\r\n", titlePad, titleLine); werr != nil {
			return werr
		}
	}

	topBorder := margin + "\x1b[0;90m┌" + strings.Repeat("─", cols) + "┐\x1b[0m\r\n"
	botBorder := margin + "\x1b[0;90m└" + strings.Repeat("─", cols) + "┘\x1b[0m\r\n"

	if _, werr := io.WriteString(w, topBorder); werr != nil {
		return werr
	}

	lines := strings.Split(strings.TrimSuffix(art, "\n"), "\n")
	var rowBuf bytes.Buffer
	for _, line := range lines {
		// Trim trailing \x1b[0m so border can cleanly reset once at the end with default bg.
		body := strings.TrimSuffix(line, "\x1b[0m")
		rowBuf.Reset()
		if margin != "" {
			rowBuf.WriteString(margin)
		}
		rowBuf.WriteString("\x1b[0;90m│")
		rowBuf.WriteString(body)
		// Ending with printable '│' in default bg (0;90) stops Windows conhost ResizeWithReflow
		// from extending bright-white/black background cells across widened columns on Maximize.
		rowBuf.WriteString("\x1b[0;90m│\x1b[0m\r\n")
		if _, werr := w.Write(rowBuf.Bytes()); werr != nil {
			return werr
		}
	}

	if _, werr := io.WriteString(w, botBorder+"\r\n"); werr != nil {
		return werr
	}

	if isTTY && cols+2 > termW {
		_, _ = fmt.Fprintf(w, "[ePassh] Tip: Widen or maximize terminal (need %d columns, current %d) so QR does not wrap.\r\n", cols+2, termW)
	}
	return nil
}
