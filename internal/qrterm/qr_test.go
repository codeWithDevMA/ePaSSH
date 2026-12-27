package qrterm

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

var ansiSeqRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestRenderHalfBlockAndJSON(t *testing.T) {
	payload := map[string]any{
		"session_id":    "123e4567-e89b-12d3-a456-426614174000",
		"qrnumber1":     1,
		"api_url":       "https://ssh.example.com/epassh/gateway",
		"mode":          "login",
		"anti_qcp":      false,
		"server_public": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
	}
	var buf bytes.Buffer
	if err := RenderJSON(&buf, "Scan QR1", payload); err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Scan QR1") {
		t.Fatal("expected title in rendered QR output")
	}
	if !strings.ContainsAny(out, "█▀") {
		t.Fatal("expected UTF-8 block QR characters")
	}
	if !strings.Contains(out, "\x1b[107;97m") {
		t.Fatal("expected non-space bright-white block sequence for reflow safety")
	}
	if !strings.Contains(out, "┌") || !strings.Contains(out, "\x1b[0;90m│\x1b[0m\r\n") {
		t.Fatal("expected default-background box frame terminating each row cleanly")
	}

	art, cols, rows, err := RenderHalfBlock("epassh-white-bg")
	if err != nil {
		t.Fatalf("RenderHalfBlock: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(art, "\n"), "\n")
	if len(lines) != rows || rows == 0 {
		t.Fatalf("expected %d rows, got %d", rows, len(lines))
	}
	expectedBorderRow := "\x1b[107;97m" + strings.Repeat("█", cols) + "\x1b[0m"
	if lines[0] != expectedBorderRow {
		t.Fatalf("expected non-space bright-white top quiet row, got %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "\x1b[107;97m██") {
		t.Fatalf("expected 2-column non-space bright-white left quiet margin, got %q", lines[1])
	}
	if !strings.HasSuffix(lines[1], "██\x1b[0m") {
		t.Fatalf("expected 2-column non-space bright-white right quiet margin, got %q", lines[1])
	}
	if strings.Contains(lines[1], " ") {
		t.Fatalf("expected zero ASCII U+0020 spaces inside QR grid row to avoid cmd.exe Maximize truncation, got %q", lines[1])
	}

	art2, cols2, rows2, err := RenderHalfBlockScaled("epassh-white-bg", StyleBrightWhiteANSI, 2)
	if err != nil {
		t.Fatalf("RenderHalfBlockScaled: %v", err)
	}
	if cols2 != cols*2 {
		t.Fatalf("expected scaled cols=%d, got %d", cols*2, cols2)
	}
	lines2 := strings.Split(strings.TrimSuffix(art2, "\n"), "\n")
	if len(lines2) != rows2 || rows2 != cols {
		t.Fatalf("expected %d rows at scale=2, got %d (lines=%d)", cols, rows2, len(lines2))
	}
	if strings.Contains(lines2[2], " ") {
		t.Fatalf("expected zero ASCII U+0020 spaces inside scaled QR row, got %q", lines2[2])
	}
	if strings.Contains(art2, "▀") {
		t.Fatal("expected scale=2 to emit only full-height solid '█' blocks with zero '▀' half-block gaps")
	}

	if got := centerPad(100, 40); len(got) != 30 {
		t.Fatalf("expected centerPad(100,40)=30 spaces, got %d", len(got))
	}
	if got := centerPad(30, 40); got != "" {
		t.Fatalf("expected empty pad when terminal narrower than content, got %q", got)
	}
	if got := bestQRScaleForFont(77, 320, 89, 7); got != 2 {
		t.Fatalf("expected ANTI_QCP=false QR1 scale=2 at 7px font, got %d", got)
	}
	if got := bestQRScaleForFont(73, 500, 135, 7); got != 2 {
		t.Fatalf("expected QR2 scale=2 at 7px font, got %d", got)
	}
	if got := bestQRScaleForFont(153, 500, 135, 7); got != 1 {
		t.Fatalf("expected ML-KEM QR1 scale=1 at 7px font, got %d", got)
	}
	if got := bestQRScaleForFont(73, 500, 135, 16); got != 1 {
		t.Fatalf("expected QR2 scale=1 at 16px font, got %d", got)
	}
	if got := bestQRScaleForFont(73, 120, 135, 7); got != 1 {
		t.Fatalf("expected QR2 scale=1 when terminal too narrow, got %d", got)
	}

	var nonTTY bytes.Buffer
	fitter := NewConsoleFitter(&nonTTY)
	if fitter.ClearScreen() {
		t.Fatal("expected ClearScreen to return false on non-TTY writer")
	}
	if err := RenderJSONFitted(&nonTTY, "Non-TTY", payload, fitter); err != nil {
		t.Fatalf("RenderJSONFitted: %v", err)
	}
	fitter.Restore()
	if strings.Contains(nonTTY.String(), "\x1b[2J") {
		t.Fatal("expected no clear-screen escape sequence on non-TTY output")
	}

	_, c21, r21, err := RenderHalfBlockScaledXY("epassh-white-bg", StyleBrightWhiteANSI, 2, 1)
	if err != nil {
		t.Fatalf("RenderHalfBlockScaledXY: %v", err)
	}
	if c21 != cols*2 || r21 != rows {
		t.Fatalf("expected 2x1 half-block dimensions (%dx%d), got %dx%d", cols*2, rows, c21, r21)
	}

	t.Setenv("GITHUB_ACTIONS", "true")
	assertGHARender := func(name string, p map[string]any, wantAspect float64, maxLineBytes int) {
		t.Helper()
		var buf bytes.Buffer
		if err := RenderJSON(&buf, name, p); err != nil {
			t.Fatalf("%s RenderJSON in GHA mode: %v", name, err)
		}
		out := buf.String()
		if strings.ContainsAny(out, "▀▄") {
			t.Fatalf("%s: expected zero half-block ('▀'/'▄') glyphs in GitHub Actions mode to prevent glyph-width drift", name)
		}
		var qrRows []string
		inBox := false
		for _, rawLine := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			plain := ansiSeqRe.ReplaceAllString(rawLine, "")
			if strings.HasPrefix(plain, "┌") {
				inBox = true
				continue
			}
			if strings.HasPrefix(plain, "└") {
				inBox = false
				break
			}
			if inBox {
				if maxLineBytes > 0 && len(rawLine) > maxLineBytes {
					t.Fatalf("%s row %d: raw line %d bytes exceeds GHA safe limit %d", name, len(qrRows), len(rawLine), maxLineBytes)
				}
				qrRows = append(qrRows, plain)
			}
		}
		if len(qrRows) == 0 {
			t.Fatalf("%s: expected framed QR rows in output", name)
		}
		rowCount := len(qrRows)
		expectedWidth := 0
		for i, r := range qrRows {
			if !strings.HasPrefix(r, "│") || !strings.HasSuffix(r, "│") {
				t.Fatalf("%s row %d: expected │...│ frame, got %q", name, i, r)
			}
			inner := strings.TrimSuffix(strings.TrimPrefix(r, "│"), "│")
			w := utf8.RuneCountInString(inner)
			if i == 0 {
				expectedWidth = w
			} else if w != expectedWidth {
				t.Fatalf("%s row %d: jagged width %d != %d", name, i, w, expectedWidth)
			}
			if strings.Trim(inner, "█") != "" {
				t.Fatalf("%s row %d: expected only solid '█' cells inside QR grid", name, i)
			}
		}
		// GitHub Actions CSS cells have ~3:1 height:width aspect ratio.
		const ghaCellRatio = 3.0
		pixelAspect := float64(expectedWidth) / (float64(rowCount) * ghaCellRatio)
		if pixelAspect < wantAspect-0.05 || pixelAspect > wantAspect+0.05 {
			t.Fatalf("%s: expected pixel aspect ~%.2f in GHA 3:1 cells, got %.3f (%dx%d)", name, wantAspect, pixelAspect, expectedWidth, rowCount)
		}
	}

	assertGHARender("GHA ECDH QR1", payload, 1.0, 2000)

	mlkemPayload := map[string]any{
		"session_id":    "123e4567-e89b-12d3-a456-426614174000",
		"qrnumber1":     1,
		"api_url":       "https://ssh.example.com/epassh/gateway",
		"mode":          "login",
		"anti_qcp":      true,
		"server_public": strings.Repeat("A", 1600),
	}
	assertGHARender("GHA ML-KEM QR1", mlkemPayload, 1.0, 2000)
}
