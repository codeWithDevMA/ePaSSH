//go:build windows

package qrterm

import (
	"io"
	"os"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

var (
	kernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentConsoleFontEx = kernel32.NewProc("GetCurrentConsoleFontEx")
	procSetCurrentConsoleFontEx = kernel32.NewProc("SetCurrentConsoleFontEx")
	procSetConsoleScreenBufSize    = kernel32.NewProc("SetConsoleScreenBufferSize")
	procSetConsoleWindowInfo       = kernel32.NewProc("SetConsoleWindowInfo")
	procGetConsoleWindow           = kernel32.NewProc("GetConsoleWindow")
	procGetLargestConsoleWinSize   = kernel32.NewProc("GetLargestConsoleWindowSize")
	procFillConsoleOutputCharW     = kernel32.NewProc("FillConsoleOutputCharacterW")
	procFillConsoleOutputAttr      = kernel32.NewProc("FillConsoleOutputAttribute")

	user32       = syscall.NewLazyDLL("user32.dll")
	procIsZoomed = user32.NewProc("IsZoomed")
)

type coord struct {
	X int16
	Y int16
}

type consoleFontInfoEx struct {
	cbSize     uint32
	nFont      uint32
	dwFontSize coord
	FontFamily uint32
	FontWeight uint32
	FaceName   [32]uint16
}

// ConsoleFitter temporarily scales the Windows console font size (and expands non-maximized
// window bounds so conhost does not shrink the window) so dense ML-KEM QR codes fit cleanly at
// ~550-600px centered inside cmd.exe, then restores the original font and window geometry.
type ConsoleFitter struct {
	handle      windows.Handle
	hasOrig     bool
	hasOrigInfo bool
	changed     bool
	resizedWin  bool
	fittedWin   bool
	rendered    bool
	origFont    consoleFontInfoEx
	origInfo    windows.ConsoleScreenBufferInfo
}

// CanScale reports whether this ConsoleFitter can adjust Windows console font dimensions.
func (cf *ConsoleFitter) CanScale() bool {
	return cf != nil && cf.hasOrig
}

func getLargestConsoleWindowSize(h windows.Handle) (int, int) {
	r1, _, _ := procGetLargestConsoleWinSize.Call(uintptr(h))
	if r1 == 0 {
		return 0, 0
	}
	w := int(int16(r1 & 0xffff))
	rows := int(int16((r1 >> 16) & 0xffff))
	return w, rows
}

func isConsoleZoomed() bool {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return false
	}
	z, _, _ := procIsZoomed.Call(hwnd)
	return z != 0
}

func setConsoleScreenBufferSize(h windows.Handle, x, y int16) bool {
	packed := uintptr(uint32(uint16(x)) | (uint32(uint16(y)) << 16))
	r1, _, _ := procSetConsoleScreenBufSize.Call(uintptr(h), packed)
	return r1 != 0
}

func setConsoleWindowInfo(h windows.Handle, absolute bool, rect *windows.SmallRect) bool {
	absFlag := uintptr(0)
	if absolute {
		absFlag = 1
	}
	r1, _, _ := procSetConsoleWindowInfo.Call(uintptr(h), absFlag, uintptr(unsafe.Pointer(rect)))
	return r1 != 0
}

// NewConsoleFitter captures the current console font and window info if w is an interactive Windows console.
func NewConsoleFitter(w io.Writer) *ConsoleFitter {
	f, ok := w.(*os.File)
	if !ok || f == nil || !term.IsTerminal(int(f.Fd())) {
		return &ConsoleFitter{}
	}
	h := windows.Handle(f.Fd())
	var info consoleFontInfoEx
	info.cbSize = uint32(unsafe.Sizeof(info))
	r1, _, _ := procGetCurrentConsoleFontEx.Call(
		uintptr(h),
		0, // FALSE = current window size
		uintptr(unsafe.Pointer(&info)),
	)
	if r1 == 0 || info.dwFontSize.Y <= 0 {
		return &ConsoleFitter{}
	}
	var csbi windows.ConsoleScreenBufferInfo
	hasInfo := windows.GetConsoleScreenBufferInfo(h, &csbi) == nil
	return &ConsoleFitter{
		handle:      h,
		hasOrig:     true,
		hasOrigInfo: hasInfo,
		origFont:    info,
		origInfo:    csbi,
	}
}

// CurrentFontSize queries the live console cell pixel dimensions.
func (cf *ConsoleFitter) CurrentFontSize() (int, int, bool) {
	if cf == nil || !cf.hasOrig {
		return 0, 0, false
	}
	var cur consoleFontInfoEx
	cur.cbSize = uint32(unsafe.Sizeof(cur))
	r1, _, _ := procGetCurrentConsoleFontEx.Call(
		uintptr(cf.handle),
		0,
		uintptr(unsafe.Pointer(&cur)),
	)
	if r1 == 0 || cur.dwFontSize.Y <= 0 {
		return int(cf.origFont.dwFontSize.X), int(cf.origFont.dwFontSize.Y), cf.origFont.dwFontSize.Y > 0
	}
	return int(cur.dwFontSize.X), int(cur.dwFontSize.Y), true
}

// FitForQR shrinks the console font if needed so a cols x rows half-block QR fits within
// ~560px and within the screen bounds. On non-maximized cmd.exe windows, it also expands the
// column/row window count so shrinking the font does not collapse the window or wrap the QR.
// It never enlarges the font during an active flow. Returns true if font or window changed.
func (cf *ConsoleFitter) FitForQR(cols, rows int) bool {
	if cf == nil || !cf.hasOrig || cols <= 0 || rows <= 0 {
		return false
	}
	origY := int(cf.origFont.dwFontSize.Y)
	if origY <= 0 {
		return false
	}

	curY := origY
	if _, fy, ok := cf.CurrentFontSize(); ok && fy > 0 {
		curY = fy
	}

	tw, th, sizeErr := term.GetSize(int(cf.handle))
	zoomed := isConsoleZoomed()
	fitsCurrent := sizeErr == nil && tw >= cols+4 && th >= rows+8 && rows*curY <= 600
	if fitsCurrent {
		return false
	}

	fontChanged := false
	// Target ~560px QR height (matching the ~500-600px web & ECDH size).
	targetY := 560 / rows
	if targetY > curY {
		targetY = curY
	}

	// Only clamp targetY to current window pixels when maximized (when un-maximized, we expand
	// the window columns/rows below up to monitor MaximumWindowSize so the QR never wraps).
	if zoomed && sizeErr == nil && tw > 0 && th > 0 {
		if curX, cfy, ok := cf.CurrentFontSize(); ok && cfy > 0 {
			winPixH := th * cfy
			maxYForHeight := (winPixH * 85 / 100) / (rows + 8)
			if maxYForHeight > 0 && maxYForHeight < targetY {
				targetY = maxYForHeight
			}
			if curX > 0 {
				winPixW := tw * curX
				maxYForWidth := ((winPixW * 90 / 100) / (cols + 4)) * 2
				if maxYForWidth > 0 && maxYForWidth < targetY {
					targetY = maxYForWidth
				}
			}
		}
	}

	if targetY < 6 {
		targetY = 6
	}
	if targetY < curY {
		next := cf.origFont
		next.cbSize = uint32(unsafe.Sizeof(next))
		next.nFont = 0
		next.dwFontSize.X = 0 // Let conhost pick matching width for the font family.
		next.dwFontSize.Y = int16(targetY)
		r1, _, _ := procSetCurrentConsoleFontEx.Call(
			uintptr(cf.handle),
			0,
			uintptr(unsafe.Pointer(&next)),
		)
		if r1 != 0 {
			cf.changed = true
			fontChanged = true
		}
	}

	winChanged := false
	if !cf.fittedWin {
		winChanged = cf.ensureNonZoomedWindowFits(cols, rows)
		cf.fittedWin = true
	}
	return fontChanged || winChanged
}

func (cf *ConsoleFitter) ensureNonZoomedWindowFits(cols, rows int) bool {
	if isConsoleZoomed() {
		return false
	}
	var after windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(cf.handle, &after) != nil {
		return false
	}
	newX, newY, ok := cf.CurrentFontSize()
	if !ok || newY <= 0 {
		return false
	}
	if newX <= 0 {
		newX = newY / 2
		if newX < 1 {
			newX = 1
		}
	}

	curWinW := int(after.Window.Right - after.Window.Left + 1)
	curWinH := int(after.Window.Bottom - after.Window.Top + 1)

	wantW := cols + 16
	wantH := rows + 12
	if cf.hasOrigInfo {
		origW := int(cf.origInfo.Window.Right - cf.origInfo.Window.Left + 1)
		origH := int(cf.origInfo.Window.Bottom - cf.origInfo.Window.Top + 1)
		origX := int(cf.origFont.dwFontSize.X)
		if origX <= 0 {
			origX = int(cf.origFont.dwFontSize.Y) / 2
			if origX < 1 {
				origX = 1
			}
		}
		origY := int(cf.origFont.dwFontSize.Y)
		if pixW := (origW*origX + newX - 1) / newX; pixW > wantW {
			wantW = pixW
		}
		if pixH := (origH*origY + newY - 1) / newY; pixH > wantH {
			wantH = pixH
		}
	}

	if maxW, maxH := getLargestConsoleWindowSize(cf.handle); maxW > 0 && maxH > 0 {
		if wantW > maxW {
			wantW = maxW
		}
		if wantH > maxH {
			wantH = maxH
		}
	} else {
		if maxW := int(after.MaximumWindowSize.X); maxW > 0 && wantW > maxW {
			wantW = maxW
		}
		if maxH := int(after.MaximumWindowSize.Y); maxH > 0 && wantH > maxH {
			wantH = maxH
		}
	}
	if curWinW >= wantW && curWinH >= wantH {
		return false
	}
	if wantW < curWinW {
		wantW = curWinW
	}
	if wantH < curWinH {
		wantH = curWinH
	}

	bufH := after.Size.Y
	if int(bufH) < wantH {
		bufH = int16(wantH)
	}
	if int(after.Size.X) < wantW {
		setConsoleScreenBufferSize(cf.handle, int16(wantW), bufH)
	}
	rect := windows.SmallRect{Left: 0, Top: 0, Right: int16(wantW - 1), Bottom: int16(wantH - 1)}
	okWin := setConsoleWindowInfo(cf.handle, true, &rect)
	if !okWin {
		for tryH := wantH - 4; tryH >= curWinH; tryH -= 4 {
			r := windows.SmallRect{Left: 0, Top: 0, Right: int16(wantW - 1), Bottom: int16(tryH - 1)}
			if setConsoleWindowInfo(cf.handle, true, &r) {
				okWin = true
				break
			}
		}
	}
	if int(after.Size.X) != wantW {
		setConsoleScreenBufferSize(cf.handle, int16(wantW), bufH)
	}
	if okWin {
		cf.resizedWin = true
	}
	return okWin
}

func (cf *ConsoleFitter) clearConsoleBuffer() {
	if cf == nil || !cf.hasOrig {
		return
	}
	var cur windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(cf.handle, &cur) != nil {
		return
	}
	if cur.Size.X > 0 && cur.Size.Y > 0 {
		cells := uint32(cur.Size.X) * uint32(cur.Size.Y)
		attr := cur.Attributes
		if cf.hasOrigInfo {
			attr = cf.origInfo.Attributes
		}
		var written uint32
		_, _, _ = procFillConsoleOutputCharW.Call(
			uintptr(cf.handle),
			uintptr(' '),
			uintptr(cells),
			0, // COORD{0, 0}
			uintptr(unsafe.Pointer(&written)),
		)
		_, _, _ = procFillConsoleOutputAttr.Call(
			uintptr(cf.handle),
			uintptr(attr),
			uintptr(cells),
			0, // COORD{0, 0}
			uintptr(unsafe.Pointer(&written)),
		)
	}
	_ = windows.SetConsoleCursorPosition(cf.handle, windows.Coord{X: 0, Y: 0})
	winW := cur.Window.Right - cur.Window.Left + 1
	winH := cur.Window.Bottom - cur.Window.Top + 1
	if winW > 0 && winH > 0 {
		topRect := windows.SmallRect{Left: 0, Top: 0, Right: winW - 1, Bottom: winH - 1}
		setConsoleWindowInfo(cf.handle, true, &topRect)
	}
}

func (cf *ConsoleFitter) resetVTState() {
	if cf == nil || !cf.hasOrig {
		return
	}
	seq := "\x1b[0m"
	if os.Getenv("WT_SESSION") != "" {
		// Inside Windows Terminal, also clear its outer scrollback/viewport buffer.
		seq = "\x1b[0m\x1b[3J\x1b[2J\x1b[H"
	}
	u16 := utf16.Encode([]rune(seq))
	var written uint32
	_ = windows.WriteConsole(cf.handle, &u16[0], uint32(len(u16)), &written, nil)
}

// ClearScreen clears the Windows console screen buffer in-place without scrolling QR frames
// into conhost.exe scrollback, and resets the cursor and viewport to the top-left origin.
func (cf *ConsoleFitter) ClearScreen() bool {
	if cf == nil || !cf.hasOrig {
		return false
	}
	cf.rendered = true
	cf.clearConsoleBuffer()
	cf.resetVTState()
	return true
}

// Restore restores the original console font and (if not zoomed) window geometry,
// clearing any QR cells from the console buffer and scrollback.
func (cf *ConsoleFitter) Restore() {
	if cf == nil || !cf.hasOrig || (!cf.changed && !cf.resizedWin && !cf.rendered) {
		return
	}
	// Wipe QR cells before shrinking buffer/font so conhost ResizeWithReflow has nothing to wrap.
	cf.clearConsoleBuffer()

	restoreWin := cf.resizedWin && cf.hasOrigInfo && !isConsoleZoomed()
	var origWinW, origWinH int16
	if restoreWin {
		origWinW = cf.origInfo.Window.Right - cf.origInfo.Window.Left + 1
		origWinH = cf.origInfo.Window.Bottom - cf.origInfo.Window.Top + 1
		var cur windows.ConsoleScreenBufferInfo
		if windows.GetConsoleScreenBufferInfo(cf.handle, &cur) == nil {
			safeW := origWinW
			if maxW := cur.MaximumWindowSize.X; maxW > 0 && safeW > maxW {
				safeW = maxW
			}
			safeH := origWinH
			if maxH := cur.MaximumWindowSize.Y; maxH > 0 && safeH > maxH {
				safeH = maxH
			}
			small := windows.SmallRect{Left: 0, Top: 0, Right: safeW - 1, Bottom: safeH - 1}
			setConsoleWindowInfo(cf.handle, true, &small)
		}
	}

	if cf.changed {
		orig := cf.origFont
		orig.cbSize = uint32(unsafe.Sizeof(orig))
		r1, _, _ := procSetCurrentConsoleFontEx.Call(
			uintptr(cf.handle),
			0,
			uintptr(unsafe.Pointer(&orig)),
		)
		_, curY, ok := cf.CurrentFontSize()
		if r1 == 0 || (ok && curY != int(cf.origFont.dwFontSize.Y)) {
			orig.nFont = 0
			orig.dwFontSize.X = 0
			_, _, _ = procSetCurrentConsoleFontEx.Call(
				uintptr(cf.handle),
				0,
				uintptr(unsafe.Pointer(&orig)),
			)
		}
	}

	if restoreWin {
		setConsoleScreenBufferSize(cf.handle, cf.origInfo.Size.X, cf.origInfo.Size.Y)
		rect := windows.SmallRect{Left: 0, Top: 0, Right: origWinW - 1, Bottom: origWinH - 1}
		setConsoleWindowInfo(cf.handle, true, &rect)
	}

	// Clear again after geometry/font restore so cursor is at (0,0) on a clean viewport.
	cf.clearConsoleBuffer()
	cf.resetVTState()

	cf.changed = false
	cf.resizedWin = false
	cf.rendered = false
}
