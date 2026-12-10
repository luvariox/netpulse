package main

// Minimal native Windows tray icon (no third-party libraries): coloured status icon,
// tooltip, right-click menu and Windows notifications via Shell_NotifyIcon.

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                  = windows.NewLazySystemDLL("user32.dll")
	shell32                 = windows.NewLazySystemDLL("shell32.dll")
	kernel32                = windows.NewLazySystemDLL("kernel32.dll")
	pRegisterClassExW       = user32.NewProc("RegisterClassExW")
	pCreateWindowExW        = user32.NewProc("CreateWindowExW")
	pDefWindowProcW         = user32.NewProc("DefWindowProcW")
	pGetMessageW            = user32.NewProc("GetMessageW")
	pTranslateMessage       = user32.NewProc("TranslateMessage")
	pDispatchMessageW       = user32.NewProc("DispatchMessageW")
	pPostMessageW           = user32.NewProc("PostMessageW")
	pPostQuitMessage        = user32.NewProc("PostQuitMessage")
	pCreatePopupMenu        = user32.NewProc("CreatePopupMenu")
	pAppendMenuW            = user32.NewProc("AppendMenuW")
	pTrackPopupMenu         = user32.NewProc("TrackPopupMenu")
	pDestroyMenu            = user32.NewProc("DestroyMenu")
	pSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	pGetCursorPos           = user32.NewProc("GetCursorPos")
	pRegisterWindowMessageW = user32.NewProc("RegisterWindowMessageW")
	pCreateIconFromResEx    = user32.NewProc("CreateIconFromResourceEx")
	pDestroyIcon            = user32.NewProc("DestroyIcon")
	pMessageBoxW            = user32.NewProc("MessageBoxW")
	pShellNotifyIconW       = shell32.NewProc("Shell_NotifyIconW")
	pShellExecuteW          = shell32.NewProc("ShellExecuteW")
	pGetModuleHandleW       = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205
	wmLButtonDbl  = 0x0203
	wmApp         = 0x8000
	wmTray        = wmApp + 1
	wmRefresh     = wmApp + 2
	wmNotify      = wmApp + 3
	ninBalloonClk = 0x0405

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2
	nifMsg    = 0x1
	nifIcon   = 0x2
	nifTip    = 0x4
	nifInfo   = 0x10
	niifInfo  = 0x1
	niifWarn  = 0x2
	niifError = 0x3

	mfString    = 0x0
	mfGrayed    = 0x1
	mfChecked   = 0x8
	mfSeparator = 0x800
	tpmRetCmd   = 0x100
	tpmRightBtn = 0x2
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type msgT struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

type MenuItem struct {
	Label    string
	Disabled bool
	Checked  bool
	OnClick  func()
}

type Tray struct {
	hwnd           uintptr
	icons          map[string]uintptr
	mu             sync.Mutex
	level, tip     string
	pendingNotes   []note
	menu           func() []MenuItem
	onClick        func()
	taskbarCreated uint32
	menuItems      []MenuItem
}

type note struct{ title, msg, level string }

var theTray *Tray

func copyUTF16(dst []uint16, s string) {
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

// statusIcon draws an anti-aliased status disc with a white pulse line.
func statusIcon(c color.RGBA) []byte {
	const S = 32
	img := image.NewRGBA(image.Rect(0, 0, S, S))
	cx, cy, r := 15.5, 15.5, 15.0
	for y := 0; y < S; y++ {
		for x := 0; x < S; x++ {
			d := math.Hypot(float64(x)-cx, float64(y)-cy)
			a := math.Max(0, math.Min(1, r-d+0.5))
			if a > 0 {
				img.SetRGBA(x, y, color.RGBA{uint8(float64(c.R) * a), uint8(float64(c.G) * a), uint8(float64(c.B) * a), uint8(255 * a)})
			}
		}
	}
	// pulse line: flat - up - down - flat
	pts := [][2]float64{{5, 17}, {11, 17}, {14, 8}, {18, 24}, {21, 15}, {27, 15}}
	for i := 0; i+1 < len(pts); i++ {
		x0, y0, x1, y1 := pts[i][0], pts[i][1], pts[i+1][0], pts[i+1][1]
		steps := int(math.Hypot(x1-x0, y1-y0) * 4)
		for s := 0; s <= steps; s++ {
			t := float64(s) / float64(steps)
			px, py := x0+(x1-x0)*t, y0+(y1-y0)*t
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					x, y := int(px)+dx, int(py)+dy
					if x < 0 || y < 0 || x >= S || y >= S {
						continue
					}
					d := math.Hypot(float64(x)+0.5-px, float64(y)+0.5-py)
					a := math.Max(0, math.Min(1, 1.6-d))
					if a <= 0 {
						continue
					}
					o := img.RGBAAt(x, y)
					if o.A == 0 {
						continue
					}
					mix := func(b uint8) uint8 { return uint8(float64(b)*(1-a) + 255*a*float64(o.A)/255) }
					img.SetRGBA(x, y, color.RGBA{mix(o.R), mix(o.G), mix(o.B), o.A})
				}
			}
		}
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

func makeIcon(c color.RGBA) uintptr {
	b := statusIcon(c)
	h, _, _ := pCreateIconFromResEx.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 1, 0x00030000, 32, 32, 0)
	return h
}

func NewTray(menu func() []MenuItem, onClick func()) *Tray {
	t := &Tray{menu: menu, onClick: onClick, level: "unknown", tip: "NetPulse — starting"}
	t.icons = map[string]uintptr{
		"ok":      makeIcon(color.RGBA{0x12, 0xb7, 0x6a, 255}),
		"warn":    makeIcon(color.RGBA{0xf5, 0x9e, 0x0b, 255}),
		"bad":     makeIcon(color.RGBA{0xef, 0x44, 0x44, 255}),
		"down":    makeIcon(color.RGBA{0xb9, 0x1c, 0x1c, 255}),
		"unknown": makeIcon(color.RGBA{0x8a, 0x94, 0xa6, 255}),
	}
	theTray = t
	return t
}

func (t *Tray) nid() notifyIconData {
	var n notifyIconData
	n.CbSize = uint32(unsafe.Sizeof(n))
	n.HWnd = t.hwnd
	n.UID = 1
	return n
}

func (t *Tray) add() {
	n := t.nid()
	n.UFlags = nifMsg | nifIcon | nifTip
	n.UCallbackMessage = wmTray
	t.mu.Lock()
	n.HIcon = t.icons[t.level]
	copyUTF16(n.SzTip[:], t.tip)
	t.mu.Unlock()
	pShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&n)))
}

// SetState can be called from any goroutine.
func (t *Tray) SetState(level, tip string) {
	t.mu.Lock()
	changed := t.level != level || t.tip != tip
	t.level, t.tip = level, tip
	t.mu.Unlock()
	if changed && t.hwnd != 0 {
		pPostMessageW.Call(t.hwnd, wmRefresh, 0, 0)
	}
}

// Notify shows a Windows notification. Safe from any goroutine.
func (t *Tray) Notify(title, msg, level string) {
	t.mu.Lock()
	t.pendingNotes = append(t.pendingNotes, note{title, msg, level})
	t.mu.Unlock()
	if t.hwnd != 0 {
		pPostMessageW.Call(t.hwnd, wmNotify, 0, 0)
	}
}

func (t *Tray) refresh() {
	n := t.nid()
	n.UFlags = nifIcon | nifTip
	t.mu.Lock()
	ic := t.icons[t.level]
	if ic == 0 {
		ic = t.icons["unknown"]
	}
	n.HIcon = ic
	copyUTF16(n.SzTip[:], t.tip)
	t.mu.Unlock()
	pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&n)))
}

func (t *Tray) flushNotes() {
	t.mu.Lock()
	notes := t.pendingNotes
	t.pendingNotes = nil
	t.mu.Unlock()
	for _, nt := range notes {
		n := t.nid()
		n.UFlags = nifInfo
		copyUTF16(n.SzInfoTitle[:], nt.title)
		copyUTF16(n.SzInfo[:], nt.msg)
		switch nt.level {
		case "bad", "down":
			n.DwInfoFlags = niifError
		case "warn":
			n.DwInfoFlags = niifWarn
		default:
			n.DwInfoFlags = niifInfo
		}
		pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&n)))
	}
}

func (t *Tray) showMenu() {
	items := t.menu()
	t.menuItems = items
	m, _, _ := pCreatePopupMenu.Call()
	for i, it := range items {
		if it.Label == "-" {
			pAppendMenuW.Call(m, mfSeparator, 0, 0)
			continue
		}
		flags := uintptr(mfString)
		if it.Disabled {
			flags |= mfGrayed
		}
		if it.Checked {
			flags |= mfChecked
		}
		l, _ := windows.UTF16PtrFromString(it.Label)
		pAppendMenuW.Call(m, flags, uintptr(i+1), uintptr(unsafe.Pointer(l)))
	}
	var pt struct{ X, Y int32 }
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(t.hwnd)
	cmd, _, _ := pTrackPopupMenu.Call(m, tpmRetCmd|tpmRightBtn, uintptr(pt.X), uintptr(pt.Y), 0, t.hwnd, 0)
	pDestroyMenu.Call(m)
	pPostMessageW.Call(t.hwnd, 0, 0, 0)
	if cmd > 0 && int(cmd) <= len(items) {
		if f := items[cmd-1].OnClick; f != nil {
			go f()
		}
	}
}

func (t *Tray) wndProc(hwnd uintptr, msg uint32, wp, lp uintptr) uintptr {
	switch msg {
	case wmTray:
		switch uint32(lp) {
		case wmLButtonUp, ninBalloonClk:
			go t.onClick()
		case wmRButtonUp:
			t.showMenu()
		}
		return 0
	case wmRefresh:
		t.refresh()
		return 0
	case wmNotify:
		t.flushNotes()
		return 0
	case wmDestroy:
		n := t.nid()
		pShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&n)))
		pPostQuitMessage.Call(0)
		return 0
	}
	if msg == t.taskbarCreated && msg != 0 {
		t.add() // Explorer restarted: re-add the icon
		return 0
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wp, lp)
	return r
}

// Run blocks running the Win32 message loop. Must be called on the main (locked) thread.
func (t *Tray) Run() {
	hinst, _, _ := pGetModuleHandleW.Call(0)
	cls, _ := windows.UTF16PtrFromString("NetPulseTrayWnd")
	wc := wndClassEx{
		LpfnWndProc:   syscall.NewCallback(func(h, m, w, l uintptr) uintptr { return t.wndProc(h, uint32(m), w, l) }),
		HInstance:     hinst,
		LpszClassName: cls,
	}
	wc.CbSize = uint32(unsafe.Sizeof(wc))
	pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	title, _ := windows.UTF16PtrFromString("NetPulse")
	t.hwnd, _, _ = pCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(title)), 0, 0, 0, 0, 0, 0, 0, hinst, 0)
	tc, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := pRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tc)))
	t.taskbarCreated = uint32(r)
	t.add()
	t.flushNotes()
	var m msgT
	for {
		r, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (t *Tray) Quit() {
	if t.hwnd != 0 {
		pPostMessageW.Call(t.hwnd, 0x0010, 0, 0) // WM_CLOSE → DefWindowProc → WM_DESTROY
	}
}

func openURL(u string) {
	verb, _ := windows.UTF16PtrFromString("open")
	p, _ := windows.UTF16PtrFromString(u)
	pShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(p)), 0, 0, 1)
}

func messageBox(title, text string) {
	t, _ := windows.UTF16PtrFromString(title)
	m, _ := windows.UTF16PtrFromString(text)
	pMessageBoxW.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), 0x30)
}
