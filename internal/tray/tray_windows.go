//go:build windows

package tray

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"whitehat/internal/glance"
)

// Here reports whether this computer can show the icon.
const Here = true

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	registerClassEx       = user32.NewProc("RegisterClassExW")
	createWindowEx        = user32.NewProc("CreateWindowExW")
	defWindowProc         = user32.NewProc("DefWindowProcW")
	destroyWindow         = user32.NewProc("DestroyWindow")
	getMessage            = user32.NewProc("GetMessageW")
	translateMessage      = user32.NewProc("TranslateMessage")
	dispatchMessage       = user32.NewProc("DispatchMessageW")
	postMessage           = user32.NewProc("PostMessageW")
	postQuitMessage       = user32.NewProc("PostQuitMessage")
	registerWindowMessage = user32.NewProc("RegisterWindowMessageW")
	setTimer              = user32.NewProc("SetTimer")
	createPopupMenu       = user32.NewProc("CreatePopupMenu")
	appendMenu            = user32.NewProc("AppendMenuW")
	setMenuDefaultItem    = user32.NewProc("SetMenuDefaultItem")
	trackPopupMenu        = user32.NewProc("TrackPopupMenu")
	destroyMenu           = user32.NewProc("DestroyMenu")
	setForegroundWindow   = user32.NewProc("SetForegroundWindow")
	getCursorPos          = user32.NewProc("GetCursorPos")
	createIconIndirect    = user32.NewProc("CreateIconIndirect")
	destroyIcon           = user32.NewProc("DestroyIcon")
	getSystemMetrics      = user32.NewProc("GetSystemMetrics")
	shellNotifyIcon       = shell32.NewProc("Shell_NotifyIconW")
	createDIBSection      = gdi32.NewProc("CreateDIBSection")
	createBitmap          = gdi32.NewProc("CreateBitmap")
	deleteObject          = gdi32.NewProc("DeleteObject")
	getModuleHandle       = kernel32.NewProc("GetModuleHandleW")
)

const (
	wmDestroy  = 0x0002
	wmClose    = 0x0010
	wmNull     = 0x0000
	wmCommand  = 0x0111
	wmTimer    = 0x0113
	wmLButton  = 0x0202 // WM_LBUTTONUP
	wmRButton  = 0x0205 // WM_RBUTTONUP
	wmCallback = 0x8001 // WM_APP + 1: what the icon says happened to it

	ninBalloonClick = 0x0405

	nimAdd    = 0
	nimModify = 1
	nimDelete = 2

	nifMessage = 0x01
	nifIcon    = 0x02
	nifTip     = 0x04
	nifInfo    = 0x10

	niifInfo    = 0x1
	niifWarning = 0x2

	mfGrayed    = 0x0001
	mfSeparator = 0x0800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	smCxSmIcon = 49

	itemOpen = 1
	itemHide = 2

	errClassExists = 1410 // ERROR_CLASS_ALREADY_EXISTS
)

// Windows' structures, as its headers lay them out.
type (
	wndClassEx struct {
		Size       uint32
		Style      uint32
		WndProc    uintptr
		ClsExtra   int32
		WndExtra   int32
		Instance   uintptr
		Icon       uintptr
		Cursor     uintptr
		Background uintptr
		MenuName   *uint16
		ClassName  *uint16
		IconSm     uintptr
	}
	point struct{ X, Y int32 }
	msg   struct {
		Hwnd    uintptr
		Message uint32
		WParam  uintptr
		LParam  uintptr
		Time    uint32
		Pt      point
		Private uint32
	}
	notifyIconData struct {
		Size            uint32
		Wnd             uintptr
		ID              uint32
		Flags           uint32
		CallbackMessage uint32
		Icon            uintptr
		Tip             [128]uint16
		State           uint32
		StateMask       uint32
		Info            [256]uint16
		Version         uint32
		InfoTitle       [64]uint16
		InfoFlags       uint32
		GUID            [16]byte
		BalloonIcon     uintptr
	}
	iconInfo struct {
		IsIcon   int32
		XHotspot uint32
		YHotspot uint32
		Mask     uintptr
		Color    uintptr
	}
	bitmapInfo struct {
		Size          uint32
		Width         int32
		Height        int32
		Planes        uint16
		BitCount      uint16
		Compression   uint32
		SizeImage     uint32
		XPelsPerMeter int32
		YPelsPerMeter int32
		ClrUsed       uint32
		ClrImportant  uint32
		Colours       [1]uint32
	}
)

// icon is the one icon of this program.
type icon struct {
	opt     Options
	inst    uintptr
	hwnd    uintptr
	taskbar uint32 // the message Windows sends when the taskbar was made again
	icons   map[glance.Level]uintptr
	added   bool
	shown   glance.Glance
	base    glance.Glance // what the last look found, to tell when it gets worse
}

var (
	mu      sync.Mutex
	current *icon // the icon of this program; only its own thread uses it
)

// procedure is the icon's window procedure: Windows calls it on the thread of
// Run, the only one that reads current.
var procedure = syscall.NewCallback(func(hwnd, m, wp, lp uintptr) uintptr {
	if t := current; t != nil && t.hwnd == hwnd {
		if r, done := t.handle(uint32(m), wp, lp); done {
			return r
		}
	}
	r, _, _ := defWindowProc.Call(hwnd, m, wp, lp)
	return r
})

// Run shows the icon until ctx ends or the person hides it.
func Run(ctx context.Context, opt Options) error {
	if opt.Glance == nil || opt.Open == nil {
		return errors.New("the icon needs to know how things stand and how the page opens")
	}
	if opt.Every <= 0 {
		opt.Every = 30 * time.Second
	}
	// Windows ties a window to the thread that made it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	mu.Lock()
	if current != nil {
		mu.Unlock()
		return errors.New("whitehat's icon is shown already")
	}
	t := &icon{opt: opt, base: opt.Before, icons: map[glance.Level]uintptr{}}
	current = t
	mu.Unlock()
	defer func() {
		t.end()
		mu.Lock()
		current = nil
		mu.Unlock()
	}()
	if err := t.start(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { postMessage.Call(t.hwnd, wmClose, 0, 0) })
	defer stop()
	var m msg
	for {
		r, _, err := getMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case -1:
			return fmt.Errorf("the icon's messages could not be read: %w", err)
		case 0: // WM_QUIT
			return nil
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&m)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func utf16(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		p, _ = syscall.UTF16PtrFromString("")
	}
	return p
}

// copyText puts s into a fixed field, cut to fit with its closing zero.
func copyText(dst []uint16, s string) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = append(u[:len(dst)-1], 0)
	}
	copy(dst, u)
}

func (t *icon) start() error {
	t.inst, _, _ = getModuleHandle.Call(0)
	class := utf16("whitehatIcon")
	wc := wndClassEx{WndProc: procedure, Instance: t.inst, ClassName: class}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := registerClassEx.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		if e, ok := err.(syscall.Errno); !ok || e != errClassExists {
			return fmt.Errorf("the icon's window could not be made: %w", err)
		}
	}
	// A window that is never shown: a window only for messages could not take
	// the taskbar's word that it was made again, nor close its menu.
	hwnd, _, err := createWindowEx.Call(0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(utf16("Tenkai whitehat"))), 0, 0, 0, 0, 0, 0, 0, t.inst, 0)
	if hwnd == 0 {
		return fmt.Errorf("the icon's window could not be made: %w", err)
	}
	t.hwnd = hwnd
	r, _, _ := registerWindowMessage.Call(uintptr(unsafe.Pointer(utf16("TaskbarCreated"))))
	t.taskbar = uint32(r)
	size, _, _ := getSystemMetrics.Call(smCxSmIcon)
	if size < 16 || size > 256 {
		size = 16
	}
	for level, c := range Colours {
		h, err := makeIcon(int(size), c)
		if err != nil {
			return err
		}
		t.icons[level] = h
	}
	if r, _, err := setTimer.Call(t.hwnd, 1, uintptr(t.opt.Every.Milliseconds()), 0); r == 0 {
		return fmt.Errorf("the icon's clock could not be set: %w", err)
	}
	// At sign-in the taskbar may not be there yet: the clock tries again, and
	// the taskbar says when it is.
	t.look()
	return nil
}

// end takes the icon away and gives back what it used.
func (t *icon) end() {
	if t.hwnd != 0 {
		destroyWindow.Call(t.hwnd) // the icon goes with it (WM_DESTROY)
		t.hwnd = 0
	}
	for level, h := range t.icons {
		destroyIcon.Call(h)
		delete(t.icons, level)
	}
}

func (t *icon) handle(m uint32, wp, lp uintptr) (uintptr, bool) {
	switch {
	case m == wmCallback:
		switch uint32(lp) & 0xffff {
		case wmLButton, ninBalloonClick:
			go t.opt.Open()
		case wmRButton:
			t.menu()
		}
		return 0, true
	case m == wmTimer:
		t.look()
		return 0, true
	case m == wmCommand:
		switch wp & 0xffff {
		case itemOpen:
			go t.opt.Open()
		case itemHide:
			destroyWindow.Call(t.hwnd)
		}
		return 0, true
	case m == wmDestroy:
		t.notify(nimDelete, 0, "", "")
		t.added = false
		t.hwnd = 0
		postQuitMessage.Call(0)
		return 0, true
	case t.taskbar != 0 && m == t.taskbar:
		// Explorer started again: the icon has to be added again.
		t.added = false
		t.look()
		return 0, true
	}
	return 0, false
}

// look reads how things stand and shows it; a notice says it when it got
// worse.
func (t *icon) look() {
	g := t.opt.Glance()
	switch {
	case !t.added:
		t.added = t.notify(nimAdd, nifMessage|nifIcon|nifTip, "", "", g)
	case g != t.shown:
		t.notify(nimModify, nifIcon|nifTip, "", "", g)
	}
	if !t.added {
		return
	}
	t.shown = g
	if g.Worse(t.base) && !(t.opt.UrgentElsewhere && g.Urgent > t.base.Urgent) {
		t.notify(nimModify, nifInfo, "Tenkai whitehat", g.Short()+". Click to see it.", g)
	}
	if g.Level != t.base.Level || g.Needs != t.base.Needs || g.Urgent != t.base.Urgent {
		t.base = g
		if t.opt.Seen != nil {
			go t.opt.Seen(g)
		}
	}
}

// notify tells the taskbar about the icon. With nifInfo the title and text
// are a notice.
func (t *icon) notify(what uint32, flags uint32, title, text string, gs ...glance.Glance) bool {
	d := notifyIconData{Wnd: t.hwnd, ID: 1, Flags: flags, CallbackMessage: wmCallback}
	d.Size = uint32(unsafe.Sizeof(d))
	if len(gs) > 0 {
		g := gs[0]
		d.Icon = t.icons[g.Level]
		copyText(d.Tip[:], g.Tip(time.Now()))
		if flags&nifInfo != 0 {
			copyText(d.InfoTitle[:], title)
			copyText(d.Info[:], text)
			d.InfoFlags = niifInfo
			if g.Level == glance.Urgent {
				d.InfoFlags = niifWarning
			}
		}
	}
	r, _, _ := shellNotifyIcon.Call(uintptr(what), uintptr(unsafe.Pointer(&d)))
	return r != 0
}

// menu is what a right click shows.
func (t *icon) menu() {
	m, _, _ := createPopupMenu.Call()
	if m == 0 {
		return
	}
	defer destroyMenu.Call(m)
	appendMenu.Call(m, 0, itemOpen, uintptr(unsafe.Pointer(utf16("Open Tenkai whitehat"))))
	appendMenu.Call(m, mfGrayed, 0, uintptr(unsafe.Pointer(utf16(t.shown.Short()))))
	appendMenu.Call(m, mfSeparator, 0, 0)
	appendMenu.Call(m, 0, itemHide, uintptr(unsafe.Pointer(utf16("Hide this icon (it comes back when you sign in again)"))))
	setMenuDefaultItem.Call(m, itemOpen, 0)
	var p point
	getCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	// Without these two the menu does not close when the person clicks away.
	setForegroundWindow.Call(t.hwnd)
	trackPopupMenu.Call(m, tpmRightButton|tpmBottomAlign, uintptr(p.X), uintptr(p.Y), 0, t.hwnd, 0)
	postMessage.Call(t.hwnd, wmNull, 0, 0)
}

// makeIcon makes an icon of the shield in colour c.
func makeIcon(size int, c [3]uint8) (uintptr, error) {
	px := Shield(size, c)
	bi := bitmapInfo{Width: int32(size), Height: -int32(size), Planes: 1, BitCount: 32} // from the top down
	bi.Size = uint32(unsafe.Sizeof(bi) - unsafe.Sizeof(bi.Colours))
	var bits unsafe.Pointer
	colour, _, err := createDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if colour == 0 || bits == nil {
		return 0, fmt.Errorf("the icon could not be drawn: %w", err)
	}
	defer deleteObject.Call(colour)
	copy(unsafe.Slice((*byte)(bits), len(px)), px)
	// The mask is not used where the colours have alpha, but has to be there.
	mask, _, err := createBitmap.Call(uintptr(size), uintptr(size), 1, 1, 0)
	if mask == 0 {
		return 0, fmt.Errorf("the icon could not be drawn: %w", err)
	}
	defer deleteObject.Call(mask)
	ii := iconInfo{IsIcon: 1, Mask: mask, Color: colour}
	h, _, err := createIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if h == 0 {
		return 0, fmt.Errorf("the icon could not be drawn: %w", err)
	}
	return h, nil
}
