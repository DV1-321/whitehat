//go:build windows

package tray

import (
	"context"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"whitehat/internal/glance"
)

func TestLayout(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("sizes are those of 64-bit Windows")
	}
	for name, got := range map[string]uintptr{
		"NOTIFYICONDATAW": unsafe.Sizeof(notifyIconData{}),
		"WNDCLASSEXW":     unsafe.Sizeof(wndClassEx{}),
		"MSG":             unsafe.Sizeof(msg{}),
		"ICONINFO":        unsafe.Sizeof(iconInfo{}),
	} {
		want := map[string]uintptr{"NOTIFYICONDATAW": 976, "WNDCLASSEXW": 80, "MSG": 48, "ICONINFO": 32}[name]
		if got != want {
			t.Errorf("%s: %d bytes, Windows has %d", name, got, want)
		}
	}
}

func TestMakeIcon(t *testing.T) {
	for level, c := range Colours {
		h, err := makeIcon(16, c)
		if err != nil || h == 0 {
			t.Fatalf("%v: %v", level, err)
		}
		destroyIcon.Call(h)
	}
}

func TestCopyText(t *testing.T) {
	var tip [8]uint16
	copyText(tip[:], "Tenkai whitehat")
	if tip[7] != 0 || tip[0] != 'T' {
		t.Errorf("%v", tip)
	}
}

// The icon starts and goes again when it is told to; where no taskbar is (a
// test machine), it waits for one.
func TestRunEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	looked := make(chan struct{}, 10)
	err := Run(ctx, Options{
		Glance: func() glance.Glance {
			select {
			case looked <- struct{}{}:
			default:
			}
			return glance.Glance{Level: glance.Fine}
		},
		Open:   func() {},
		Before: glance.Glance{Level: glance.Fine},
		Every:  200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(looked) < 2 {
		t.Errorf("looked %d times", len(looked))
	}
	if current != nil {
		t.Error("the icon is still noted")
	}
	if err := Run(context.Background(), Options{}); err == nil {
		t.Error("an icon without what it shows")
	}
}
