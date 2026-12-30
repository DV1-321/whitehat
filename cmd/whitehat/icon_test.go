package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/glance"
	"whitehat/internal/tray"
)

// The first click starts the page, later ones open the same page again, and
// once it ended the next click starts another. A page that was opened another
// way is shown and no second one started.
func TestPageOpener(t *testing.T) {
	ownCache(t)
	var mu sync.Mutex
	var browsed []string
	var running *io.PipeWriter
	starts := 0
	key := strings.Repeat("ab", 16)
	p := &pageOpener{dir: "folder", model: "llama",
		start: func(args []string) (io.ReadCloser, func() error, error) {
			if got := strings.Join(args, " "); got != "ui -env folder -no-open -model llama" {
				t.Errorf("started with %q", got)
			}
			starts++
			r, w := io.Pipe()
			running = w
			go fmt.Fprintf(w, "whitehat ui: serving folder to this computer only.\n  http://localhost:4711/?t=%s\nPress Ctrl+C, or \"Stop this page\", to end it.\n", key)
			return r, func() error { return nil }, nil
		},
		browse: func(addr string) error {
			mu.Lock()
			defer mu.Unlock()
			browsed = append(browsed, addr)
			return nil
		},
	}
	want := "http://localhost:4711/?t=" + key
	p.open()
	p.open()
	if starts != 1 || len(browsed) != 2 || browsed[0] != want || browsed[1] != want {
		t.Fatalf("%d starts, browsed %v", starts, browsed)
	}
	running.Close() // the page ended
	<-p.ended
	p.open()
	if starts != 2 || len(browsed) != 3 {
		t.Errorf("after the page ended: %d starts, browsed %v", starts, browsed)
	}
	running.Close()
	<-p.ended

	// A page that ends before it says where it is opens nothing, and the
	// person hears why.
	browsed = nil
	for says, want := range map[string]string{
		"http://localhost:1/?t=short\nwhitehat: there is no charter in folder\n\n": "there is no charter in folder",
		"": "it ended at once and did not say why",
	} {
		told := ""
		p = &pageOpener{dir: "folder",
			start: func([]string) (io.ReadCloser, func() error, error) {
				return io.NopCloser(strings.NewReader(says)), func() error { return nil }, nil
			},
			browse: func(addr string) error { browsed = append(browsed, addr); return nil },
			tell:   func(why string) { told += why },
		}
		p.open()
		if len(browsed) != 0 || p.addr != "" || told != want {
			t.Errorf("opened %v, told %q", browsed, told)
		}
	}

	dir, addr := t.TempDir(), testAddr("4712", "cd")
	defer answering(dir, addr)()
	until(t, dir, addr)
	p = &pageOpener{dir: dir,
		start: func([]string) (io.ReadCloser, func() error, error) {
			t.Error("a second page was started")
			return nil, nil, io.EOF
		},
		browse: func(addr string) error { browsed = append(browsed, addr); return nil },
	}
	p.open()
	if len(browsed) != 1 || browsed[0] != addr {
		t.Errorf("opened %v, want the page at %s", browsed, addr)
	}

	// Somebody clicks again while the browser is on its way: one tab.
	browsed = nil
	coming, clicked := make(chan struct{}), make(chan struct{})
	p.browse = func(addr string) error {
		browsed = append(browsed, addr)
		close(coming)
		<-clicked
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.open()
	}()
	<-coming
	p.open()
	close(clicked)
	<-done
	if len(browsed) != 1 {
		t.Errorf("two clicks opened %v", browsed)
	}
}

func TestSeenIsKept(t *testing.T) {
	dir := t.TempDir()
	if g := loadSeen(dir); g != (glance.Glance{}) {
		t.Errorf("nothing kept, yet %+v", g)
	}
	saveSeen(dir, glance.Glance{Level: glance.Look, Needs: 2})
	if g := loadSeen(dir); g.Level != glance.Look || g.Needs != 2 || g.Urgent != 0 {
		t.Errorf("%+v", g)
	}
	os.WriteFile(filepath.Join(dir, agent.Dir, seenFile), []byte(`{"level":9,"needs":-1}`), 0o640)
	if g := loadSeen(dir); g != (glance.Glance{}) {
		t.Errorf("a file of nonsense: %+v", g)
	}
}

// On Windows the icon shows until it is told to go; elsewhere there is none.
func TestIconCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := cmdIcon(ctx, []string{"-env", t.TempDir()})
	if tray.Here && err != nil || !tray.Here && (err == nil || !strings.Contains(err.Error(), "for Windows")) {
		t.Errorf("%v", err)
	}
}

func TestNoticeFiles(t *testing.T) {
	top := t.TempDir()
	oOS, oA, oS, oM := thisOS, noticeAgent, noticeStart, menuFile
	t.Cleanup(func() { thisOS, noticeAgent, noticeStart, menuFile = oOS, oA, oS, oM })
	noticeAgent = filepath.Join(top, "LaunchAgents", "whitehat.notice.plist")
	noticeStart = filepath.Join(top, "autostart", "whitehat-notice.desktop")
	menuFile = filepath.Join(top, "applications", "whitehat.desktop")
	exe := "/opt/whitehat/whitehat"

	thisOS = "linux"
	if when, err := putNotice(exe); when != "" || err != nil {
		t.Errorf("a computer without a desktop: %q %v", when, err)
	}
	if !strings.Contains(openName(), "whitehat ui") {
		t.Errorf("without a menu: %q", openName())
	}
	for _, d := range []string{filepath.Dir(noticeAgent), filepath.Dir(noticeStart), filepath.Dir(menuFile)} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(menuFile, []byte("[Desktop Entry]\n"), 0o644)
	if when, err := putNotice(exe); when == "" || err != nil {
		t.Fatalf("%q %v", when, err)
	}
	if b, _ := os.ReadFile(noticeStart); !strings.Contains(string(b), "Exec="+exe+" notice -after 30s\n") || !strings.Contains(string(b), "NoDisplay=true") {
		t.Errorf("%s", b)
	}
	if !strings.Contains(openName(), "your apps") {
		t.Errorf("with a menu: %q", openName())
	}

	thisOS = "darwin"
	if when, err := putNotice(exe); when == "" || err != nil {
		t.Fatalf("%q %v", when, err)
	}
	if b, _ := os.ReadFile(noticeAgent); !strings.Contains(string(b), "<string>"+exe+"</string>") || !strings.Contains(string(b), "<key>RunAtLoad</key>") {
		t.Errorf("%s", b)
	}
	if !strings.Contains(openName(), "Applications") {
		t.Errorf("on a Mac: %q", openName())
	}
	removeNotice()
	for _, f := range []string{noticeAgent, noticeStart} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s was left", f)
		}
	}
	// Not on Windows, where the setup program does this.
	thisOS = "windows"
	freshenExtras()
	if _, err := os.Stat(noticeStart); err == nil {
		t.Error("put in place on Windows")
	}
}

// Somebody whose folder holds no charter is told nothing.
func TestNoticeForNobody(t *testing.T) {
	if err := cmdNotice(context.Background(), []string{"-env", t.TempDir()}); err != nil {
		t.Error(err)
	}
}
