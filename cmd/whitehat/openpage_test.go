package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"whitehat/internal/health"
	"whitehat/internal/safefile"
)

// ownCache gives the test a cache folder of its own, as an account without
// administrator rights has it. Its name is short: the name of a socket may
// have about a hundred characters.
func ownCache(t *testing.T) string {
	t.Helper()
	top, err := os.MkdirTemp("", "wh")
	if err != nil {
		t.Fatal(err)
	}
	oCache, oElevated, oEvery := cacheDir, elevated, sayEvery
	cacheDir = func() (string, error) { return top, nil }
	elevated = func() bool { return false }
	sayEvery = 20 * time.Millisecond
	t.Cleanup(func() {
		cacheDir, elevated, sayEvery = oCache, oElevated, oEvery
		os.RemoveAll(top)
	})
	return top
}

// ownProgram gives the test a program file of its own, which cannot be run: a
// page does some work by itself, and would start this whole test program for
// it. replace puts another file there, as an update does.
func ownProgram(t *testing.T) (replace func()) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "whitehat")
	put := func(what string) {
		t.Helper()
		if err := safefile.Write(exe, []byte(what), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("old")
	oExe, oFrom := selfExe, startedFrom
	selfExe = func() (string, error) { return exe, nil }
	startedFrom.path, startedFrom.stamp = exe, fileStamp(exe)
	t.Cleanup(func() { selfExe, startedFrom = oExe, oFrom })
	return func() {
		t.Helper()
		put("a newer one")
	}
}

// answering starts sayWhere and returns what ends it.
func answering(dir, addr string) (end func()) {
	return answeringOr(dir, addr, func() bool { return false })
}

// answeringOr is answering for a page that may be asked to end.
func answeringOr(dir, addr string, leave func() bool) (end func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		sayWhere(ctx, dir, addr, leave)
	}()
	return func() {
		cancel()
		<-done
	}
}

// until waits for the open page of dir to be want.
func until(t *testing.T, dir, want string) {
	t.Helper()
	got := ""
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if got = alreadyOpen(dir, 0); got == want {
			return
		}
	}
	t.Fatalf("the open page is %q, want %q", got, want)
}

func testAddr(port, key string) string {
	return "http://localhost:" + port + "/?t=" + strings.Repeat(key, 16)
}

// The whole of it: a page is open, its tab was closed, and whitehat is started
// once more. The browser gets the address of the page that is open, and no
// second one starts. Once that page has ended there is none to show.
func TestSecondStartShowsTheOpenPage(t *testing.T) {
	ownCache(t)
	ownProgram(t)
	env := filepath.Join(t.TempDir(), "env")
	if _, err := writeStarter(env); err != nil {
		t.Fatal(err)
	}
	oTasks, oShow := listTasks, showPage
	t.Cleanup(func() { listTasks, showPage = oTasks, oShow })
	looked := make(chan struct{})
	var once sync.Once
	listTasks = func(context.Context) ([]health.Task, error) {
		once.Do(func() { close(looked) })
		return nil, errors.New("not in this test")
	}
	var shown []string
	showPage = func(addr string) error { shown = append(shown, addr); return nil }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- cmdUI(ctx, []string{"-env", env, "-no-open", "-data", t.TempDir()}) }()
	addr := ""
	for end := time.Now().Add(30 * time.Second); addr == "" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		addr = alreadyOpen(env, 0)
		select {
		case err := <-ended:
			t.Fatal("the page did not stay open:", err)
		default:
		}
	}
	if addr == "" {
		t.Fatal("the open page does not say where it is")
	}
	// It is the page itself that has this address and this key.
	get := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := get.Get(addr)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther {
		t.Errorf("the address answers %s", r.Status)
	}

	// One that starts a page of its own instead would stay until it is ended.
	short, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	if err := cmdUI(short, []string{"-env", env}); err != nil {
		t.Fatal(err)
	}
	if len(shown) != 1 || shown[0] != addr {
		t.Errorf("shown %q, want %q", shown, addr)
	}

	<-looked
	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the page did not end")
	}
	if a := alreadyOpen(env, 0); a != "" {
		t.Errorf("the page ended, yet %q is said to be open", a)
	}
}

// A page of a program that was replaced ends when whitehat is opened again, so
// that the new one can have its address. One with something under way stays and
// is shown, and so is every page whose program is still there. Only the person
// who opens whitehat ends a page: another page that looks does not.
func TestOldPageMakesWay(t *testing.T) {
	ownCache(t)
	replace := ownProgram(t)
	was := leaveTime
	t.Cleanup(func() { leaveTime = was })
	addr := testAddr("4711", "ab")
	var asked atomic.Int32
	page := func(leave func() bool) (env string) {
		t.Helper()
		env = t.TempDir()
		t.Cleanup(answeringOr(env, addr, func() bool { asked.Add(1); return leave() }))
		until(t, env, addr)
		return env
	}
	yes, no := func() bool { return true }, func() bool { return false }

	env := page(yes)
	if a := pageToShow(env, 0); a != addr || asked.Load() != 0 {
		t.Errorf("a page of today: %q, asked to end %d times", a, asked.Load())
	}
	replace()
	if a := alreadyOpen(env, 0); a != addr || asked.Load() != 0 {
		t.Errorf("an old page, only looked at: %q, asked to end %d times", a, asked.Load())
	}
	if a := pageToShow(env, 0); a != "" || asked.Load() != 1 {
		t.Errorf("an old page: %q, asked to end %d times", a, asked.Load())
	}
	if a := pageToShow(page(no), 0); a != addr || asked.Load() != 2 {
		t.Errorf("an old page with something under way: %q, asked to end %d times", a, asked.Load())
	}
	// On another port it is as old.
	if a := pageToShow(page(yes), 4712); a != "" || asked.Load() != 3 {
		t.Errorf("another port: %q, asked to end %d times", a, asked.Load())
	}
	// One that cannot even end is not waited for, and not shown.
	stuck := make(chan struct{})
	defer close(stuck)
	leaveTime = 100 * time.Millisecond
	if a := pageToShow(page(func() bool { <-stuck; return true }), 0); a != "" {
		t.Errorf("a page that is stuck: %q", a)
	}
}

// The whole of it: an update came, the page was not handed over, and whitehat
// is opened again. The old page ends, and the new one has its address.
func TestOpenedAgainAfterAnUpdate(t *testing.T) {
	ownCache(t)
	replace := ownProgram(t)
	env := filepath.Join(t.TempDir(), "env")
	if _, err := writeStarter(env); err != nil {
		t.Fatal(err)
	}
	oTasks, oShow := listTasks, showPage
	t.Cleanup(func() { listTasks, showPage = oTasks, oShow })
	listTasks = func(context.Context) ([]health.Task, error) { return nil, errors.New("not in this test") }
	shown := make(chan string, 1)
	showPage = func(addr string) error { shown <- addr; return nil }

	ctx, cancel := context.WithCancel(context.Background())
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- cmdUI(ctx, []string{"-env", env, "-data", t.TempDir(), "-no-open"}) }()
	old := ""
	for end := time.Now().Add(30 * time.Second); old == "" && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		old = alreadyOpen(env, 0)
	}
	if old == "" {
		t.Fatal("the first page does not say where it is")
	}
	replace()
	go func() { second <- cmdUI(ctx, []string{"-env", env, "-data", t.TempDir()}) }()
	defer func() {
		cancel()
		<-second
	}()
	address, _, _ := strings.Cut(old, "?")
	select {
	case now := <-shown:
		if !strings.HasPrefix(now, address) || now == old {
			t.Errorf("shown %q; the old page was %q", now, old)
		}
	case err := <-second:
		t.Fatal("no page was opened:", err)
	case <-time.After(30 * time.Second):
		t.Fatal("no page was shown")
	}
	select {
	case err := <-first:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the old page goes on")
	}
}

// A page counts for its own environment and port only.
func TestOpenPageIsTheRightOne(t *testing.T) {
	ownCache(t)
	env, other := t.TempDir(), t.TempDir()
	addr := testAddr("4711", "ab")
	defer answering(env, addr)()
	until(t, env, addr)
	if a := alreadyOpen(env, 4711); a != addr {
		t.Errorf("on its port: %q", a)
	}
	for _, port := range []int{471, 47110, 80} {
		if a := alreadyOpen(env, port); a != "" {
			t.Errorf("port %d was asked for and %q found", port, a)
		}
	}
	if a := alreadyOpen(other, 0); a != "" {
		t.Errorf("another environment: %q", a)
	}
	// The installed whitehat does not lead to the page of a copy that was
	// tried from its download, nor the other way round.
	was := selfExe
	defer func() { selfExe = was }()
	selfExe = func() (string, error) { return filepath.Join(other, "whitehat"), nil }
	if a := alreadyOpen(env, 0); a != "" {
		t.Errorf("another copy of whitehat: %q", a)
	}
	selfExe = was
	if a := alreadyOpen(env, 0); a != addr {
		t.Errorf("the same copy again: %q", a)
	}
	if runtime.GOOS == "windows" {
		if a := alreadyOpen(strings.ToUpper(env), 0); a != addr {
			t.Errorf("the same folder in capitals: %q", a)
		}
	}
}

// An update hands the page from one program to the next, and a page that was
// ended by force leaves its socket behind. The next page answers either way.
func TestNextPageAnswers(t *testing.T) {
	ownCache(t)
	env := t.TempDir()
	first, second := testAddr("4711", "ab"), testAddr("4712", "cd")
	endFirst := answering(env, first)
	until(t, env, first)
	endSecond := answering(env, second)
	time.Sleep(5 * sayEvery)
	if a := alreadyOpen(env, 0); a != first {
		t.Errorf("while both are open: %q", a)
	}
	endFirst()
	until(t, env, second)
	endSecond()
	if a := alreadyOpen(env, 0); a != "" {
		t.Errorf("after both ended: %q", a)
	}

	path := pageSocket(env)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("no socket was left behind:", err)
	}
	if a := alreadyOpen(env, 0); a != "" {
		t.Errorf("nobody answers, yet %q", a)
	}
	defer answering(env, first)()
	until(t, env, first)
}

// The first page can end at any moment while the next one looks whether it is
// still there, also between finding its socket and asking it.
func TestNextPageAnswersWheneverTheFirstEnds(t *testing.T) {
	ownCache(t)
	folder := cacheDir
	var looks atomic.Int32 // until the first page ends
	var endFirst func()
	cacheDir = func() (string, error) {
		if looks.Add(-1) == 0 {
			endFirst()
		}
		return folder()
	}
	first, second := testAddr("4711", "ab"), testAddr("4712", "cd")
	for at := int32(1); at <= 5; at++ {
		env := t.TempDir()
		endFirst = answering(env, first)
		until(t, env, first)
		looks.Store(at)
		endSecond := answering(env, second)
		for end := time.Now().Add(20 * time.Second); looks.Load() > 0 && time.Now().Before(end); {
			time.Sleep(time.Millisecond)
		}
		until(t, env, second)
		endSecond()
	}
}

// What answers with anything but the address of a page here is not shown.
func TestOpenPageTakesOnlyAnAddress(t *testing.T) {
	top := ownCache(t)
	if err := os.MkdirAll(filepath.Join(top, "whitehat"), 0o750); err != nil {
		t.Fatal(err)
	}
	env := t.TempDir()
	key := strings.Repeat("ab", 16)
	for _, says := range []string{
		"",
		"\n",
		testAddr("4711", "ab"), // cut off: no end of line
		"http://localhost:4711/?t=" + key[1:] + "\n",
		"http://localhost.example:4711/?t=" + key + "\n",
		"http://example.org/?t=" + key + "\n",
		"https://localhost:4711/?t=" + key + "\n",
		"http://localhost:4711/?t=" + key + "&x=1\n",
		"file:///c:/windows/notepad.exe\n",
		strings.Repeat(" ", 300) + testAddr("4711", "ab") + "\n",
	} {
		ln, err := net.Listen("unix", pageSocket(env))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			if c, err := ln.Accept(); err == nil {
				io.WriteString(c, says)
				c.Close()
			}
		}()
		if a := alreadyOpen(env, 0); a != "" {
			t.Errorf("%.60q was taken for the page %q", says, a)
		}
		<-done
		ln.Close()
	}
}

// With administrator rights, and in a folder others can write to, no page
// answers and none is believed.
func TestOpenPageNeedsAFolderOfItsOwn(t *testing.T) {
	top := ownCache(t)
	env := t.TempDir()
	addr := testAddr("4711", "ab")
	end := answering(env, addr)
	until(t, env, addr)
	elevated = func() bool { return true }
	if a := alreadyOpen(env, 0); a != "" {
		t.Errorf("with administrator rights: %q", a)
	}
	answering(env, addr)() // ends at once
	elevated = func() bool { return false }
	if a := alreadyOpen(env, 0); a != addr {
		t.Errorf("without them again: %q", a)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Lstat(pageSocket(env)); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("the socket's rights: %v, %v", st, err)
		}
		home := filepath.Join(top, "whitehat")
		for _, bad := range []os.FileMode{0o770, 0o702} {
			if err := os.Chmod(home, bad); err != nil {
				t.Fatal(err)
			}
			if a := alreadyOpen(env, 0); a != "" {
				t.Errorf("in a folder with rights %o: %q", bad, a)
			}
		}
		if err := os.Chmod(home, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	end()
	cacheDir = func() (string, error) { return "", errors.New("none") }
	if a := alreadyOpen(env, 0); a != "" {
		t.Errorf("without a cache folder: %q", a)
	}
	answering(env, addr)()
}
