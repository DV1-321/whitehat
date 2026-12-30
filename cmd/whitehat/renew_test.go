package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"whitehat/internal/safefile"
)

// TestSuccessor is no test of its own: the tests below start this program
// again with it, as the installed program that takes a page over.
func TestSuccessor(t *testing.T) {
	how, addr, _ := strings.Cut(os.Getenv("WHITEHAT_TEST_SUCCESSOR"), " ")
	if how == "" {
		t.Skip("only for the tests of the hand-over")
	}
	if how == "ends" {
		os.Exit(2) // as an older version does, which does not know the flag
	}
	secret, wait, err := takeOver(os.Stdin)
	if err != nil {
		os.Exit(3)
	}
	if err := wait(); err != nil {
		os.Exit(4)
	}
	if how == "deaf" {
		time.Sleep(time.Minute)
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		os.Exit(5)
	}
	http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/end" {
			os.Exit(0)
		}
		fmt.Fprintf(w, "new %s %d", secret, os.Getpid())
	}))
}

// openPage is a page of an installed whitehat that a test updates.
type openPage struct {
	t      *testing.T
	exe    string
	addr   string
	busy   atomic.Bool
	starts atomic.Int32 // how often the new program was started
	passed atomic.Int32 // how often the page was said to have passed to the new program
	end    context.CancelFunc
	done   chan bool // what serve returned for handed
	err    error
}

func newOpenPage(t *testing.T, how string, settle, wait time.Duration) *openPage {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	o := &openPage{t: t, exe: filepath.Join(root, "whitehat.exe"), done: make(chan bool, 1)}
	oE, oS, oEv, oSe, oW, oM, oC, oWi, oD := selfExe, startedFrom, renewEvery, renewSettle, renewWait, mayRenew, renewCmd, ownWindow, adminDir
	o.install("old")
	selfExe = func() (string, error) { return o.exe, nil }
	startedFrom.path, startedFrom.stamp = o.exe, fileStamp(o.exe)
	renewEvery, renewSettle, renewWait = 20*time.Millisecond, settle, wait
	mayRenew = func(string) string { return "" }
	ownWindow = func(*exec.Cmd) bool { return true }
	adminDir = func() string { return "" }
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o.addr = ln.Addr().String()
	me, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	renewCmd = func(exe string, args []string) *exec.Cmd {
		o.starts.Add(1)
		if exe != o.exe || !slices.Equal(args, []string{"ui", "-take-over"}) {
			t.Errorf("started %s %q", exe, args)
		}
		cmd := exec.Command(me, "-test.run=^TestSuccessor$")
		cmd.Env = append(os.Environ(), "WHITEHAT_TEST_SUCCESSOR="+how+" "+o.addr)
		return cmd
	}
	ctx, cancel := context.WithCancel(context.Background())
	o.end = cancel
	p := page{
		listen: func() ([]net.Listener, error) {
			ln, err := net.Listen("tcp4", o.addr)
			return []net.Listener{ln}, err
		},
		server: func() *http.Server {
			return &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "old") })}
		},
		idle: func() bool { return !o.busy.Load() },
		args: successorArgs("ui", nil), secret: "s3cret",
		passed: func() { o.passed.Add(1) },
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		var handed bool
		handed, o.err = p.serve(ctx, []net.Listener{ln})
		o.done <- handed
	}()
	t.Cleanup(func() {
		cancel()
		<-served
		http.Get("http://" + o.addr + "/end")
		selfExe, startedFrom, renewEvery, renewSettle, renewWait, mayRenew, renewCmd, ownWindow, adminDir = oE, oS, oEv, oSe, oW, oM, oC, oWi, oD
	})
	return o
}

// install puts another file where the program is, in one step, as an update
// does: a page that looks meanwhile never sees half a file.
func (o *openPage) install(content string) {
	o.t.Helper()
	if err := safefile.Write(o.exe, []byte(content), 0o600); err != nil {
		o.t.Fatal(err)
	}
}

func (o *openPage) get() string {
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	r, err := c.Get("http://" + o.addr + "/")
	if err != nil {
		return err.Error()
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

// An update replaces the program: the page goes on at the same address, with
// the same secret, in the new one, and the old one ends.
func TestPageRenewsItself(t *testing.T) {
	o := newOpenPage(t, "good", 300*time.Millisecond, 10*time.Second)
	time.Sleep(200 * time.Millisecond)
	if got := o.get(); got != "old" || o.starts.Load() != 0 {
		t.Fatalf("before the update: %q, %d starts", got, o.starts.Load())
	}
	// Not while something runs on the page.
	o.busy.Store(true)
	o.install("a newer one")
	time.Sleep(300 * time.Millisecond)
	if got := o.get(); got != "old" || o.starts.Load() != 0 {
		t.Fatalf("while a command runs: %q, %d starts", got, o.starts.Load())
	}
	o.busy.Store(false)
	select {
	case handed := <-o.done:
		if !handed || o.err != nil {
			t.Fatalf("handed %v, %v", handed, o.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the page was not handed over")
	}
	if got := o.get(); !strings.HasPrefix(got, "new s3cret ") || o.starts.Load() != 1 {
		t.Errorf("after the update: %q, %d starts", got, o.starts.Load())
	}
	if o.passed.Load() != 1 {
		t.Errorf("said to be handed over %d times", o.passed.Load())
	}
}

// On Linux and macOS the new program goes on in the terminal of the old one,
// which stays until it ends. The old one says at once that the page has passed
// on: it is not to answer for it any more, nor go on with work of its own.
func TestPagePassesInTheSameTerminal(t *testing.T) {
	o := newOpenPage(t, "good", 300*time.Millisecond, 10*time.Second)
	ownWindow = func(*exec.Cmd) bool { return false }
	o.install("a newer one")
	for end := time.Now().Add(20 * time.Second); o.passed.Load() == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if got := o.get(); !strings.HasPrefix(got, "new s3cret ") || o.passed.Load() != 1 {
		t.Fatalf("after the update: %q, said to be handed over %d times", got, o.passed.Load())
	}
	select {
	case <-o.done:
		t.Fatal("the terminal would close on the new program")
	case <-time.After(300 * time.Millisecond):
	}
	http.Get("http://" + o.addr + "/end")
	select {
	case handed := <-o.done:
		if !handed || o.err != nil {
			t.Errorf("handed %v, %v", handed, o.err)
		}
	case <-time.After(20 * time.Second):
		t.Error("it stays after the new program ended")
	}
}

// A button pressed while the new program gets ready is finished here first.
func TestPageFinishesBeforeItHandsOver(t *testing.T) {
	o := newOpenPage(t, "good", time.Second, 10*time.Second)
	o.install("a newer one")
	for o.starts.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	o.busy.Store(true)
	time.Sleep(1500 * time.Millisecond)
	if got := o.get(); got != "old" {
		t.Fatalf("a running command was cut off: %q", got)
	}
	o.busy.Store(false)
	if handed := <-o.done; !handed {
		t.Errorf("not handed over: %v", o.err)
	}
}

// A new program that does not take over leaves the page as it was, and is
// not started again and again. Another update is another try.
func TestPageStaysWhenTheNewOneFails(t *testing.T) {
	for _, how := range []string{"ends", "deaf"} {
		t.Run(how, func(t *testing.T) {
			o := newOpenPage(t, how, 300*time.Millisecond, time.Second)
			o.install("a newer one")
			for end := time.Now().Add(10 * time.Second); o.starts.Load() == 0 && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(2 * time.Second)
			// The page answers again once the new program has been given up
			// on. A busy computer takes longer over that than a quiet one.
			got := o.get()
			for end := time.Now().Add(20 * time.Second); got != "old" && time.Now().Before(end); got = o.get() {
				time.Sleep(100 * time.Millisecond)
			}
			if got != "old" || o.starts.Load() != 1 || o.passed.Load() != 0 {
				t.Errorf("%q after %d starts, said to be handed over %d times", got, o.starts.Load(), o.passed.Load())
			}
			o.install("one more, longer")
			for end := time.Now().Add(10 * time.Second); o.starts.Load() == 1 && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			if o.starts.Load() != 2 {
				t.Error("the next update was not tried")
			}
			o.end()
			if handed := <-o.done; handed || o.err != nil {
				t.Errorf("handed %v, %v", handed, o.err)
			}
		})
	}
}

// whitehat was taken off the computer: no button of the page can work any
// more, so it ends, once nothing is under way on it.
func TestPageEndsWithWhitehat(t *testing.T) {
	o := newOpenPage(t, "good", 300*time.Millisecond, 10*time.Second)
	o.busy.Store(true)
	if err := os.Remove(o.exe); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if got := o.get(); got != "old" {
		t.Fatalf("a running command was cut off: %q", got)
	}
	o.busy.Store(false)
	select {
	case handed := <-o.done:
		if handed || o.err != nil || o.starts.Load() != 0 {
			t.Errorf("handed %v, %v, %d starts", handed, o.err, o.starts.Load())
		}
	case <-time.After(20 * time.Second):
		t.Error("it goes on without the program")
	}
}

// A file that comes back is an update that was slow, and no removal.
func TestProgramThatComesBack(t *testing.T) {
	o := newOpenPage(t, "good", 300*time.Millisecond, 10*time.Second)
	o.end()
	<-o.done
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := os.Remove(o.exe); err != nil {
		t.Fatal(err)
	}
	asked := false
	renew, gone := renewed(ctx, func() bool {
		if asked {
			return true
		}
		// Three looks found no file, and something is under way.
		asked = true
		o.install("a newer one")
		return false
	})
	select {
	case <-renew:
	case <-gone:
		t.Error("taken for a removal")
	case <-time.After(20 * time.Second):
		t.Error("the new file was not seen")
	}
}

// A page has let go of its addresses when it says that it ended, also one that
// had only just begun: the next page opens there at once.
func TestPageLeavesItsAddresses(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	p := page{server: func() *http.Server { return &http.Server{} }, idle: func() bool { return true }}
	for i := 0; i < 50; i++ {
		var lns []net.Listener
		for j := 0; j < 2; j++ {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			lns = append(lns, ln)
		}
		if handed, err := p.serve(ended, lns); handed || err != nil {
			t.Fatalf("handed %v, %v", handed, err)
		}
		for _, was := range lns {
			ln, err := net.Listen("tcp4", was.Addr().String())
			if err != nil {
				t.Fatalf("try %d: %v", i, err)
			}
			ln.Close()
		}
	}
}

// What is not an installed copy never starts another program.
func TestOnlyAnInstalledCopyRenews(t *testing.T) {
	o := newOpenPage(t, "good", 300*time.Millisecond, 10*time.Second)
	o.end()
	<-o.done
	mayRenew = func(string) string { return "other accounts can change it" }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	renew, gone := renewed(ctx, func() bool { return true })
	o.install("a newer one")
	select {
	case <-renew:
		t.Error("a file that others can change would be started")
	case <-gone:
		t.Error("the file is there")
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := startSuccessor([]string{"ui"}, "x"); err == nil || o.starts.Load() != 0 {
		t.Errorf("started all the same: %v", err)
	}
}

func TestTakeOver(t *testing.T) {
	secret, wait, err := takeOver(strings.NewReader("abc\ngo\n"))
	if err != nil || secret != "abc" || wait() != nil {
		t.Errorf("%q, %v", secret, err)
	}
	if _, _, err := takeOver(strings.NewReader("")); err == nil {
		t.Error("started by hand, without anything to take over")
	}
	// The page before this one ended without a word: this one does not open.
	_, wait, err = takeOver(strings.NewReader("abc\n"))
	if err != nil {
		t.Fatal(err)
	}
	if wait() == nil {
		t.Error("went on without the word of the page before it")
	}
	// And the page itself takes no secret that is not one of its own.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	io.WriteString(w, "short\ngo\n")
	w.Close()
	in, win := os.Stdin, useOwnWindow
	os.Stdin, useOwnWindow = r, func() {}
	defer func() { os.Stdin, useOwnWindow = in, win }()
	if err := cmdUI(context.Background(), []string{"-env", t.TempDir(), "-take-over"}); err == nil || !strings.Contains(err.Error(), "not its secret") {
		t.Errorf("cmdUI: %v", err)
	}
}

func TestSuccessorArgs(t *testing.T) {
	for _, c := range []struct{ args, want []string }{
		{nil, []string{"ui", "-take-over", "-port", "7", "-no-open"}},
		{[]string{"-env", "E", "-model", "m"}, []string{"ui", "-env", "E", "-model", "m", "-take-over", "-port", "7", "-no-open"}},
		// The second update of a page that took over itself.
		{[]string{"-env", "E", "-take-over", "-port", "7", "-no-open"}, []string{"ui", "-env", "E", "-take-over", "-port", "7", "-no-open"}},
	} {
		if got := successorArgs("ui", c.args, "-port", "7", "-no-open"); !slices.Equal(got, c.want) {
			t.Errorf("%q: %q", c.args, got)
		}
	}
	// It does not write into the arguments it was given.
	args := append(make([]string, 0, 9), "-env", "E")
	successorArgs("ui", args, "-port", "7")
	if !slices.Equal(args[:3], []string{"-env", "E", ""}) {
		t.Errorf("changed: %q", args[:3])
	}
}
