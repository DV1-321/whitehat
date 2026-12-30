package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/glance"
	"whitehat/internal/hidden"
	"whitehat/internal/safefile"
	"whitehat/internal/tray"
	"whitehat/internal/wording"
)

// cmdIcon is "whitehat icon": whitehat's shield by the clock on Windows, until
// the person hides it. The task "whitehat threat news" shows the same icon
// from sign-in, so this command is for a computer without that task.
func cmdIcon(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("icon", flag.ExitOnError)
	env := fs.String("env", pickEnv(""), "environment folder (without -env: this folder if it holds a CHARTER.md, else \"whitehat\" in your home folder)")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "the model the page uses when the icon opens it (empty: none)")
	parse(fs, args)
	if !tray.Here {
		return errors.New("the icon by the clock is for Windows; on Linux and macOS whitehat says how things stand in a notice when you sign in (whitehat notice)")
	}
	if *env == "" {
		return fmt.Errorf("icon needs -env <folder>: no environment was found. To make yours: whitehat init")
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	return showIcon(ctx, dir, *model, false)
}

// showIcon shows the icon for the folder dir until ctx ends or the person
// hides it. urgent says that the program it lives in shows a message box for
// what is newly urgent, so the icon's notice does not say that twice.
func showIcon(ctx context.Context, dir, model string, urgent bool) error {
	page := &pageOpener{dir: dir, model: model}
	return tray.Run(ctx, tray.Options{
		Glance:          func() glance.Glance { return glance.Of(dir, time.Now()) },
		Open:            page.open,
		Before:          loadSeen(dir),
		Seen:            func(g glance.Glance) { saveSeen(dir, g) },
		UrgentElsewhere: urgent,
	})
}

// iconAlongside shows the icon beside the threat news on Windows, where
// somebody signed in can see it, and returns what ends it: the icon is taken
// away before the program ends, so that no dead icon stays by the clock.
func iconAlongside(ctx context.Context, dir, model string) (end func()) {
	if !tray.Here || unseen() {
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := showIcon(ctx, dir, model, true); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat agent: the icon by the clock:", err)
		}
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

// seenFile keeps how things stood when the icon last looked, so that a new
// sign-in does not tell again what was told.
const seenFile = "icon.json"

type seen struct {
	Level  glance.Level `json:"level"`
	Needs  int          `json:"needs"`
	Urgent int          `json:"urgent"`
}

func loadSeen(dir string) glance.Glance {
	b, err := safefile.Read(filepath.Join(dir, agent.Dir, seenFile), 4<<10)
	var s seen
	if err != nil || json.Unmarshal(b, &s) != nil || s.Level < glance.Unknown || s.Level > glance.Urgent || s.Needs < 0 || s.Urgent < 0 {
		return glance.Glance{}
	}
	return glance.Glance{Level: s.Level, Needs: s.Needs, Urgent: s.Urgent}
}

func saveSeen(dir string, g glance.Glance) {
	b, _ := json.Marshal(seen{Level: g.Level, Needs: g.Needs, Urgent: g.Urgent})
	if err := safefile.MkdirAll(filepath.Join(dir, agent.Dir), 0o750); err != nil {
		return
	}
	safefile.Write(filepath.Join(dir, agent.Dir, seenFile), append(b, '\n'), 0o640)
}

// pageOpener opens the page from the icon: the first click starts it, without
// a window, and later clicks open the same page again for as long as it runs,
// so that one page serves them all, also when it was opened another way (see
// openpage.go). The page asks for its own sign-in. What goes wrong is said in
// a message box: nobody sees what this program or the page writes.
type pageOpener struct {
	dir, model string
	mu         sync.Mutex
	addr       string        // the page's address with its key
	ended      chan struct{} // closed when the page's program ended
	start      func(args []string) (io.ReadCloser, func() error, error)
	browse     func(addr string) error
	tell       func(why string)
}

// pageAddrRe is the line "whitehat ui" prints its address on.
var pageAddrRe = regexp.MustCompile(`^\s*(http://localhost:[0-9]{1,5}/\?t=[0-9a-f]{32})\s*$`)

func (p *pageOpener) open() {
	if !p.mu.TryLock() {
		return // a click before this one is opening it
	}
	defer p.mu.Unlock()
	tell := p.tell
	if tell == nil {
		tell = pageTrouble
	}
	browse := func(addr string) {
		open := p.browse
		if open == nil {
			open = openInBrowser
		}
		if err := open(addr); err != nil {
			tell(err.Error())
		}
	}
	// The page this icon opened, or one from the shield or the menu.
	addr := pageToShow(p.dir, 0)
	if addr == "" && p.addr != "" {
		// Nobody answers: it has ended, or this computer has no such sockets.
		select {
		case <-p.ended:
			p.addr = ""
		case <-time.After(sayEvery):
			addr = p.addr
		}
	}
	if addr != "" {
		browse(addr)
		return
	}
	args := []string{"ui", "-env", p.dir, "-no-open"}
	if p.model != "" {
		args = append(args, "-model", p.model)
	}
	start := p.start
	if start == nil {
		start = startPage
	}
	out, wait, err := start(args)
	if err != nil {
		tell(err.Error())
		return
	}
	found := make(chan string, 1)
	ended := make(chan struct{})
	last := "" // what it said last; read once ended is closed
	go func() {
		defer close(ended)
		sc := bufio.NewScanner(out)
		said := false
		for sc.Scan() {
			if m := pageAddrRe.FindStringSubmatch(sc.Text()); m != nil && !said {
				found <- m[1]
				said = true
			}
			if l := strings.TrimSpace(sc.Text()); l != "" {
				last = l
			}
		}
		io.Copy(io.Discard, out) // what it says after a line too long to read
		wait()
	}()
	select {
	case a := <-found:
		p.addr, p.ended = a, ended
		browse(a)
	case <-ended:
		if last == "" {
			last = "it ended at once and did not say why"
		}
		tell(strings.TrimPrefix(last, "whitehat: "))
	case <-time.After(time.Minute):
		tell("it did not answer within a minute")
	}
}

// pageTrouble tells the person who clicked the icon why no page opened.
func pageTrouble(why string) {
	fmt.Fprintln(os.Stderr, "whitehat: the page did not open:", why)
	showBox("Tenkai whitehat", "The page of whitehat did not open: "+wording.Cut(why, 600)+"\n\nClick the shield again. If that does not help, open a PowerShell window and run: whitehat doctor")
}

// startPage starts this whitehat with args, without a window of its own, and
// gives what it writes to its errors.
func startPage(args []string) (io.ReadCloser, func() error, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(exe, args...)
	// A console of its own: it does not end with the program that started it.
	hidden.Console(cmd)
	out, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, cmd.Wait, nil
}
