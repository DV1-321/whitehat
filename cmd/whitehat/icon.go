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
	"sync"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/glance"
	"whitehat/internal/hidden"
	"whitehat/internal/safefile"
	"whitehat/internal/tray"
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
// openpage.go). The page asks for its own sign-in.
type pageOpener struct {
	dir, model string
	mu         sync.Mutex
	addr       string        // the page's address with its key
	ended      chan struct{} // closed when the page's program ended
	start      func(args []string) (io.ReadCloser, func() error, error)
	browse     func(addr string) error
}

// pageAddrRe is the line "whitehat ui" prints its address on.
var pageAddrRe = regexp.MustCompile(`^\s*(http://localhost:[0-9]{1,5}/\?t=[0-9a-f]{32})\s*$`)

func (p *pageOpener) open() {
	p.mu.Lock()
	defer p.mu.Unlock()
	browse := p.browse
	if browse == nil {
		browse = openInBrowser
	}
	if p.addr != "" {
		select {
		case <-p.ended:
			p.addr = ""
		default:
			if err := browse(p.addr); err != nil {
				fmt.Fprintln(os.Stderr, "whitehat:", err)
			}
			return
		}
	}
	// The person may have opened it from the shield or the menu.
	if a := alreadyOpen(p.dir, 0); a != "" {
		if err := browse(a); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat:", err)
		}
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
		fmt.Fprintln(os.Stderr, "whitehat: the page did not start:", err)
		return
	}
	found := make(chan string, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		sc := bufio.NewScanner(out)
		said := false
		for sc.Scan() {
			if m := pageAddrRe.FindStringSubmatch(sc.Text()); m != nil && !said {
				found <- m[1]
				said = true
			}
		}
		io.Copy(io.Discard, out) // what it says after a line too long to read
		wait()
	}()
	select {
	case a := <-found:
		p.addr, p.ended = a, ended
		if err := browse(a); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat:", err)
		}
	case <-ended:
		fmt.Fprintln(os.Stderr, "whitehat: the page ended before it said where it is")
	case <-time.After(time.Minute):
		fmt.Fprintln(os.Stderr, "whitehat: the page did not say within a minute where it is")
	}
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
