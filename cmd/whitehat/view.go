package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/investigate"
	"whitehat/internal/progress"
	"whitehat/internal/report"
	"whitehat/internal/view"
)

// fixableAway says whether a finding's fix may be started from the page for
// the owner's other devices: a built-in fix that starts without a further
// question, and that needs no approval at the computer. That is a fix on
// another host, over the owner's SSH access, or one that runs as the owner.
// A fix that needs administrator rights on this computer is never one: Windows
// asks for them here, and this program runs without them and cannot answer.
func fixableAway(p *fix.Plan) bool {
	return p != nil && p.Blocked == "" && !p.NoFix && !p.DecoyList && !p.AsksFirst() && len(p.Steps) > 0 && (!p.Local || p.AsYou)
}

// fixToken is what a finding's Fix this carries on that page: it stands for
// the finding and the fixes it named when the page was written. When those
// change, an old page starts nothing.
func fixToken(secret []byte, f assess.Finding) string {
	what := []string{"fix"}
	for _, x := range f.Fixes {
		what = append(what, x.Kind, x.Target)
	}
	return view.Token(secret, f.Key, what)
}

// startFix runs "whitehat fix -key <key> -yes" with this program's own file,
// as the page on the computer does, and waits for it; a test puts its own
// here. The key is one of the newest assessment's, found from a token.
var startFix = func(ctx context.Context, env, key string, limit time.Duration) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "fix", "-env", env, "-key", key, "-yes", "-progress")
	cmd.WaitDelay = 10 * time.Second
	return cmd.Run()
}

// cmdView serves the overview without buttons to the owner's other devices on
// a Tailscale network. It listens on this computer's Tailscale address and on
// no other: there is no flag for the address. See internal/view.
func cmdView(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("view", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder")
	port := fs.Int("port", 47700, "port on this computer's Tailscale address")
	fresh := fs.Bool("new-link", false, "make a new link; the old one stops working")
	off := fs.Bool("off", false, "end the link and serve nothing")
	taking := fs.Bool("take-over", false, "used by whitehat itself: a page whose program was updated starts the new one with this")
	parse(fs, args)
	goAhead := func() error { return nil }
	if *taking {
		useOwnWindow()
		var err error
		if _, goAhead, err = takeOver(os.Stdin); err != nil {
			return err
		}
	}
	envAbs, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	if *off {
		if err := view.Remove(envAbs); err != nil {
			return err
		}
		fmt.Println("The link is ended. A page already open on a phone shows what it had until it is reloaded.")
		return nil
	}
	// allowed reads the charter again each time it is asked: taking a row out
	// closes the page, or its answers, without a restart.
	var fixesToo bool // the charter, as last read, says remote_answers: fixes
	allowed := func() (answers bool, err error) {
		c, err := charter.Load(filepath.Join(envAbs, "CHARTER.md"))
		if err != nil {
			return false, err
		}
		if c.Rules.RemoteView != "tailnet" {
			return false, errors.New("the charter does not allow this. To allow it, add this row to the Rules table of CHARTER.md:\n    | remote_view | tailnet |")
		}
		fixesToo = c.Rules.FixesAway()
		return c.Rules.AnswersAway(), nil
	}
	// fixes says whether a fix may start from this page now, and which host
	// of the charter this computer is.
	fixes := func() (local string, ok bool) {
		c, err := charter.Load(filepath.Join(envAbs, "CHARTER.md"))
		if err != nil || c.Rules.RemoteView != "tailnet" || !c.Rules.FixesAway() {
			return "", false
		}
		return fix.LocalHost(envAbs, c, time.Now().UTC()), true
	}
	answers, err := allowed()
	if err != nil {
		return err
	}
	if *port < 1024 || *port > 65535 {
		return errors.New("-port must be 1024 to 65535")
	}
	addr, err := view.LocalAddr()
	if err != nil {
		return err
	}
	// The page that takes over keeps the link.
	link, err := view.Link(envAbs, *fresh && !*taking)
	if err != nil {
		return err
	}
	host := net.JoinHostPort(addr.String(), fmt.Sprint(*port))
	if err := goAhead(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", host)
	if err != nil {
		return err
	}
	secret, err := view.Secret()
	if err != nil {
		return err
	}
	token := func(key string, evidence []string) string { return view.Token(secret, key, evidence) }
	s := &view.Server{Host: host, Link: link, Render: func(now time.Time) ([]byte, error) {
		ok, err := allowed()
		if err != nil {
			return nil, err
		}
		if !ok {
			b, err := report.DashboardHTML(envAbs, now, nil)
			return report.LocalTimes(b, nil), err
		}
		r := &report.Remote{Token: token}
		if local, ok := fixes(); ok {
			r.Fix = func(f assess.Finding) string {
				if p, err := fix.For(envAbs, f.Key, local); err != nil || !fixableAway(p) {
					return ""
				}
				return fixToken(secret, f)
			}
		}
		b, err := report.DashboardRemote(envAbs, now, r)
		return report.LocalTimes(b, nil), err
	}}
	// A fix started from this page is the same command the Fix this of the
	// page on the computer starts. It is found here, from the token, among the
	// open findings whose fix needs no approval at the computer; the request
	// names no finding, and one fix runs at a time.
	var fixing sync.Mutex
	s.Fix = func(tok string) error {
		local, ok := fixes()
		if !ok {
			return view.ErrGone
		}
		all, err := fix.Latest(envAbs)
		if err != nil {
			return err
		}
		for _, f := range all {
			if len(f.Fixes) == 0 || subtle.ConstantTimeCompare([]byte(fixToken(secret, f)), []byte(tok)) != 1 {
				continue
			}
			p, err := fix.For(envAbs, f.Key, local)
			if err != nil || !fixableAway(p) {
				return view.ErrGone
			}
			if n, ok := progress.Load(envAbs); ok && n.Running(time.Now().UTC()) {
				return view.ErrGone // one is running; the page shows it when it is done
			}
			if !fixing.TryLock() {
				return view.ErrGone
			}
			go func() {
				defer fixing.Unlock()
				if err := startFix(ctx, envAbs, f.Key, time.Duration(p.Minutes()+20)*time.Minute); err != nil {
					fmt.Fprintln(os.Stderr, "whitehat view: the fix started from the page did not finish:", err)
				}
			}()
			return nil
		}
		return view.ErrGone
	}
	// Set whatever the charter says now: it is read again on every request,
	// so adding or taking out the row needs no restart.
	s.Can = func() bool { ok, err := allowed(); return err == nil && ok }
	{
		// Only a question whitehat asks now can be answered, and only with the
		// evidence it showed. The finding is found here, from the token; the
		// request never names it.
		s.Answer = func(tok string, yes bool) error {
			if ok, err := allowed(); err != nil || !ok {
				return view.ErrGone
			}
			now := time.Now().UTC()
			qs, _, err := report.Questions(envAbs, now, brief.MaxQuestions)
			if err != nil {
				return err
			}
			for _, q := range qs {
				if subtle.ConstantTimeCompare([]byte(token(q.Key, q.Evidence)), []byte(tok)) != 1 {
					continue
				}
				verdict := "unexpected"
				if yes {
					verdict = "expected"
				}
				_, err := investigate.DecideVia(envAbs, q.Key, verdict, "", q.Ask, "phone view", now)
				return err
			}
			return view.ErrGone
		}
	}
	mode := "read-only"
	if answers {
		mode = "with a yes and a no under each question (charter: remote_answers)"
	}
	if answers && fixesToo {
		mode = "with a yes and a no under each question, and a Fix this under each finding whose fix needs no approval at the computer (charter: remote_answers: fixes)"
	}
	fmt.Fprintf(os.Stderr, `whitehat view: serving %s, %s, on this computer's Tailscale address.
  http://%s/%s/
Open that on a device in your Tailscale network. Anyone who has the link and
is in that network can read the overview; "whitehat view -new-link" replaces it.
To scan it with the phone's camera instead of typing: Settings on the page (whitehat ui).
If the page does not open, this computer's firewall is blocking port %d (see docs/VIEW.md).
Press Ctrl+C to end it.
`, envAbs, mode, host, link, *port)
	noted := view.SetServing(envAbs, host) == nil
	// After an update the new program takes the page over (see renew.go).
	idle := func() bool {
		if !fixing.TryLock() {
			return false
		}
		fixing.Unlock()
		return true
	}
	again := func() ([]net.Listener, error) {
		ln, err := net.Listen("tcp4", host)
		return []net.Listener{ln}, err
	}
	handed, err := page{again, s.HTTP, idle, successorArgs("view", args), "", nil}.serve(ctx, []net.Listener{ln})
	if noted && !handed { // the note is the new program's now
		view.SetServing(envAbs, "")
	}
	return err
}
