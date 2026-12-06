package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/investigate"
	"whitehat/internal/report"
	"whitehat/internal/view"
)

// cmdView serves the overview without buttons to the owner's other devices on
// a Tailscale network. It listens on this computer's Tailscale address and on
// no other: there is no flag for the address. See internal/view.
func cmdView(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("view", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder")
	port := fs.Int("port", 47700, "port on this computer's Tailscale address")
	fresh := fs.Bool("new-link", false, "make a new link; the old one stops working")
	off := fs.Bool("off", false, "end the link and serve nothing")
	fs.Parse(args)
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
	allowed := func() (answers bool, err error) {
		c, err := charter.Load(filepath.Join(envAbs, "CHARTER.md"))
		if err != nil {
			return false, err
		}
		if c.Rules.RemoteView != "tailnet" {
			return false, errors.New("the charter does not allow this. To allow it, add this row to the Rules table of CHARTER.md:\n    | remote_view | tailnet |")
		}
		return c.Rules.RemoteAnswers == "questions", nil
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
	link, err := view.Link(envAbs, *fresh)
	if err != nil {
		return err
	}
	host := net.JoinHostPort(addr.String(), fmt.Sprint(*port))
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
			return report.DashboardHTML(envAbs, now, nil)
		}
		return report.DashboardRemote(envAbs, now, &report.Remote{Token: token})
	}}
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
	srv := s.HTTP()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	mode := "read-only"
	if answers {
		mode = "with a yes and a no under each question (charter: remote_answers)"
	}
	fmt.Fprintf(os.Stderr, `whitehat view: serving %s, %s, on this computer's Tailscale address.
  http://%s/%s/
Open that on a device in your Tailscale network. Anyone who has the link and
is in that network can read the overview; "whitehat view -new-link" replaces it.
To scan it with the phone's camera instead of typing: Settings on the page (whitehat ui).
If the page does not open, this computer's firewall is blocking port %d (see docs/VIEW.md).
Press Ctrl+C to end it.
`, envAbs, mode, host, link, *port)
	if err := view.SetServing(envAbs, host); err == nil {
		defer view.SetServing(envAbs, "")
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
