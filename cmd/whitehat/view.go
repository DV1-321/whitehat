package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/report"
	"whitehat/internal/view"
)

// cmdView serves the overview without buttons to the owner's other devices on
// a Tailscale network. It listens on this computer's Tailscale address and on
// no other: there is no flag for the address. See internal/view.
func cmdView(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("view", flag.ExitOnError)
	env := fs.String("env", ".", "environment folder")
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
	allowed := func() error {
		c, err := charter.Load(filepath.Join(envAbs, "CHARTER.md"))
		if err != nil {
			return err
		}
		if c.Rules.RemoteView != "tailnet" {
			return errors.New("the charter does not allow this. To allow it, add this row to the Rules table of CHARTER.md:\n    | remote_view | tailnet |")
		}
		return nil
	}
	if err := allowed(); err != nil {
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
	s := &view.Server{Host: host, Link: link, Render: func(now time.Time) ([]byte, error) {
		// The charter is read again each time: taking the row out closes the page.
		if err := allowed(); err != nil {
			return nil, err
		}
		return report.DashboardHTML(envAbs, now, nil)
	}}
	srv := s.HTTP()
	go func() {
		<-ctx.Done()
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		srv.Shutdown(shut)
	}()
	fmt.Fprintf(os.Stderr, `whitehat view: serving %s, read-only, on this computer's Tailscale address.
  http://%s/%s/
Open that on a device in your Tailscale network. Anyone who has the link and
is in that network can read the overview; "whitehat view -new-link" replaces it.
If the page does not open, this computer's firewall is blocking port %d (see docs/VIEW.md).
Press Ctrl+C to end it.
`, envAbs, host, link, *port)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
