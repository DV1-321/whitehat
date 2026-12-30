package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"whitehat/internal/collect"
)

// A page that stays open keeps the program it was started with, also after an
// update has put a newer one in its place: the person would go on looking at
// the old version, and Windows could not remove its file. So a page looks now
// and then whether its program file was replaced. Once nothing is under way on
// it, it starts the installed program with its own arguments, hands it its
// address and its secret, and ends. The address stays the same, so a tab that
// is open goes on working. When the new program does not take over, the page
// goes on as it was.
//
// Only an installed copy does this: one that only administrators can replace,
// which is the same trust as starting it from the Start menu. The secret goes
// through a pipe, never over a command line or a file.
//
// When whitehat is taken off the computer, a page that is still open ends too:
// every button on it starts the program, which is not there any more. On
// Windows the removal closes it before that.

// takeOverFlag marks a page that takes over from the one that started it.
const takeOverFlag = "-take-over"

// What these ask of the computer; a test puts its own here.
var (
	// renewEvery is how often a page looks. The file must be the same at two
	// looks in a row: one that is still being written is not started. It must
	// be missing at three to count as taken away.
	renewEvery = 10 * time.Second
	// renewSettle is how long the new program has to show that it starts.
	renewSettle = 2 * time.Second
	// renewWait is how long it has to open the page.
	renewWait = 20 * time.Second
	// mayRenew says why the program at exe may not be started by itself.
	mayRenew = func(exe string) string {
		if !installed(exe) {
			return "it is not an installed copy"
		}
		return collect.BinaryProblem(exe)
	}
	renewCmd = func(exe string, args []string) *exec.Cmd { return exec.Command(exe, args...) }
)

// renewed watches the program file. renew gets a value each time it was
// replaced and idle says that nothing is under way; each new file counts once.
// gone is closed when the file was taken away and nothing is under way.
func renewed(ctx context.Context, idle func() bool) (renew, gone <-chan struct{}) {
	ch, end := make(chan struct{}), make(chan struct{})
	exe, err := ownFile()
	if err != nil || startedFrom.stamp == "" || startedFrom.path != exe || mayRenew(exe) != "" {
		return ch, end
	}
	go func() {
		t := time.NewTicker(renewEvery)
		defer t.Stop()
		last, done, missing := "", startedFrom.stamp, 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			now := fileStamp(exe)
			if now != "" {
				missing = 0
			} else if missing++; missing >= 3 && idle() {
				close(end)
				return
			}
			if settled := now != "" && now == last; !settled || now == done || !idle() {
				last = now
				continue
			}
			select {
			case <-ctx.Done():
				return
			case ch <- struct{}{}:
				done = now
			}
		}
	}()
	return ch, end
}

// successor is the installed program, started to take a page over.
type successor struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	done chan error
	own  bool // it has a window of its own, so this program need not stay
}

// successorArgs are the arguments of the page that takes over: those of this
// one, on the port it has, without opening the browser again.
func successorArgs(command string, args []string, more ...string) []string {
	if i := slices.Index(args, takeOverFlag); i >= 0 {
		args = args[:i] // this page took over itself
	}
	out := append([]string{command}, args...)
	return append(append(out, takeOverFlag), more...)
}

// startSuccessor starts the installed program and hands it secret. It gets
// ready and waits for open; one that ends at once is an error.
func startSuccessor(args []string, secret string) (*successor, error) {
	exe, err := ownFile()
	if err != nil {
		return nil, err
	}
	if why := mayRenew(exe); why != "" {
		return nil, errors.New(why)
	}
	cmd := renewCmd(exe, args)
	s := &successor{cmd: cmd, done: make(chan error, 1), own: ownWindow(cmd)}
	if !s.own {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	}
	if s.in, err = cmd.StdinPipe(); err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { s.done <- cmd.Wait() }()
	fmt.Fprintln(s.in, secret)
	select {
	case err := <-s.done:
		return nil, fmt.Errorf("it ended at once (%v)", err)
	case <-time.After(renewSettle):
		return s, nil
	}
}

// open tells the new program that the port is free and waits until it answers
// at addr. One that does not is ended.
func (s *successor) open(addr string) error {
	fmt.Fprintln(s.in, "go")
	s.in.Close()
	for end := time.Now().Add(renewWait); time.Now().Before(end); {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			c.Close()
		}
		// Another program may have been quicker at the port; the new one then
		// ends, so what answers is the new one only when it is still there.
		select {
		case e := <-s.done:
			return fmt.Errorf("it ended before the page was open (%v)", e)
		case <-time.After(300 * time.Millisecond):
		}
		if err == nil {
			return nil
		}
	}
	s.cmd.Process.Kill()
	<-s.done
	return errors.New("it did not open the page")
}

// takeOver is the other side: it reads the secret, and returns wait, which
// returns once the page before this one has let go of the port.
func takeOver(in io.Reader) (secret string, wait func() error, err error) {
	gone := errors.New("the page this one was to take over from has ended. Start whitehat from the Start menu")
	r := bufio.NewReader(io.LimitReader(in, 1024))
	line := func() (string, error) {
		l, err := r.ReadString('\n')
		if err != nil {
			return "", gone
		}
		return strings.TrimSpace(l), nil
	}
	if secret, err = line(); err != nil {
		return "", nil, err
	}
	return secret, func() error {
		if l, err := line(); err != nil || l != "go" {
			return gone
		}
		return nil
	}, nil
}

// page is a page that can be handed over to the installed program.
type page struct {
	// listen opens the page's port once more, for when the new program did
	// not take over.
	listen func() ([]net.Listener, error)
	server func() *http.Server
	idle   func() bool // nothing is under way on the page
	args   []string    // of the program that takes over (successorArgs)
	secret string
	passed func() // called once the new program has the page; nil: nobody asks
}

// free reports whether the page can end now: nothing is under way on it, and
// no update is still being tried out.
func (p page) free() bool { return p.idle() && !loadUpdate().busy() }

// serve serves the page on lns until ctx ends or whitehat is taken off this
// computer, or hands it over to the installed program when an update replaced
// this one; handed says that the new program has the page now.
func (p page) serve(ctx context.Context, lns []net.Listener) (handed bool, err error) {
	renew, gone := renewed(ctx, p.free)
	for {
		srv := p.server()
		ended := make(chan error, 1)
		var serving sync.WaitGroup
		serving.Add(len(lns))
		for i, ln := range lns {
			go func() {
				defer serving.Done()
				if err := srv.Serve(ln); i == 0 {
					ended <- err
				}
			}()
		}
		addr := lns[0].Addr().String()
		shut := func() {
			stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if srv.Shutdown(stop) != nil {
				srv.Close()
			}
			// It knows only the listeners it has begun to serve. Each Serve
			// has closed its own when it returns.
			serving.Wait()
		}
		for open := true; open; {
			select {
			case <-ctx.Done():
				shut()
				return false, nil
			case err := <-ended:
				srv.Close()
				return false, err
			case <-gone:
				shut()
				fmt.Fprintln(os.Stderr, "whitehat: it was removed from this computer, so this page ends.")
				return false, nil
			case <-renew:
			}
			next, err := startSuccessor(p.args, p.secret)
			if err != nil {
				fmt.Fprintf(os.Stderr, "whitehat: it was updated, but the new version does not take this page over: %v. To use it, open whitehat again; this page then ends.\n", err)
				continue
			}
			// Somebody may have pressed a button meanwhile: that is finished
			// here first. The new program waits.
			for ctx.Err() == nil && !p.free() {
				select {
				case <-ctx.Done():
				case <-time.After(200 * time.Millisecond):
				}
			}
			shut()
			if ctx.Err() != nil {
				next.in.Close() // it ends by itself
				return false, nil
			}
			if err = next.open(addr); err == nil {
				if p.passed != nil {
					p.passed()
				}
				if next.own {
					fmt.Fprintln(os.Stderr, "whitehat: it was updated. The page goes on in the window of the new version; this one ends.")
					return true, nil
				}
				fmt.Fprintln(os.Stderr, "whitehat: it was updated. The new version goes on with this page.")
				return true, <-next.done
			}
			fmt.Fprintf(os.Stderr, "whitehat: it was updated, but the new version did not take this page over: %v. The page goes on with the version it had until whitehat is opened again.\n", err)
			open = false
		}
		if lns, err = p.listen(); err != nil {
			return false, err
		}
	}
}
