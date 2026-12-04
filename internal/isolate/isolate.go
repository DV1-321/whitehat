// Package isolate is whitehat's one break-glass action: cutting the computer
// it runs on off the network, and reconnecting it.
//
// It is the only place where whitehat changes a host, so it is narrow:
//   - it acts only when a person asks ("whitehat isolate" or the Emergency
//     stop button), never as the result of an assessment;
//   - the charter must say emergency_isolation: allowed (the default is off);
//   - it acts only on the computer it runs on, with that person's
//     administrator rights; whitehat still holds no credentials for any host;
//   - it disables the physical network adapters that are up, records which,
//     and "isolate -undo" enables exactly those again;
//   - the commands are fixed; the only values placed in them are adapter
//     index numbers.
//
// Disabling the adapters stops an attacker who is working over the network
// and stops data leaving. It does not remove anything already running on the
// computer.
package isolate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// FileName is the record kept in the environment folder.
const FileName = "isolation.json"

// State is the record of the last isolation.
type State struct {
	Active     bool      `json:"active"`
	At         time.Time `json:"at"`
	Computer   string    `json:"computer"`
	Adapters   []int     `json:"adapters"` // interface indexes that were disabled
	Names      []string  `json:"names"`    // their names, for people
	Reconnect  time.Time `json:"reconnected_at,omitempty"`
	ManualHint string    `json:"manual_hint"`
}

// Load reads the record; a missing file is an inactive state.
func Load(env string) State {
	var s State
	if b, err := os.ReadFile(filepath.Join(env, FileName)); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func save(env string, s State) error {
	b, _ := json.MarshalIndent(s, "", " ")
	return writeNew(filepath.Join(env, FileName), append(b, '\n'))
}

// writeNew replaces path with data. It writes a new file under a random name
// first (O_EXCL, so a file or link planted there is never written through)
// and renames it over path, which replaces a planted link instead of
// following it. This runs elevated, in a folder people may be able to write.
func writeNew(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".whitehat-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Adapter is one network adapter that is up.
type Adapter struct {
	Index int
	Name  string
}

// System is what the package needs from the operating system. Tests replace it.
type System interface {
	Up(ctx context.Context) ([]Adapter, error)
	Disable(ctx context.Context, indexes []int) error
	Enable(ctx context.Context, indexes []int) error
}

// Options for Run.
type Options struct {
	Env    string
	Undo   bool
	DryRun bool
	Now    time.Time
	Out    io.Writer
	Sys    System // nil: this operating system
}

// Run cuts the network or, with Undo, restores it. The caller has already
// checked the charter and that a person asked.
func Run(ctx context.Context, opt Options) error {
	if opt.Sys == nil {
		opt.Sys = local{}
	}
	say := func(format string, a ...any) { fmt.Fprintf(opt.Out, format+"\n", a...) }
	st := Load(opt.Env)
	if opt.Undo {
		if !st.Active || len(st.Adapters) == 0 {
			return fmt.Errorf("no isolation by whitehat is recorded in %s; if adapters are disabled, enable them in Network Connections (ncpa.cpl)", opt.Env)
		}
		say("Reconnecting: enabling %s.", strings.Join(st.Names, ", "))
		if opt.DryRun {
			return nil
		}
		if err := opt.Sys.Enable(ctx, st.Adapters); err != nil {
			return fmt.Errorf("could not enable the adapters: %w. %s", err, manual)
		}
		st.Active, st.Reconnect = false, opt.Now
		say("Done. This computer is back on the network.")
		return save(opt.Env, st)
	}
	if st.Active {
		return fmt.Errorf("this computer was already isolated at %s; run: whitehat isolate -undo", st.At.UTC().Format("2006-01-02 15:04 UTC"))
	}
	ups, err := opt.Sys.Up(ctx)
	if err != nil {
		return err
	}
	if len(ups) == 0 {
		return fmt.Errorf("no physical network adapter is up; there is nothing to disable")
	}
	sort.Slice(ups, func(i, j int) bool { return ups[i].Index < ups[j].Index })
	host, _ := os.Hostname()
	st = State{Active: true, At: opt.Now, Computer: host, ManualHint: manual}
	for _, a := range ups {
		st.Adapters = append(st.Adapters, a.Index)
		st.Names = append(st.Names, a.Name)
	}
	say("Emergency stop: disabling %s.", strings.Join(st.Names, ", "))
	if opt.DryRun {
		say("Dry run: nothing was changed.")
		return nil
	}
	// Write the record first, so the way back exists even if the next step
	// is interrupted.
	if err := save(opt.Env, st); err != nil {
		return err
	}
	if err := opt.Sys.Disable(ctx, st.Adapters); err != nil {
		return fmt.Errorf("could not disable the adapters: %w. Pull the network cable or switch Wi-Fi off by hand", err)
	}
	say("Done. This computer is off the network. Anything already running on it is still running.")
	say("To reconnect: whitehat isolate -undo -env %s   (or the Reconnect button)", opt.Env)
	return nil
}

const manual = "To do it by hand: open Network Connections (ncpa.cpl), right-click each disabled adapter and choose Enable."

func indexList(indexes []int) string {
	s := make([]string, len(indexes))
	for i, n := range indexes {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ",")
}
