// Package isolate is whitehat's one break-glass action: cutting the computer
// it runs on off the network, and reconnecting it.
//
// It is the only place where whitehat changes a host, so it is narrow:
//   - it acts only when a person asks ("whitehat isolate" or the Emergency
//     stop button), never as the result of an assessment;
//   - the charter must say emergency_isolation: allowed (the default is off);
//   - it acts only on the computer it runs on, with that person's
//     administrator rights; whitehat still holds no credentials for any host;
//   - it disables the physical network adapters that are switched on (also one with no cable or no wireless network just then), records which,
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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// FileName is the record, kept in whitehat's administrators-only folder.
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

// The record is about this computer's adapters and is read back with
// administrator rights, so it is kept where only administrators can change
// it (see admindir) and not in the environment folder: a record there that
// anyone running as the owner could write would let them say "already cut"
// and so stop the cut, or name the adapters a reconnect enables.
var (
	stateDir     = admindir.Dir
	stateEnsure  = admindir.Ensure
	stateProblem = admindir.Problem
)

// KeepIn makes the record live in dir, unchecked, until the returned function
// is called. It is for tests, which have no administrators-only folder.
func KeepIn(dir string) (back func()) {
	d, e, p := stateDir, stateEnsure, stateProblem
	stateDir = func() string { return dir }
	stateEnsure = func(string) error { return nil }
	stateProblem = func(string) string { return "" }
	return func() { stateDir, stateEnsure, stateProblem = d, e, p }
}

// Load reads the record; a missing file, or one that someone other than an
// administrator could have written, is an inactive state. env is not where
// the record is: one computer has one record.
func Load(env string) State {
	var s State
	dir := stateDir()
	if dir == "" {
		return s
	}
	path := filepath.Join(dir, FileName)
	if _, err := os.Lstat(path); err != nil || stateProblem(path) != "" {
		return s
	}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

// before reads the record a version before this one kept in the environment
// folder. It is used only to reconnect a computer that version cut off.
func before(env string) State {
	var s State
	if b, err := os.ReadFile(filepath.Join(env, FileName)); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func save(env string, s State) error {
	dir := stateDir()
	if dir == "" {
		return fmt.Errorf("the system does not say where whitehat's own files go, so the record of the cut could not be kept")
	}
	if err := stateEnsure(dir); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", " ")
	return safefile.Write(filepath.Join(dir, FileName), append(b, '\n'), 0o640)
}

// Adapter is one network adapter that is switched on.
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
		if old := before(opt.Env); !st.Active && old.Active && len(old.Adapters) > 0 {
			// Cut off by a version that kept its record in the environment folder.
			st = old
		}
		if !st.Active || len(st.Adapters) == 0 {
			return fmt.Errorf("no isolation by whitehat is recorded (%s was looked at too); if adapters are disabled, enable them in Network Connections (ncpa.cpl)", opt.Env)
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
	ups, err := opt.Sys.Up(ctx)
	if err != nil {
		return err
	}
	if st.Active {
		// The record says cut off. If an adapter it names is up, the record
		// is out of date: the cut failed half-way, or somebody enabled the
		// adapters by hand. Refusing then would leave the emergency stop
		// doing nothing exactly when it is pressed.
		back := false
		for _, a := range ups {
			for _, i := range st.Adapters {
				back = back || a.Index == i
			}
		}
		if !back {
			return fmt.Errorf("this computer was already isolated at %s; run: whitehat isolate -undo", st.At.UTC().Format("2006-01-02 15:04 UTC"))
		}
		say("The record says this computer was cut off at %s, but its network is on again. Cutting it off again.", st.At.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if len(ups) == 0 {
		return fmt.Errorf("no physical network adapter is switched on; there is nothing to disable")
	}
	sort.Slice(ups, func(i, j int) bool { return ups[i].Index < ups[j].Index })
	host, _ := os.Hostname()
	// What an out-of-date record still names stays in the new one: an
	// adapter of it that is still down must come back with the undo too.
	was := st
	st = State{Active: true, At: opt.Now, Computer: host, ManualHint: manual}
	for _, a := range ups {
		st.Adapters = append(st.Adapters, a.Index)
		st.Names = append(st.Names, a.Name)
	}
	cut := append([]int(nil), st.Adapters...)
	if was.Active {
		for n, i := range was.Adapters {
			if !slices.Contains(st.Adapters, i) {
				st.Adapters = append(st.Adapters, i)
				if n < len(was.Names) {
					st.Names = append(st.Names, was.Names[n])
				}
			}
		}
	}
	say("Emergency stop: disabling %s.", strings.Join(st.Names[:len(cut)], ", "))
	if opt.DryRun {
		say("Dry run: nothing was changed.")
		return nil
	}
	// Write the record first, so the way back exists even if the next step
	// is interrupted.
	if err := save(opt.Env, st); err != nil {
		return err
	}
	if err := opt.Sys.Disable(ctx, cut); err != nil {
		// Nothing went down and nothing was down before: the record must
		// not say otherwise, or the next press would be refused as "already
		// isolated".
		if still, uerr := opt.Sys.Up(ctx); uerr == nil && len(still) >= len(st.Adapters) {
			st.Active = false
			save(opt.Env, st)
		}
		return fmt.Errorf("could not disable the adapters: %w. Pull the network cable or switch Wi-Fi off by hand", err)
	}
	say("Done. This computer is off the network. Anything already running on it is still running.")
	say("To reconnect: whitehat isolate -undo -env %s   (or the Reconnect button)", wording.Arg(opt.Env))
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
