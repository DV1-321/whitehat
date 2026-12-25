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
//     and "isolate -undo" enables exactly those again, then reads the
//     adapters once more and calls the computer reconnected only when none
//     of them is still disabled; one that is not plugged in then (a dock, a
//     USB adapter) stays in the record, for an undo when it is back;
//   - an adapter is recorded by the identifier Windows gives it for good
//     (its interface GUID), because its index number may be another one
//     after a restart; the name and the index are kept for people, and the
//     index is used only for a record that has no identifier;
//   - the commands are fixed and no value is placed in them: the identifiers
//     and index numbers are checked here and handed over apart from the
//     command text.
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
	Adapters   []int     `json:"adapters"`        // interface indexes that were disabled, as they were then
	Guids      []string  `json:"guids,omitempty"` // their lasting identifiers, in the same order; "" where not known
	Names      []string  `json:"names"`           // their names, for people
	Reconnect  time.Time `json:"reconnected_at,omitempty"`
	ManualHint string    `json:"manual_hint"`
	// Missing are adapters that were disabled and were not plugged in at the
	// undo: Windows may still have them switched off when they are back. They
	// do not make the computer "cut off", and the next undo tries them too.
	Missing []Adapter `json:"missing,omitempty"`
}

// list gives the recorded adapters. A record written by a version before the
// identifiers were kept has index numbers only.
func (s State) list() []Adapter {
	out := make([]Adapter, len(s.Adapters))
	for n, i := range s.Adapters {
		out[n].Index = i
		if n < len(s.Names) {
			out[n].Name = s.Names[n]
		}
		if n < len(s.Guids) {
			out[n].GUID = cleanGUID(s.Guids[n])
		}
	}
	return out
}

// set makes the record name these adapters.
func (s *State) set(as []Adapter) {
	s.Adapters, s.Guids, s.Names = nil, nil, nil
	for _, a := range as {
		s.Adapters = append(s.Adapters, a.Index)
		s.Guids = append(s.Guids, cleanGUID(a.GUID))
		s.Names = append(s.Names, a.Name)
	}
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

// Adapter is one network adapter.
type Adapter struct {
	Index int    `json:"index"`          // the number it has now; it may have another after a restart
	Name  string `json:"name"`           // for people
	GUID  string `json:"guid,omitempty"` // the identifier it keeps for good; "" when none is known
}

// System is what the package needs from the operating system. Tests replace it.
type System interface {
	// Up lists the physical adapters that are switched on.
	Up(ctx context.Context) ([]Adapter, error)
	// Off lists the adapters that are disabled.
	Off(ctx context.Context) ([]Adapter, error)
	// Present lists every adapter the computer has now, disabled or not. One
	// that was unplugged is not in it.
	Present(ctx context.Context) ([]Adapter, error)
	// Disable and Enable choose an adapter by its identifier, and by its
	// index only when it has none.
	Disable(ctx context.Context, adapters []Adapter) error
	Enable(ctx context.Context, adapters []Adapter) error
}

// cleanGUID gives an adapter identifier in one spelling (small letters, no
// braces), or "" for anything that is not one. Only what passes here is
// handed to the system.
func cleanGUID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = s[1 : len(s)-1]
	}
	if len(s) != 36 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return ""
			}
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		default:
			return ""
		}
	}
	return s
}

// selection is what the system's fixed command is given to choose adapters
// by: the checked identifiers, and index numbers only for the adapters that
// have none.
func selection(as []Adapter) (guids, indexes string) {
	var g []string
	var idx []int
	for _, a := range as {
		if id := cleanGUID(a.GUID); id != "" {
			g = append(g, id)
		} else if a.Index > 0 {
			idx = append(idx, a.Index)
		}
	}
	return strings.Join(g, ","), indexList(idx)
}

// same reports whether a recorded adapter and one the system lists are the
// same one: by identifier where both have one, by index otherwise.
func same(a, b Adapter) bool {
	if ga, gb := cleanGUID(a.GUID), cleanGUID(b.GUID); ga != "" && gb != "" {
		return ga == gb
	}
	return a.Index == b.Index && (a.Index != 0 || strings.EqualFold(a.Name, b.Name))
}

func among(a Adapter, list []Adapter) bool {
	for _, b := range list {
		if same(a, b) {
			return true
		}
	}
	return false
}

// names lists adapters for people.
func names(as []Adapter) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.Name
		if s[i] == "" {
			s[i] = "adapter " + strconv.Itoa(a.Index)
		}
	}
	return strings.Join(s, ", ")
}

// byName gives the adapters of an older record, which have an index number
// only, the number and the identifier of the adapter that has their name now.
// The name stays over a restart where the index number may not, so the
// reconnect then enables the adapter that was disabled and not another one
// that got its number. One whose name is gone is the disabled adapter with
// its number (it was renamed). One that is neither is not here now: it loses
// its number, which may be another adapter's.
func byName(targets, here, off []Adapter) []Adapter {
	out := append([]Adapter(nil), targets...)
	for n, t := range out {
		if cleanGUID(t.GUID) != "" || t.Name == "" {
			continue
		}
		out[n].Index = 0
		for _, h := range here {
			if strings.EqualFold(h.Name, t.Name) {
				out[n].Index, out[n].GUID = h.Index, h.GUID
				break
			}
		}
		if out[n].Index != 0 {
			continue
		}
		for _, o := range off {
			if o.Index == t.Index {
				out[n].Index, out[n].GUID = o.Index, o.GUID
				break
			}
		}
	}
	return out
}

// settle is how long an adapter is given to leave the "disabled" state before
// it is read again.
var settle = 2 * time.Second

// stillOff reads which of the adapters are disabled now, and which are not
// there at all. An adapter may take a moment to come back, so while one is
// not, they are read up to three times.
func stillOff(ctx context.Context, sys System, targets []Adapter) (left, gone []Adapter, err error) {
	for try := 1; ; try++ {
		off, err := sys.Off(ctx)
		if err != nil {
			return nil, nil, err
		}
		here, err := sys.Present(ctx)
		if err != nil {
			return nil, nil, err
		}
		left, gone = nil, nil
		for _, t := range targets {
			if among(t, off) {
				left = append(left, t)
			} else if !among(t, here) {
				gone = append(gone, t)
			}
		}
		if len(left)+len(gone) == 0 || try == 3 {
			return left, gone, nil
		}
		select {
		case <-ctx.Done():
			return left, gone, nil
		case <-time.After(settle):
		}
	}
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
		if old := before(opt.Env); !st.Active && len(st.Missing) == 0 && old.Active && len(old.Adapters) > 0 {
			// Cut off by a version that kept its record in the environment folder.
			st = old
		}
		var targets []Adapter
		if st.Active {
			targets = st.list()
		}
		for _, a := range st.Missing {
			if !among(a, targets) {
				targets = append(targets, a)
			}
		}
		if len(targets) == 0 {
			return fmt.Errorf("no isolation by whitehat is recorded (%s was looked at too); if adapters are disabled, enable them in Network Connections (ncpa.cpl)", opt.Env)
		}
		say("Reconnecting: enabling %s.", names(targets))
		if opt.DryRun {
			return nil
		}
		if off, err := opt.Sys.Off(ctx); err == nil {
			if here, err := opt.Sys.Present(ctx); err == nil {
				targets = byName(targets, here, off)
			}
		}
		enErr := opt.Sys.Enable(ctx, targets)
		// The record is cleared only when the adapters are seen to be back.
		// Until then it keeps naming them, so the undo can be run again.
		left, gone, readErr := stillOff(ctx, opt.Sys, targets)
		switch {
		case readErr != nil && enErr != nil:
			return fmt.Errorf("could not enable the adapters: %w. The record is kept, so the reconnect can be tried again. %s", enErr, manual)
		case readErr != nil:
			return fmt.Errorf("the adapters were told to switch on, but whether they did could not be read: %w. The record is kept, so the reconnect can be tried again. %s", readErr, manual)
		case len(left) > 0 && enErr != nil:
			return fmt.Errorf("could not enable every adapter: %w. Still switched off: %s. The record is kept, so the reconnect can be tried again. %s", enErr, names(left), manual)
		case len(left) > 0:
			return fmt.Errorf("not every adapter came back. Still switched off: %s. The record is kept, so the reconnect can be tried again. %s", names(left), manual)
		}
		if len(gone) == len(targets) {
			// None of them came back, so nothing here says "reconnected". But a
			// computer that is on by another adapter is not cut off, and calling
			// it so would refuse the next emergency stop.
			ups, err := opt.Sys.Up(ctx)
			if err != nil || len(ups) == 0 || !st.Active {
				return fmt.Errorf("nothing was switched on: not plugged in now: %s. Plug it in and reconnect again. The record is kept. %s", names(gone), manual)
			}
			say("Other adapters of this computer are switched on: %s.", names(ups))
		} else {
			if enErr != nil && len(gone) == 0 {
				say("The system reported a problem while enabling (%v), but none of the recorded adapters is disabled now.", enErr)
			}
			say("Done. This computer is back on the network.")
		}
		if st.Active {
			st.Active, st.Reconnect = false, opt.Now
		}
		if st.Missing = gone; len(gone) > 0 {
			say("Not plugged in now: %s. It may still be switched off when you plug it in again; then reconnect once more (the Reconnect button, or whitehat isolate -undo). %s", names(gone), manual)
		}
		return save(opt.Env, st)
	}
	ups, err := opt.Sys.Up(ctx)
	if err != nil {
		return err
	}
	var was []Adapter
	if st.Active {
		// The record says cut off. If any adapter is switched on, that is not
		// so: the cut failed half-way, somebody enabled an adapter by hand, or
		// another one was plugged in. Refusing then would leave the emergency
		// stop doing nothing exactly when it is pressed.
		was = st.list()
		if len(ups) == 0 {
			return fmt.Errorf("this computer was already isolated at %s; run: whitehat isolate -undo", st.At.UTC().Format("2006-01-02 15:04 UTC"))
		}
		say("The record says this computer was cut off at %s, but its network is on again. Cutting it off again.", st.At.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if len(ups) == 0 {
		return fmt.Errorf("no physical network adapter is switched on; there is nothing to disable")
	}
	cut := append([]Adapter(nil), ups...)
	sort.Slice(cut, func(i, j int) bool { return cut[i].Index < cut[j].Index })
	host, _ := os.Hostname()
	// What an out-of-date record still names stays in the new one: an
	// adapter of it that is still down must come back with the undo too.
	all := append([]Adapter(nil), cut...)
	for _, a := range was {
		if !among(a, cut) {
			all = append(all, a)
		}
	}
	var missing []Adapter
	for _, a := range st.Missing {
		if !among(a, all) {
			missing = append(missing, a)
		}
	}
	st = State{Active: true, At: opt.Now, Computer: host, ManualHint: manual, Missing: missing}
	st.set(all)
	say("Emergency stop: disabling %s.", names(cut))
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
		// The record must say what is so. Read what is switched on now.
		still, uerr := opt.Sys.Up(ctx)
		if uerr != nil {
			// Not known: the record stays, so that an undo can bring back
			// whatever did go down.
			return fmt.Errorf("could not disable the adapters: %w. What is switched off now could not be read either. Pull the network cable or switch Wi-Fi off by hand. The record is kept: whitehat isolate -undo switches on again whatever was switched off", err)
		}
		var on, down []Adapter
		for _, a := range cut {
			if among(a, still) {
				on = append(on, a)
			} else {
				down = append(down, a)
			}
		}
		if len(down) == 0 {
			// Nothing went down. If nothing was down before either, the
			// record must not say "isolated", or the page would show that
			// and the next press would be refused as "already isolated".
			if len(all) == len(cut) {
				st.Active = false
				save(opt.Env, st)
			}
			return fmt.Errorf("could not disable the adapters: %w. Pull the network cable or switch Wi-Fi off by hand", err)
		}
		// Some went down. The record stays as written, naming every adapter
		// of this press: enabling one that is on changes nothing, and one
		// that goes down a moment after this reading is then still brought
		// back by the undo.
		if len(on) == 0 {
			return fmt.Errorf("the system reported a problem while disabling (%w), but every adapter is switched off now: %s. To reconnect: whitehat isolate -undo", err, names(down))
		}
		return fmt.Errorf("could not disable every adapter: %w. Switched off: %s. Still on: %s. For those, pull the network cable or switch Wi-Fi off by hand. To switch on again what was switched off: whitehat isolate -undo", err, names(down), names(on))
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
