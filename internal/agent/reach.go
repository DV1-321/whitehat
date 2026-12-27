package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/remediate"
	"whitehat/internal/safefile"
)

// What whitehat does away from the computer it runs on, and to its own tasks.
//
// For a long time a round reached no host. Three things it now may do, each
// only where the owner's charter says so or where it is whitehat's own:
//   - read another Windows host of the charter again, when its inventory is
//     more than a day old (charter: scheduled_collection: hosts). The whitehat
//     installed there does the reading, and it changes nothing;
//   - put right on another Windows host what it may put right alone on its own
//     computer (charter: remote_fixes: alone, with auto_actions: safe): the
//     same compiled-in list, the same log, never the updaters of the person's
//     own folder there;
//   - start one of whitehat's own scheduled tasks on this computer when it has
//     stopped: a task the owner registered, whose whole command is whitehat's
//     own, and which is not disabled.
//
// The first two go over the SSH access of the person whose task runs the
// round: whitehat holds no credential, never asks for a password, and reaches
// exactly the hosts that person reaches without typing one. No model, finding
// or feed starts any of the three.

const (
	// ReadAfter is how old a host's inventory may be before a round reads the
	// host again by itself.
	ReadAfter = Day
	// ReachRetry is how long a round waits after a read that failed, or after
	// it started one of its own tasks, before it tries the same again.
	ReachRetry = 6 * time.Hour
	// AwayEvery is how often the protections of another host are looked at.
	AwayEvery = 50 * time.Minute
	// LeadEvery is how often a host that may run a newer release first is
	// read while this whitehat waits to follow it: about once an hour, so
	// that following takes hours, not days.
	LeadEvery = 50 * time.Minute

	reachFile  = "reach.json"
	reviveFile = "revived.json"
)

// Reached is what whitehat last tried on one other host by itself.
type Reached struct {
	ReadTried time.Time `json:"read_tried,omitzero"`
	// ReadFailed is since when reading has failed; zero when the last one
	// worked or none was tried.
	ReadFailed time.Time `json:"read_failed,omitzero"`
	// ReadAs is the version of this whitehat when it last tried to read.
	ReadAs string `json:"read_as,omitempty"`
	// FixTried is when the protections there were last looked at, and
	// UpdatesTried the updaters.
	FixTried     time.Time `json:"fix_tried,omitzero"`
	UpdatesTried time.Time `json:"updates_tried,omitzero"`
	// FixWhy is why nothing could be looked at there: "" (it could),
	// "unreachable" or "no-admin".
	FixWhy string `json:"fix_why,omitempty"`
	// Taken is what the whitehat there last named as taken back on it. The
	// page explains with it why a finding there is left alone; before whitehat
	// makes a fix there by itself it asks again (remediate.RemoteTaken).
	Taken []remediate.Taken `json:"taken,omitempty"`
}

// LoadReach returns the note of what was tried on each other host.
func LoadReach(env string) map[string]Reached {
	out := map[string]Reached{}
	p := filepath.Join(env, Dir, reachFile)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return out
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &out) != nil {
		return map[string]Reached{}
	}
	return out
}

// NoteReach changes the note about one host.
func NoteReach(env, host string, change func(*Reached)) error {
	all := LoadReach(env)
	r := all[host]
	change(&r)
	all[host] = r
	return writeNote(env, reachFile, all)
}

// Revived returns when a round last started each of whitehat's own tasks.
func Revived(env string) map[string]time.Time {
	out := map[string]time.Time{}
	b, err := os.ReadFile(filepath.Join(env, Dir, reviveFile))
	if err != nil || len(b) > 1<<20 || json.Unmarshal(b, &out) != nil {
		return map[string]time.Time{}
	}
	return out
}

// NoteRevived writes down that a round started that task now.
func NoteRevived(env, task string, now time.Time) error {
	all := Revived(env)
	all[task] = now.UTC()
	return writeNote(env, reviveFile, all)
}

func writeNote(env, name string, v any) error {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return safefile.Write(filepath.Join(dir, name), append(b, '\n'), 0o640)
}

// ReadDue says whether a round should read that host again by itself, and
// why.
func ReadDue(h Host, now time.Time) (bool, string) {
	if !h.Reads || h.Local {
		return false, ""
	}
	if t := h.Reach.ReadTried; !h.Reach.ReadFailed.IsZero() && !t.IsZero() && now.Sub(t) < ReachRetry {
		return false, ""
	}
	switch {
	case h.Collected.IsZero():
		return true, "no inventory of " + h.Name + " has been collected yet"
	case !h.Unconfirmed.IsZero() && (h.Reach.ReadTried.Before(h.Unconfirmed) || now.Sub(h.Reach.ReadTried) >= ReachRetry):
		// A fix is confirmed by reading the host again, not by the fix's own
		// word: once after the fix, and every six hours while it stays open.
		return true, "a fix made on " + h.Name + " at " + h.Unconfirmed.UTC().Format("2006-01-02 15:04 UTC") + " is not confirmed by an inventory yet"
	case h.Behind:
		// Once for each version of this whitehat: if the one installed there
		// is still the older one, reading again changes nothing.
		return true, "the inventory of " + h.Name + " was made by whitehat " + h.ReadBy + ", before this version; a newer one there brings new checks"
	case h.Lead && now.Sub(h.Collected) >= LeadEvery:
		return true, "whitehat here installs its newer release once another computer has run it for two hours (self_update: follow), and the inventory of " + h.Name + " is from " + h.Collected.UTC().Format("2006-01-02 15:04 UTC")
	case now.Sub(h.Collected) > ReadAfter:
		return true, "the inventory of " + h.Name + " is from " + h.Collected.UTC().Format("2006-01-02 15:04 UTC") + ", more than a day ago"
	}
	return false, ""
}

// AwayDue says whether the protections (updates: the updaters) of that host
// are due to be looked at from here.
func AwayDue(h Host, updates bool, now time.Time) bool {
	if !h.Fixes || h.Local {
		return false
	}
	t, every := h.Reach.FixTried, AwayEvery
	if updates {
		t = h.Reach.UpdatesTried
	}
	if h.Reach.FixWhy != "" {
		every = ReachRetry // it could not be reached, or not with the rights
	}
	return t.IsZero() || now.Sub(t) >= every
}

// ReviveDue says whether a round may start that task again: not within
// ReachRetry of the last time it did.
func ReviveDue(env, task string, now time.Time) bool {
	t := Revived(env)[task]
	return t.IsZero() || now.Sub(t) >= ReachRetry
}
