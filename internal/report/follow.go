package report

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
)

// Following a fix through.
//
// A fix checks itself when it is made: the same command that found the
// problem looks again. That is the fixing computer's own word, a minute
// later. Whether the fix held is a different question, and the next inventory
// of the host answers it: the assessment of that inventory either still has a
// finding that names the fix, or it does not.
//
// Nothing here acts. A fix that did not hold is said, and the finding it
// belongs to is open again by itself; whether to fix it again is the owner's
// decision (or, for the protections on the safe list, the next run alone).

// followShown is how far back fixes are followed.
const followShown = 30 * 24 * time.Hour

// Followup is where one fix stands.
type Followup struct {
	Host, Kind, Target, Title string
	FixedAt                   time.Time
	Alone                     bool
	// State is "waiting" (no inventory of the host, or no assessment of it,
	// since the fix), "held" (assessed since, and no finding names the fix),
	// "ran" (assessed since, and the only findings that name the fix are ones
	// an update covers in part, which stay for what it could not change) or
	// "back" (assessed since, and a finding that names the fix is open).
	State string
	Text  string // the state in words
	Key   string // the open finding, when the state is "back"
}

// collectedAt is when each host's newest inventory was collected, by the time
// in its file name. A file dated later than now is not counted: the assessor
// refuses it too, and it would make every fix look confirmed.
//
// A file named <host>.json, with no time in its name, counts by when it was
// last written. Without that, a fix made before such an inventory would stay
// "fixed" for good, whatever the inventory found. The time a file was written
// is never earlier than its collection, so the error is on the safe side: a
// fix can look older than it is and the finding is shown as open.
func collectedAt(env string) map[string]time.Time {
	collected := map[string]time.Time{}
	latest := time.Now().UTC().Add(10 * time.Minute)
	files, _ := filepath.Glob(filepath.Join(env, "inventory", "*.json"))
	for _, f := range files {
		m := inventoryStamp.FindStringSubmatch(filepath.Base(f))
		if m == nil {
			host := strings.TrimSuffix(filepath.Base(f), ".json")
			if st, err := os.Stat(f); err == nil && st.ModTime().After(collected[host]) && st.ModTime().Before(latest) {
				collected[host] = st.ModTime().UTC()
			}
			continue
		}
		host := strings.TrimSuffix(filepath.Base(f), m[0])
		if t, err := time.Parse("20060102T150405Z", m[1]); err == nil && t.After(collected[host]) && t.Before(latest) {
			collected[host] = t
		}
	}
	// A file whose name does not begin with the host's name still counts for
	// the host named inside it, as it does for the assessor. Without this a fix
	// made before such an inventory would stay "fixed" whatever it found.
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), time.Now().UTC())
	for host, s := range snaps {
		if s != nil && s.CollectedAt.After(collected[host]) && s.CollectedAt.Before(latest) {
			collected[host] = s.CollectedAt.UTC()
		}
	}
	return collected
}

// unread reports whether the newest assessment refused the host's inventory.
func unread(fs []assess.Finding, host string) bool {
	for _, f := range fs {
		if f.Key == "coverage/"+host+"/wrong-platform" {
			return true
		}
	}
	return false
}

// Unconfirmed returns, for each host with a fix that no inventory has
// confirmed yet, when the newest such fix was made. whitehat reads such a
// host again by itself where the charter lets it, so that a fix is confirmed,
// or said not to have held, within the hour and not at the next collection.
func Unconfirmed(env, local string, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, f := range Followups(env, local, now) {
		if f.State == "waiting" && f.FixedAt.After(out[f.Host]) {
			out[f.Host] = f.FixedAt
		}
	}
	return out
}

// Followups says, for every fix of the last 30 days that still stands in the
// log, whether a later inventory has confirmed it. local is the charter host
// this environment folder's own log speaks for when an entry names none.
func Followups(env, local string, now time.Time) []Followup {
	made := remediate.Fixes(env, now.Add(-followShown))
	if len(made) == 0 {
		return nil
	}
	runs, _ := loadRuns(env, now)
	collected := collectedAt(env)
	const stamp = "2006-01-02 15:04 UTC"
	var out []Followup
	for _, m := range made {
		host := m.Host
		if host == "" {
			host = local
		}
		if host == "" {
			continue // the log does not say which host, and this computer is not one of the charter's
		}
		f := Followup{Host: host, Kind: m.Kind, Target: m.Target, Title: m.Title, FixedAt: m.At, Alone: m.Alone, State: "waiting"}
		inv := collected[host]
		switch {
		case !inv.After(m.At):
			f.Text = "No inventory of " + host + " has been collected since the fix, so it is confirmed only by the fix's own check. Collect from " + host + " to confirm it."
		case len(runs) > 0 && unread(runs[len(runs)-1].Findings, host):
			f.Text = "The newest inventory of " + host + " could not be assessed (see the finding about it), so it says nothing about this fix yet."
		case len(runs) == 0 || !runs[len(runs)-1].At.After(inv):
			f.Text = "An inventory of " + host + " was collected on " + inv.UTC().Format(stamp) + ", after the fix. The next assessment will say whether the fix held."
		default:
			f.State = "held"
			f.Text = "Held: the inventory of " + host + " collected on " + inv.UTC().Format(stamp) + " no longer shows the problem."
			var rest []string // findings an update covers only in part, still there
			for _, fd := range runs[len(runs)-1].Findings {
				if fd.Host != host {
					continue
				}
				for _, fx := range fd.Fixes {
					if fx.Kind == m.Kind && fx.Target == m.Target && (remediate.Ongoing(fx.Kind, fx.Target, fd.FixesPartial) || contactBefore(fd, fx, m.At)) {
						// An update offered for part of a finding (winget, for
						// the programs it names): the finding stays for what
						// updates cannot change yet. And the finding about an
						// attacker's address stays for the program that talked
						// to it, 30 days after the last contact. That says
						// nothing against the fix, and nothing for it either.
						rest = append(rest, "\""+fd.Title+"\"")
						continue
					}
					if fx.Kind == m.Kind && fx.Target == m.Target {
						// The finding offers this very fix again: the same
						// item is back, not something else beside it.
						f.State, f.Key = "back", fd.Key
						f.Text = "Did not hold: the inventory of " + host + " collected on " + inv.UTC().Format(stamp) + ", after the fix, shows the same item again, in the finding \"" + fd.Title + "\". Something undid the fix."
						if m.Kind == "startup-disable" || m.Kind == "task-disable" {
							f.Text += " A program often turns its own startup entry or task back on when it starts or updates; removing that program keeps it off."
						}
					}
				}
			}
			if f.State == "held" && len(rest) > 0 {
				f.State = "ran"
				f.Text = "Ran: the inventory of " + host + " collected on " + inv.UTC().Format(stamp) + ", after the fix, was assessed. The fix covers only part of " +
					map[bool]string{true: "the finding ", false: "the findings "}[len(rest) == 1] + strings.Join(rest, " and ") + ", which " +
					map[bool]string{true: "stays", false: "stay"}[len(rest) == 1] + " for what it could not change; " +
					map[bool]string{true: "that finding says", false: "those findings say"}[len(rest) == 1] + " what is left."
			}
		}
		out = append(out, f)
	}
	return out
}

// contactBefore reports whether the finding is about an address this host was
// last in touch with before at, when whitehat blocked it: the block holds.
func contactBefore(f assess.Finding, fx assess.Fix, at time.Time) bool {
	if fx.Kind != remediate.BlockKind {
		return false
	}
	last, err := time.Parse(time.RFC3339, f.Facts["last"])
	return err == nil && !last.After(at)
}

// dashFollow is one followed fix, as the page shows it.
type dashFollow struct {
	Followup
	At, Class, Word string
}

func followView(fs []Followup) []dashFollow {
	var out []dashFollow
	for _, f := range fs {
		d := dashFollow{Followup: f, At: f.FixedAt.UTC().Format("2006-01-02 15:04 UTC")}
		switch f.State {
		case "held":
			d.Class, d.Word = "good", "held"
		case "ran":
			d.Class, d.Word = "note", "ran, part left"
		case "back":
			d.Class, d.Word = "bad", "did not hold"
		default:
			d.Class, d.Word = "note", "not confirmed yet"
		}
		out = append(out, d)
	}
	return out
}
