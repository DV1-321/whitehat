package report

import (
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
	"whitehat/internal/wording"
)

// aloneShown is how far back the overview lists what whitehat did alone.
const aloneShown = 30 * 24 * time.Hour

// aloneQuiet is how long after its last run the overview starts saying that
// whitehat has stopped looking.
const aloneQuiet = 26 * time.Hour

// dashAlone is what the overview says about whitehat acting alone (see
// internal/remediate, alone.go): on the computer the page runs on, from the
// environment folder, and on the charter's other hosts, from the record each
// of them sends along with its inventory. It is nil while no charter allows
// it and nothing was done alone in the last 30 days.
type dashAlone struct {
	On     bool     // the charter here says auto_actions: safe
	Away   bool     // and remote_fixes: alone: the same on the other hosts, over SSH
	Was    bool     // not allowed here now, but it changed something here
	May    []string // the protections it may switch back on, from the catalogue
	Last   string   // what the last run here found, in words
	Silent bool     // allowed here, but no run is recorded lately
	Quiet  bool     // the same, here or on another host
	Hosts  []dashAloneHost
	Acts   []dashAct
}

// dashAloneHost is another host's own record, as its newest inventory has it.
type dashAloneHost struct {
	Host, Last string
	Silent     bool
}

type dashAct struct {
	At, Host, Title, Detail string
	Failed, Again           bool
	Update                  bool   // an updater's run (Control.Repeats), not a protection switched on
	Remote                  bool   // made on another host, by the whitehat there
	Over                    bool   // made on another host from this one, over SSH
	Undo                    string // the command that reverses it, or ""
	ID                      string
	// Fix: the fix of a finding, not a protection switched back on. Keep
	// says, when there is no command to give, how it stays or comes undone.
	Fix  bool
	Keep string
	// UndoID names the fix for the page's Undo while it stands; Taken is the
	// day it was taken back (see markTaken).
	UndoID, Taken string
	target        string
	at            time.Time
}

func aloneView(env string, now time.Time) *dashAlone {
	v := &dashAlone{}
	var also []string
	c, cerr := charter.Load(filepath.Join(env, "CHARTER.md"))
	if cerr == nil {
		v.On = c.Rules.AutoActions == "safe"
		v.Away = c.Rules.RemoteAlone()
		also = c.Rules.AutoAlso
	}
	r, ran := remediate.LastRun(env)
	// The log of this folder is this computer's record. It also holds what
	// was done from here on another host (remote_fixes: alone); that host's
	// own record still comes from its inventory.
	local := ""
	if cerr == nil {
		local = fix.LocalHost(env, c, now)
	}
	if local == "" && ran {
		local = r.Host
	}
	here := map[string]bool{} // hosts whose record is in this folder
	add := func(a remediate.Act, remote bool) {
		d := dashAct{At: a.At.UTC().Format("2006-01-02 15:04 UTC"), Host: a.Host, Title: a.Control.Title, Detail: a.Detail,
			Failed: !a.Fixed, Again: a.Again, Update: a.Control.Repeats, ID: a.Control.ID, Remote: remote, target: a.Target, at: a.At}
		if a.Fixed && a.Control.Undo != "" {
			d.Undo = "whitehat remediate -env <this folder> -undo " + a.Control.ID
			if remote {
				d.Undo = "whitehat remediate -env <its folder> -undo " + a.Control.ID
			}
		}
		// A change made from here on another host is in this folder's log,
		// and the undo reads the log of the folder it is started in: there is
		// no command to give for that host.
		if d.Over = !remote && a.Host != "" && local != "" && a.Host != local; d.Over {
			d.Undo = ""
		}
		if d.Fix = a.Finding; d.Fix && a.Fixed && !remote {
			// "whitehat fix -undo" reads this folder's log and reaches another
			// host over SSH as the fix did, so it is the command either way.
			switch lasting := remediate.Lasting(a.Control.ID, a.Target); {
			case lasting != "" && !fix.IsNative(a.Control.ID):
				d.Keep = strings.ToUpper(lasting[:1]) + lasting[1:] + "."
			case a.Key != "":
				d.Undo = "whitehat fix -env <this folder> -undo -key " + a.Key
			default:
				d.Keep = "To put it back as it was: whitehat fix -env <this folder> -undo -key <its finding's key>."
			}
		}
		v.Acts = append(v.Acts, d)
	}
	for _, a := range remediate.Alone(env, now.Add(-aloneShown)) {
		if a.Host == "" || local == "" || a.Host == local {
			here[a.Host] = true
		}
		add(a, false)
	}
	v.Was = !v.On && len(v.Acts) > 0
	if ran {
		here[r.Host] = true
	}

	// The other hosts of the charter. What they say is their own word, read
	// from the inventory filed under their name.
	if cerr == nil {
		snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
		for _, h := range c.Hosts {
			s := snaps[h.Name]
			if here[h.Name] || s == nil || !s.Has(remediate.AloneTable) {
				continue
			}
			rem := remediate.FromRows(h.Name, s.Rows(remediate.AloneTable), now.Add(-aloneShown))
			if !rem.Allowed && len(rem.Acts) == 0 {
				continue
			}
			for _, a := range rem.Acts {
				add(a, true)
			}
			asOf := "As of its inventory of " + s.CollectedAt.UTC().Format("2006-01-02 15:04 UTC") + ": "
			d := dashAloneHost{Host: h.Name}
			switch {
			case !rem.Allowed:
				d.Last = asOf + "its charter no longer allows this, so whitehat changes nothing by itself there now."
			case !rem.HasRun:
				d.Silent, d.Last = true, asOf+"its charter allows this, but no run is recorded there. A scheduled task on that computer has to start it."
			default:
				d.Last = asOf + lastLook(rem.Run, false)
				if s.CollectedAt.Sub(rem.Run.At) > aloneQuiet {
					d.Silent = true
					d.Last += " That was more than a day before the inventory, so the scheduled task there may have stopped."
				}
			}
			v.Quiet = v.Quiet || d.Silent
			v.Hosts = append(v.Hosts, d)
		}
	}
	if !v.On && len(v.Acts) == 0 && len(v.Hosts) == 0 {
		return nil
	}
	sort.SliceStable(v.Acts, func(i, j int) bool { return v.Acts[i].at.After(v.Acts[j].at) })
	for _, c := range remediate.AloneControls(also) {
		v.May = append(v.May, c.Title)
	}
	if !v.On {
		return v
	}
	switch {
	case !ran:
		v.Silent, v.Last = true, wording.In("No run is recorded yet. The charter only allows this; a scheduled task has to start it. Press \"Start with this computer\" under This computer; Windows asks once.")
	default:
		v.Last = lastLook(r, true)
		if now.Sub(r.At) > aloneQuiet {
			v.Silent = true
			v.Last += " That is more than a day ago, so the scheduled task may have stopped."
		}
	}
	v.Quiet = v.Quiet || v.Silent
	return v
}

// lastLook says what one run found.
func lastLook(r remediate.Run, withHost bool) string {
	var parts []string
	for _, p := range []struct {
		n    int
		word string
	}{{r.Fixed, "put right"}, {r.Left, "left as you said you expect it"}, {r.Failed, "could not be checked or fixed"}} {
		if p.n > 0 {
			parts = append(parts, strconv.Itoa(p.n)+" "+p.word)
		}
	}
	found := "all were as they should be"
	if len(parts) > 0 {
		found = strings.Join(parts, ", ")
	}
	s := "Last look: " + r.At.UTC().Format("2006-01-02 15:04 UTC")
	if withHost {
		s += " on " + r.Host
	} else {
		s = "last look " + r.At.UTC().Format("2006-01-02 15:04 UTC")
	}
	return s + ", " + strconv.Itoa(r.Checked) + " checked; " + found + "."
}
