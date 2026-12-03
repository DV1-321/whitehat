package report

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/remediate"
)

// aloneShown is how far back the overview lists what whitehat did alone.
const aloneShown = 30 * 24 * time.Hour

// aloneQuiet is how long after its last run the overview starts saying that
// whitehat has stopped looking.
const aloneQuiet = 26 * time.Hour

// dashAlone is what the overview says about whitehat acting alone (see
// internal/remediate, alone.go). It is nil while the charter does not allow
// it and nothing was done alone in the last 30 days.
type dashAlone struct {
	On     bool     // the charter says auto_actions: safe
	May    []string // the protections it may switch back on, from the catalogue
	Last   string   // what the last run found, in words
	Silent bool     // allowed, but no run is recorded lately
	Acts   []dashAct
}

type dashAct struct {
	At, Host, Title, Detail string
	Failed, Again           bool
	Undo                    string // the command that reverses it, or ""
	ID                      string
}

func aloneView(env string, now time.Time) *dashAlone {
	v := &dashAlone{}
	if c, err := charter.Load(filepath.Join(env, "CHARTER.md")); err == nil {
		v.On = c.Rules.AutoActions == "safe"
	}
	for _, a := range remediate.Alone(env, now.Add(-aloneShown)) {
		d := dashAct{At: a.At.UTC().Format("2006-01-02 15:04 UTC"), Host: a.Host, Title: a.Control.Title, Detail: a.Detail,
			Failed: !a.Fixed, Again: a.Again, ID: a.Control.ID}
		if a.Fixed && a.Control.Undo != "" {
			d.Undo = "whitehat remediate -env <this folder> -undo " + a.Control.ID
		}
		v.Acts = append(v.Acts, d)
	}
	if !v.On && len(v.Acts) == 0 {
		return nil
	}
	for _, c := range remediate.SafeControls() {
		v.May = append(v.May, c.Title)
	}
	if !v.On {
		return v
	}
	r, ok := remediate.LastRun(env)
	switch {
	case !ok:
		v.Silent, v.Last = true, "No run is recorded yet. The charter only allows this; a scheduled task has to start it (scripts\\Schedule-Reports.ps1 -AutoRemediate, from an elevated PowerShell)."
	default:
		var parts []string
		for _, p := range []struct {
			n    int
			word string
		}{{r.Fixed, "switched back on"}, {r.Left, "left as you said you expect it"}, {r.Failed, "could not be checked or fixed"}} {
			if p.n > 0 {
				parts = append(parts, countOf(p.n, "protection")+" "+p.word)
			}
		}
		found := "all were as they should be"
		if len(parts) > 0 {
			found = strings.Join(parts, ", ")
		}
		v.Last = "Last look: " + r.At.UTC().Format("2006-01-02 15:04 UTC") + " on " + r.Host + ", " + countOf(r.Checked, "protection") + " checked; " + found + "."
		if now.Sub(r.At) > aloneQuiet {
			v.Silent = true
			v.Last += " That is more than a day ago, so the scheduled task may have stopped."
		}
	}
	return v
}

func countOf(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}
