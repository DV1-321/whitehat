package report

import (
	"fmt"
	"path/filepath"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/fix"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
)

// asOfAfter is how old a host's newest inventory may be before the overview
// says so next to that host's findings. The charter's max_snapshot_age_days
// is about when an inventory is too old to rely on; this is about a person
// who fixed something yesterday and sees it listed as if it were read today.
const asOfAfter = 24 * time.Hour

// asOf is what the overview says about one host that was last read a while
// ago: Ago for a finding's one line ("4 days ago"), Text for its card.
type asOf struct{ Ago, Text, Again string }

// hostsAsOf returns that note for every charter host whose newest inventory
// is older than asOfAfter, by the name the page shows. A finding is how the
// host stood when it was read; whitehat cannot know what was fixed since.
func hostsAsOf(env string, now time.Time) map[string]asOf {
	out := map[string]asOf{}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return out
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	local := fix.LocalHost(env, c, now)
	dir, _ := filepath.Abs(env)
	for _, h := range c.Hosts {
		s := snaps[h.Name]
		if s == nil || now.Sub(s.CollectedAt) < asOfAfter {
			continue
		}
		ago := plural(int(now.Sub(s.CollectedAt).Hours()/24), "day", "days") + " ago"
		how, again := "Collect from "+h.Name+" as you usually do and assess again.", ""
		switch {
		case h.Name == local && h.Collector == "osquery":
			how, again = "To read it again now, from an elevated prompt: whitehat recheck -env "+dir, "recheck"
		case h.Collector == "osquery" && h.OS == "windows" && remediate.ValidDest(h.SSH):
			how, again = "To read it again now, over your SSH access to it: whitehat recheck -env "+dir+" -host "+h.Name, "reread/"+h.Name
		}
		out[hostLabel(h.Name)] = asOf{Ago: ago, Again: again, Text: fmt.Sprintf("whitehat last read %s on %s, %s. The findings here are how it stood then; what was fixed or updated on %s since is not known here yet. %s",
			h.Name, s.CollectedAt.UTC().Format("2006-01-02 15:04 UTC"), ago, h.Name, how)}
	}
	return out
}

// markAsOf puts the note on the hosts and the findings of the view.
func (v *dashView) markAsOf(notes map[string]asOf) {
	if len(notes) == 0 {
		return
	}
	for i := range v.First {
		v.First[i].ReadAgo, v.First[i].AsOf = notes[v.First[i].Host].Ago, notes[v.First[i].Host].Text
	}
	for i := range v.Hosts {
		v.Hosts[i].AsOf, v.Hosts[i].Again = notes[v.Hosts[i].Name].Text, notes[v.Hosts[i].Name].Again
	}
}
