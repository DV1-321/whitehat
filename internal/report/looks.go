package report

import (
	"path/filepath"
	"strconv"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/snapshot"
)

// lookRows returns what the newest inventory of a host says to a closer look.
// Host data is untrusted: control characters are replaced before it is kept.
func lookRows(snaps map[string]*snapshot.Snapshot, host, look string) (time.Time, []map[string]string, bool) {
	sn, table := snaps[host], "look_"+look
	if sn == nil || !sn.Has(table) {
		return time.Time{}, nil, false
	}
	var rows []map[string]string
	for _, row := range sn.Rows(table) {
		clean := map[string]string{}
		for k, v := range row {
			clean[feeds.Clean(k)] = feeds.Clean(v)
		}
		rows = append(rows, clean)
	}
	return sn.CollectedAt, rows, true
}

// SyncLooks is the round's part in closer looks (internal/agent, looks.go):
// it writes down the looks the newest assessment would like and one for a
// host whose live watch had gaps, and keeps the answers that inventories
// brought. It writes one file in the environment folder and reaches nobody.
func SyncLooks(env string, now time.Time) (asked, answered int, err error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return 0, 0, err
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	can := func(host, look string) bool {
		h, ok := c.Host(host)
		if !ok || h.Collector != "osquery" || snaps[host] == nil {
			return false
		}
		_, ok = collect.LookFor(look, snaps[host].Platform)
		return ok
	}
	var want []agent.Want
	if runs, _ := loadRuns(env, now); len(runs) > 0 {
		for _, a := range runs[len(runs)-1].Asks {
			if can(a.Host, a.Look) {
				why := []rune(feeds.Clean(a.Why))
				if len(why) > 300 {
					why = why[:300]
				}
				want = append(want, agent.Want{Host: a.Host, Look: a.Look, Why: string(why)})
			}
		}
	}
	names := map[string]bool{}
	for _, h := range c.Hosts {
		names[h.Name] = true
	}
	// A stretch a round already explained from Windows' own log needs no look.
	host, gaps := watchGaps(env, names, now)
	agent.FillCauses(env, gaps)
	open := gaps[:0:0]
	for _, g := range gaps {
		if g.Cause == "" {
			open = append(open, g)
		}
	}
	if gaps = open; len(gaps) > 0 && can(host, "power") {
		want = append(want, agent.Want{Host: host, Look: "power", Why: "its live watch ran no check " + plural(len(gaps), "time", "times") + " in a day, and its own log says whether it slept"})
	}
	return agent.SyncLooks(env, want, func(host, look string) (time.Time, []map[string]string, bool) { return lookRows(snaps, host, look) }, now)
}

// KeptLooks are the answers to closer looks that the round kept, for the
// assessment.
func KeptLooks(env string) []assess.Look {
	var out []assess.Look
	for _, a := range agent.AskedLooks(env) {
		if !a.Answered.IsZero() {
			out = append(out, assess.Look{Host: a.Host, Name: a.Look, At: a.Answered, Rows: a.Rows})
		}
	}
	return out
}

// lookState fills the round's view of closer looks: the ones still waiting,
// and what the answer to "power" says about the host whose watch had gaps.
func lookState(s *agent.State, env string, hosts map[string]bool, snaps map[string]*snapshot.Snapshot) {
	slept := func(at time.Time, rows []map[string]string) {
		if at.Before(s.SleptAt) {
			return
		}
		s.SleptAt, s.Slept = at, 0
		for _, row := range rows {
			if id := row["eventid"]; id == "42" || id == "506" {
				n, _ := strconv.Atoi(row["n"])
				s.Slept += n
			}
		}
	}
	for _, a := range agent.AskedLooks(env) {
		switch {
		case !hosts[a.Host]:
		case a.Answered.IsZero():
			s.Looks = append(s.Looks, a)
		case a.Look == "power" && a.Host == s.WatchGapHost:
			slept(a.Answered, a.Rows)
		}
	}
	if at, rows, ok := lookRows(snaps, s.WatchGapHost, "power"); ok {
		slept(at, rows)
	}
}

// SyncHabits is the round's memory of what happens regularly between the
// hosts (internal/agent, habits.go): it compares what the newest assessment
// measured with what earlier rounds noted, and returns how many changes are
// new. It writes one file in the environment folder.
func SyncHabits(env string, now time.Time) (int, error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return 0, err
	}
	runs, _ := loadRuns(env, now)
	if len(runs) == 0 {
		return 0, nil
	}
	last := runs[len(runs)-1]
	var seen []agent.Measured
	var read []string
	for _, h := range last.HabitHosts {
		if _, ok := c.Host(h); ok {
			read = append(read, h)
		}
	}
	for _, h := range last.Habits {
		if _, ok := c.Host(h.Host); ok {
			seen = append(seen, agent.Measured{Key: feeds.Clean(h.Key), Host: h.Host, About: feeds.Clean(h.About), PerHour: h.PerHour, Last: h.Last, At: h.At})
		}
	}
	return agent.SyncHabits(env, seen, read, last.At, now)
}
