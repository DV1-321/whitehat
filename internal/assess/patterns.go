package assess

import (
	"fmt"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/feeds"
	"whitehat/internal/hunt"
)

// patterns looks back over every retained snapshot and live-watch alert of a
// host (internal/hunt) and raises one finding when different small signs fall
// within a week. The changes check judges the newest snapshot against the one
// before it; this one catches what is spread too thinly for that.
func (r *run) patterns() {
	if r.in.History == nil {
		return // the caller did not ask for a look-back
	}
	// Alerts come from a file on disk, which is untrusted like any host data.
	alerts := make([]hunt.Alert, 0, len(r.in.Alerts))
	for _, a := range r.in.Alerts {
		c := hunt.Alert{At: a.At, Host: feeds.Clean(a.Host), Level: a.Level}
		for _, sg := range a.Signs {
			c.Signs = append(c.Signs, hunt.Sign{Key: feeds.Clean(sg.Key), What: feeds.Clean(sg.What), Detail: feeds.Clean(sg.Detail)})
		}
		alerts = append(alerts, c)
	}
	reports := hunt.Analyze(r.in.History, alerts, hunt.Options{Now: r.in.Now, Temp: runsFromTemp, Scanner: KnownScanner})
	for _, h := range r.in.Charter.Hosts {
		rep := reports[h.Name]
		if rep == nil || rep.Snapshots+len(rep.Signals) == 0 {
			continue
		}
		span := fmt.Sprintf("%s from %s to %s", plural(rep.Snapshots, "snapshot", "snapshots"), rep.First.Format("2006-01-02"), rep.Last.Format("2006-01-02"))
		switch p := rep.Pattern; {
		case rep.Snapshots < 2 && len(rep.Signals) == 0:
			r.check(h.Name, "slow-pattern", "skip", "one snapshot kept; a look-back needs at least two")
		case p != nil && rep.Current:
			r.patternFinding(h, rep)
			r.check(h.Name, "slow-pattern", "fail", fmt.Sprintf("%s: %d different small signs within %d days", span, len(p.Kinds), int(hunt.Window/(24*time.Hour))))
		default:
			r.check(h.Name, "slow-pattern", "pass", fmt.Sprintf("%s, %s; no week in which different signs add up", span, plural(len(rep.Signals), "small sign", "small signs")))
		}
	}
}

func (r *run) patternFinding(h charter.Host, rep *hunt.HostReport) {
	p := rep.Pattern
	sev := "medium"
	if p.Strong() {
		sev = "high"
	}
	var lines, ev, substance []string
	watch := false
	for _, sg := range p.Signals {
		lines = append(lines, sg.Line())
		// What the pattern is made of, one line per thing: an answer then
		// covers the pattern while nothing new joins it, however the week
		// moves on.
		for _, it := range sg.Items {
			substance = append(substance, sg.Kind+": "+it)
		}
		if s := sg.Source; s != nil {
			ev = append(ev, r.evidence(Evidence{
				ID: "hist:" + s.Host + ":" + s.CollectedAt.Format("20060102T150405Z"), Kind: "snapshot",
				Summary: fmt.Sprintf("snapshot of %s collected %s", s.Host, s.CollectedAt.Format("2006-01-02 15:04 UTC")),
				Source:  s.File, Retrieved: s.CollectedAt.Format(time.RFC3339), SHA256: s.SHA256,
			}))
		} else {
			watch = true
		}
	}
	if watch {
		ev = append(ev, r.ruleEv("watch-alerts:"+h.Name, "warnings the live watch recorded on "+h.Name, "watch-alerts.jsonl"))
	}
	days := int(hunt.Window / (24 * time.Hour))
	ev = append(ev, r.ruleEv("slow-pattern", fmt.Sprintf("within any %d days each kind of small sign counts once at a fixed weight; two or more kinds adding up to %d are reported, %d or more one step higher", days, hunt.Threshold, hunt.Strong), "whitehat"))
	const day = "2006-01-02"
	when := "between " + p.From.Format(day) + " and " + p.To.Format(day)
	if p.From.Format(day) == p.To.Format(day) {
		when = "on " + p.To.Format(day)
	}
	r.add(Finding{
		Key: "pattern/" + h.Name + "/slow", Host: h.Name, Category: "pattern", Skill: "incident-response",
		Severity: bump(sev, h.Criticality, "high"),
		Title:    fmt.Sprintf("%s shows %d different small signs within %d days", h.Name, len(p.Kinds), days),
		Detail: fmt.Sprintf("None of these is alarming alone, and each could be something you did. Together, seen %s, they match how an intruder who moves slowly settles in: one small step at a time. The signs, oldest first (score %d; %d or more is reported):\n- %s",
			when, p.Score, hunt.Threshold, strings.Join(lines, "\n- ")),
		Recommendation: "Go through the list. If every item is something you did (installed a program, added an account, changed a setting), there is nothing to do: this finding goes away " +
			fmt.Sprintf("%d days after the newest sign. ", int(hunt.Recent/(24*time.Hour))) +
			"If any item is not yours, treat " + h.Name + " as possibly compromised: collect a fresh inventory now, check that account's or program's activity, and consider the emergency stop while you look.",
		Evidence:  ev,
		Facts:     map[string]string{"score": fmt.Sprint(p.Score), "from": p.From.Format("2006-01-02"), "to": p.To.Format("2006-01-02"), "kinds": strings.Join(p.Kinds, ", ")},
		Substance: sortedUniq(substance),
	})
}
