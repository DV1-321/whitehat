package assess

import (
	"fmt"
	"sort"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/drift"
	"whitehat/internal/snapshot"
)

// androidChanges compares a phone's newest snapshot with the one before it.
// Every difference is recorded. Two kinds are raised as findings, because they
// are how a phone is taken over without its owner seeing anything: an app that
// arrived from outside the stores, and an app that gained one of the rights
// spying apps ask for. Like every change finding, they last until the next
// snapshot, which becomes the new baseline.
func (r *run) androidChanges(h charter.Host, s *snapshot.Snapshot) {
	if r.in.Previous == nil {
		return // the caller did not ask for a comparison
	}
	p := r.in.Previous[h.Name]
	if p == nil || p.Platform != "android" {
		r.check(h.Name, "changes", "skip", "first snapshot of this phone; nothing to compare it with yet")
		return
	}
	list, notCompared := drift.Compare(p, s)
	hc := &HostChanges{Host: h.Name, From: p.CollectedAt, To: s.CollectedAt, FromFile: p.File, FromSHA256: p.SHA256, Changes: list, NotCompared: notCompared}
	if r.res.Changes == nil {
		r.res.Changes = map[string]*HostChanges{}
	}
	r.res.Changes[h.Name] = hc
	since := p.CollectedAt.Format("2006-01-02 15:04 UTC")
	note := fmt.Sprintf("%s since %s", plural(len(list), "change", "changes"), since)
	both := func(tables ...string) bool {
		for _, t := range tables {
			if !p.Has(t) || !s.Has(t) {
				return false
			}
		}
		return true
	}
	if !both("packages", "system_packages") {
		r.check(h.Name, "changes", "skip", note+"; the list of apps is missing in one of the two snapshots, so new apps and new rights were not looked for")
		return
	}
	was, now := androidInstalled(p), androidInstalled(s)
	facts := map[string]string{"since": p.CollectedAt.Format("2006-01-02")}

	// New apps. One from a store is the ordinary case and is only counted.
	var outside []string
	store := 0
	for pkg := range now {
		if _, had := was[pkg]; had {
			continue
		}
		if androidFromStore(now, pkg) {
			store++
		} else {
			outside = append(outside, pkg+" ("+androidOrigin(now, pkg)+")")
		}
	}
	sort.Strings(outside)
	if len(outside) > 0 {
		r.add(Finding{
			Key: "change/" + h.Name + "/apps", Host: h.Name, Category: "change", Skill: "incident-response", Severity: bump("medium", h.Criticality, "high"),
			Title:  fmt.Sprintf("%s arrived on %s from outside the app stores since the previous snapshot", plural(len(outside), "app", "apps"), h.Name),
			Detail: "These apps are installed now and were not in the snapshot of " + since + ". None came from a store, so nobody checked them:\n- " + strings.Join(outside, "\n- "),
			Recommendation: "If you installed them yourself, there is nothing to do: the next snapshot becomes the new baseline and this finding goes away. If you did not, remove them (Settings > Apps), " +
				"and think about who has had the phone unlocked in their hands.",
			Evidence: []string{r.snapEv(s, "packages"), r.prevEv(p, "packages")},
			Facts:    facts,
		})
		hc.Review = append(hc.Review, "new app from outside the stores")
	}

	// New rights. Compared only where both snapshots could read the list a
	// right comes from, so a list that was unreadable last time does not make
	// every right look new.
	if both("settings", "device_admins") {
		withInstall := both("install_sources")
		before, after := androidRights(p, was, withInstall), androidRights(s, now, withInstall)
		var lines []string
		sev := "medium"
		var pkgs []string
		for pkg := range after {
			pkgs = append(pkgs, pkg)
		}
		sort.Strings(pkgs)
		for _, pkg := range pkgs {
			var gained []string
			for _, right := range after[pkg] {
				had := false
				for _, x := range before[pkg] {
					had = had || x == right
				}
				// A store app that starts reading notifications is common
				// (a watch, a car); it is in the list of changes and not here.
				if !had && !(right == rNotify && androidFromStore(now, pkg)) {
					gained = append(gained, right)
				}
			}
			if len(gained) == 0 {
				continue
			}
			if !androidFromStore(now, pkg) {
				sev = "high"
			}
			line := pkg + " (" + androidOrigin(now, pkg)
			if _, had := was[pkg]; !had {
				line += "; new on the phone"
			}
			lines = append(lines, line+"): "+strings.Join(gained, "; "))
		}
		if len(lines) > 0 {
			ev := []string{r.snapEv(s, "settings"), r.prevEv(p, "settings"), r.snapEv(s, "device_admins"), r.prevEv(p, "device_admins")}
			if withInstall {
				ev = append(ev, r.snapEv(s, "install_sources"), r.prevEv(p, "install_sources"))
			}
			r.add(Finding{
				Key: "change/" + h.Name + "/app-rights", Host: h.Name, Category: "change", Skill: "incident-response", Severity: bump(sev, h.Criticality, "critical"),
				Title:  fmt.Sprintf("%s on %s gained special rights since the previous snapshot", plural(len(lines), "app", "apps"), h.Name),
				Detail: "These installed apps hold a right now that they did not hold in the snapshot of " + since + ". Android asks the person holding the phone before it gives such a right, so someone tapped Allow:\n- " + strings.Join(lines, "\n- "),
				Recommendation: "If you gave these rights yourself, there is nothing to do: the next snapshot becomes the new baseline and this finding goes away. If you did not, take the right away " +
					"(Settings > Accessibility, Settings > Security > Device admin apps, Settings > Notifications > Notification access, Settings > Apps > Special access) and remove the app.",
				Evidence: ev,
				Facts:    facts,
			})
			hc.Review = append(hc.Review, "new special right")
		}
	}

	if store > 0 {
		note += "; " + plural(store, "new app", "new apps") + " from a store"
	}
	if len(hc.Review) > 0 {
		r.check(h.Name, "changes", "fail", note+"; to review: "+strings.Join(hc.Review, ", "))
		return
	}
	r.check(h.Name, "changes", "pass", note+"; no app from outside the stores and no new special right")
}
