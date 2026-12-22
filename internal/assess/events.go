package assess

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"whitehat/internal/collect"

	"whitehat/internal/antivirus"
	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// failedSignInLimit is how many failed sign-ins in 7 days are worth a finding.
// A person mistyping a password makes a handful; a guessing attack makes far more.
const failedSignInLimit = 50

// windowsEvents reads what the host's own logs and malware scanners recorded:
// malware detections, protection being turned off, cleared logs, failed
// sign-ins and services installed from folders any user can write to. The
// collector brings counts and dates only, so the finding says where on the
// host to read the detail.
func (r *run) windowsEvents(h charter.Host, s *snapshot.Snapshot) {
	if !s.Has("events_system") {
		return
	}
	elevated := true
	for _, w := range s.Warnings {
		elevated = elevated && !strings.HasPrefix(w, "not-elevated")
	}
	type tally struct {
		n           int
		first, last string
	}
	counts := func(table string) map[string]tally {
		m := map[string]tally{}
		for _, row := range s.Rows(table) {
			n, _ := strconv.Atoi(row["n"])
			m[row["eventid"]] = tally{n, day(row["first"]), day(row["last"])}
		}
		return m
	}
	sum := func(m map[string]tally, ids ...string) (t tally) {
		for _, id := range ids {
			e := m[id]
			if e.n == 0 {
				continue
			}
			t.n += e.n
			if t.first == "" || e.first < t.first {
				t.first = e.first
			}
			if e.last > t.last {
				t.last = e.last
			}
		}
		return t
	}
	// A log has a fixed size and forgets its oldest lines. "None in 30 days"
	// is said only when the log holds 30 days; otherwise the note says how far
	// back it goes, or that this was not read.
	var short []string
	within := func(table, log string, days int) string {
		first := ""
		for _, row := range s.Rows(table) {
			first = row["first"]
		}
		at, err := time.Parse(time.RFC3339Nano, first)
		switch {
		case err != nil:
			return fmt.Sprintf("in %d days at most (how far back that log goes was not read)", days)
		case at.After(s.CollectedAt.Add(-time.Duration(days) * 24 * time.Hour)):
			short = append(short, log)
			return "since " + day(first) + ", which is as far back as that log goes"
		}
		return fmt.Sprintf("in %d days", days)
	}
	var notes, bad []string
	raise := func(label string, f Finding, tables ...string) {
		for _, t := range tables {
			f.Evidence = append(f.Evidence, r.snapEv(s, t))
		}
		f.Host, f.Category = h.Name, "events"
		r.add(f)
		bad = append(bad, label)
	}

	// Microsoft Defender.
	def := counts("events_defender")
	d := sum(def, "1006", "1015", "1116")
	fl := sum(def, "1118", "1119")
	acted, failed := sum(def, "1117").n, fl.n
	switch {
	case d.n > 0 && onlyAlarmTest(alarmDrops(s), d.n, acted, failed, d.first, d.last):
		// whitehat's own weekly alarm test leaves the antivirus test file,
		// and Defender rightly reports it.
		notes = append(notes, fmt.Sprintf("%s on the days whitehat's alarm test left its test file, taken as the test", plural(d.n, "Defender detection", "Defender detections")))
	case d.n > 0 || failed > 0:
		title := fmt.Sprintf("Microsoft Defender found malware on %s (%s in 30 days)", h.Name, plural(d.n, "detection", "detections"))
		detail := fmt.Sprintf("Microsoft Defender logged %s on %s between %s and %s. It recorded %s on them", plural(d.n, "malware detection", "malware detections"), h.Name, d.first, d.last, plural(acted, "completed action", "completed actions"))
		if failed > 0 {
			detail += fmt.Sprintf(" and %s (the threat may still be there)", plural(failed, "failed action", "failed actions"))
		}
		if d.n == 0 {
			// The detection itself is older than the 30 days, or was not
			// written; the failure alone still means it may be there.
			title = fmt.Sprintf("Microsoft Defender could not remove malware on %s (%s in 30 days)", h.Name, plural(failed, "failed action", "failed actions"))
			detail = fmt.Sprintf("Microsoft Defender recorded %s on %s between %s and %s: it could not clean or remove what it found, so the threat may still be there. Its record of finding it is older than 30 days, or was not written", plural(failed, "failed action", "failed actions"), h.Name, fl.first, fl.last)
		}
		detail += ". The agent reads the count and the dates, not which file or threat was involved."
		sev := "medium"
		if failed > 0 || acted < d.n {
			sev = "high"
		}
		raise("malware detections", Finding{
			Key: "events/" + h.Name + "/malware", Severity: bump(sev, h.Criticality, "critical"), Skill: "incident-response",
			Title:  title,
			Detail: detail,
			Recommendation: "On " + h.Name + ", open Windows Security, Virus & threat protection, Protection history, and read what was found and where it came from. " +
				"Then run a full scan. If an item says the action failed or was allowed, treat " + h.Name + " as possibly infected until the scan is clean.",
			Facts: map[string]string{"detections": strconv.Itoa(d.n), "last": d.last, "failed_actions": strconv.Itoa(failed)},
		}, "events_defender")
	default:
		notes = append(notes, "no Defender detections "+within("reach_defender", "Microsoft-Windows-Windows Defender/Operational", 30))
	}
	otherAV := false
	for _, p := range s.Rows("security_products") {
		otherAV = otherAV || (strings.EqualFold(p["type"], "Antivirus") && strings.EqualFold(p["state"], "On") && !strings.Contains(strings.ToLower(p["name"]), "defender"))
	}
	if off := sum(def, "5001", "5010", "5012"); off.n > 0 {
		if otherAV {
			notes = append(notes, fmt.Sprintf("Defender protection turned off %d times (another antivirus is on)", off.n))
		} else {
			raise("protection turned off", Finding{
				Key: "events/" + h.Name + "/protection-off", Severity: bump("medium", h.Criticality, "high"),
				Title:          fmt.Sprintf("Microsoft Defender protection was turned off on %s (%s in 30 days)", h.Name, plural(off.n, "time", "times")),
				Detail:         fmt.Sprintf("Defender recorded that real-time protection or scanning was turned off %s on %s, most recently on %s, and no other antivirus reports that it is on. Malware often turns the antivirus off first.", plural(off.n, "time", "times"), h.Name, off.last),
				Recommendation: "If you turned it off yourself, nothing more is needed. Otherwise open Windows Security on " + h.Name + ", check that every protection is on, turn on Tamper Protection, and run a full scan.",
			}, "events_defender", "security_products")
		}
	}

	// Malwarebytes: its records are counted by file date; they are never opened.
	if s.Has("malwarebytes_records") && len(s.Rows("malwarebytes_records")) > 0 {
		cutoff := s.CollectedAt.Add(-30 * 24 * time.Hour).Unix()
		var detections, web int
		var lastScan, lastDet int64
		for _, row := range s.Rows("malwarebytes_records") {
			mt, _ := strconv.ParseInt(row["mtime"], 10, 64)
			p := strings.ToLower(row["path"])
			switch {
			case strings.Contains(p, `\scanresults\`):
				if mt > lastScan {
					lastScan = mt
				}
			case mt < cutoff:
			case strings.Contains(p, `\mwacdetections\`):
				web++
			default:
				detections++
				if mt > lastDet {
					lastDet = mt
				}
			}
		}
		date := func(u int64) string { return time.Unix(u, 0).UTC().Format("2006-01-02") }
		if lastScan > 0 {
			notes = append(notes, "last Malwarebytes scan "+date(lastScan))
		}
		if detections > 0 {
			raise("Malwarebytes detections", Finding{
				Key: "events/" + h.Name + "/malwarebytes", Severity: bump("medium", h.Criticality, "high"),
				Title: fmt.Sprintf("Malwarebytes recorded %s on %s in the last 30 days", plural(detections, "detection", "detections"), h.Name),
				Detail: fmt.Sprintf("Malwarebytes saved %s from its real-time, ransomware or exploit protection on %s, the newest on %s, and blocked %s. A record normally means the item was stopped. The agent counts the records and does not open them.",
					plural(detections, "detection record", "detection records"), h.Name, date(lastDet), plural(web, "website", "websites")),
				Recommendation: "On " + h.Name + ", open Malwarebytes, then Reports (or Detection History), and read what was found. One blocked download is routine; the same item returning, or detections you cannot explain, means something on " + h.Name + " keeps bringing it back.",
				Facts:          map[string]string{"detections": strconv.Itoa(detections), "web_blocks": strconv.Itoa(web)},
			}, "malwarebytes_records")
		} else {
			notes = append(notes, fmt.Sprintf("no Malwarebytes detections in 30 days (%d websites blocked)", web))
		}
	}

	// Other antivirus products that write their findings to the event log.
	// Most do not, and keep them in a history of their own.
	logged := map[string]bool{}
	for _, t := range AntivirusTallies(s.Rows("events_antivirus")) {
		name := t.Product.Name
		logged[name] = true
		acted := t.Removed
		if acted == 0 && t.Failed == 0 {
			acted = t.Found // its log does not say what it did, or was not asked to
		}
		switch {
		case t.Found == 0 && t.Failed == 0:
		case onlyAlarmTest(alarmDrops(s), t.Found, acted, t.Failed, t.First, t.Last):
			notes = append(notes, fmt.Sprintf("%s on the days whitehat's alarm test left its test file, taken as the test", plural(t.Found, name+" detection", name+" detections")))
		default:
			title := fmt.Sprintf("%s found malware on %s (%s in 30 days)", name, h.Name, plural(t.Found, "detection", "detections"))
			detail := fmt.Sprintf("%s logged %s on %s between %s and %s", name, plural(t.Found, "detection", "detections"), h.Name, t.First, t.Last)
			if t.Found == 0 {
				// The detection itself is older than the 30 days, or was not
				// written; what it could not remove may still be there.
				title = fmt.Sprintf("%s could not remove malware on %s (%s in 30 days)", name, h.Name, plural(t.Failed, "item", "items"))
				detail = fmt.Sprintf("%s logged no detection on %s in 30 days, only, between %s and %s, what it could not clean or remove; its record of finding it is older or was not written", name, h.Name, t.FailFirst, t.FailLast)
			}
			var did []string
			if t.Removed > 0 {
				did = append(did, plural(t.Removed, "item cleaned or removed", "items cleaned or removed"))
			}
			if t.Failed > 0 {
				did = append(did, plural(t.Failed, "item it could not clean or remove", "items it could not clean or remove")+" (the threat may still be there)")
			}
			if len(did) > 0 {
				detail += ". It recorded " + strings.Join(did, " and ")
			}
			detail += ". The agent reads the count and the dates, not which file or threat was involved."
			sev := "medium"
			if t.Failed > 0 {
				sev = "high"
			}
			rec := "On " + h.Name + ", open " + name + " and read its detection history or reports: what was found and where it came from. Then run a full scan with it."
			if t.Product.Managed {
				rec = "Ask whoever looks after " + name + " for you what it found on " + h.Name + " and whether it was removed: they see the detail in its console."
			}
			if t.Failed > 0 {
				rec += " Until it is removed, treat " + h.Name + " as possibly infected."
			}
			raise(name+" detections", Finding{
				Key: "events/" + h.Name + "/malware-" + keyWord(name), Severity: bump(sev, h.Criticality, "critical"), Skill: "incident-response",
				Title:          title,
				Detail:         detail,
				Recommendation: rec,
				Facts:          map[string]string{"detections": strconv.Itoa(t.Found), "last": t.Last, "failed_actions": strconv.Itoa(t.Failed)},
			}, "events_antivirus")
		}
		switch {
		case t.Off == 0:
		case len(onAntivirus(s)) > 0:
			notes = append(notes, fmt.Sprintf("%s protection turned off %s, most recently on %s (an antivirus is on now)", name, plural(t.Off, "time", "times"), t.OffLast))
		default:
			raise(name+" protection turned off", Finding{
				Key: "events/" + h.Name + "/protection-off-" + keyWord(name), Severity: bump("medium", h.Criticality, "high"),
				Title:          fmt.Sprintf("%s protection was turned off on %s (%s in 30 days)", name, h.Name, plural(t.Off, "time", "times")),
				Detail:         fmt.Sprintf("%s recorded that its protection or its self-defence was turned off %s on %s, most recently on %s, and Windows Security reports no antivirus on now. Malware often turns the antivirus off first.", name, plural(t.Off, "time", "times"), h.Name, t.OffLast),
				Recommendation: "If you turned it off yourself, turn it on again. Otherwise, on " + h.Name + ", " + antivirus.Advice(name) + ", then run a full scan with it.",
			}, "events_antivirus", "security_products")
		}
	}
	if s.Has("events_antivirus") {
		var quiet []string
		for _, n := range onAntivirus(s) {
			if p, ok := antivirus.Find(n); ok && len(p.Logs) > 0 && !logged[p.Name] && !containsStr(quiet, p.Name) {
				quiet = append(quiet, p.Name)
			}
		}
		for _, n := range quiet {
			notes = append(notes, "no "+n+" detections in its event log in 30 days")
		}
	}

	// Cleared logs. The Security log count needs administrator rights.
	sec, sys := counts("events_security"), counts("events_system")
	secCleared, sysCleared := sum(sec, "1102"), sum(sys, "104")
	if secCleared.n+sysCleared.n > 0 {
		sev, what, last := "medium", "an event log", sysCleared.last
		if secCleared.n > 0 {
			sev, what, last = "high", "the Security log", secCleared.last
		}
		raise("log cleared", Finding{
			Key: "events/" + h.Name + "/log-cleared", Severity: bump(sev, h.Criticality, "critical"), Skill: "incident-response",
			Title:          "Someone cleared " + what + " on " + h.Name,
			Detail:         fmt.Sprintf("Windows recorded that %s was cleared on %s (most recently on %s): Security log %d times, other logs %d times. Logs are rarely cleared by hand; an intruder clears them to hide what was done.", what, h.Name, last, secCleared.n, sysCleared.n),
			Recommendation: "If you or a clean-up tool did this, nothing more is needed. If not, treat it as a sign that someone with administrator rights was on " + h.Name + ": check the administrators list, recent sign-ins and newly installed services.",
		}, "events_security", "events_system")
	}
	if !elevated {
		notes = append(notes, "sign-in events not read (the collector ran without administrator rights)")
	} else if f := sum(sec, "4625"); f.n >= failedSignInLimit {
		raise("failed sign-ins", Finding{
			Key: "events/" + h.Name + "/failed-logons", Severity: bump("medium", h.Criticality, "high"),
			Title:          fmt.Sprintf("%d failed sign-ins on %s in 7 days", f.n, h.Name),
			Detail:         fmt.Sprintf("Windows recorded %d failed sign-in attempts on %s between %s and %s. That is more than mistyped passwords explain (the agent raises this from %d). A service with an old saved password can also cause it.", f.n, h.Name, f.first, f.last, failedSignInLimit),
			Recommendation: "On " + h.Name + ", open Event Viewer, Windows Logs, Security, and filter on event 4625 to see the account names and where the attempts came from. If they come from the network, close or restrict the service they target (Remote Desktop, SSH, file sharing).",
			Facts:          map[string]string{"failed": strconv.Itoa(f.n)},
		}, "events_security")
	} else {
		notes = append(notes, fmt.Sprintf("%d failed sign-ins %s", f.n, within("reach_security", "Security", 7)))
	}

	// Services installed from a folder that any user can write to.
	var odd, what []string
	var disable []Fix
	seenSvc := map[string]bool{}
	// The install event stays in the log for 30 days whatever happens to the
	// service. One that is disabled now no longer starts, which is what the
	// finding asks for, so it is noted and not raised again.
	disabledNow := map[string]bool{}
	for _, row := range s.Rows("services") {
		if strings.EqualFold(row["start_type"], "DISABLED") {
			disabledNow[strings.ToLower(row["name"])] = true
		}
	}
	// One that is not there any more cannot start either, and there is
	// nothing left to disable. Installers do this all the time, an
	// antivirus updating itself among them: they set up a helper service
	// from a temporary folder and take it away again. It is still said, as
	// a small finding without a fix, because malware can do the same.
	hereNow := map[string]bool{}
	for _, row := range s.Rows("services") {
		hereNow[strings.ToLower(row["name"])] = true
	}
	knowsServices := len(hereNow) > 0
	var off, gone, goneWhat []string
	for _, row := range s.Rows("new_services") {
		if name, _, ok := UserFolderService(row["data"]); ok && disabledNow[strings.ToLower(name)] {
			off = append(off, name)
			continue
		}
		if name, path, ok := UserFolderService(row["data"]); ok && knowsServices && !hereNow[strings.ToLower(name)] {
			gone = append(gone, fmt.Sprintf("%s ran %s (installed %s)", strconvQuote(name), path, day(row["last"])))
			goneWhat = append(goneWhat, fmt.Sprintf("%s ran %s", strconvQuote(name), path))
			continue
		}
		if name, path, ok := UserFolderService(row["data"]); ok {
			if !seenSvc[name] {
				seenSvc[name] = true
				disable = append(disable, Fix{"service-disable", name})
			}
			// The same words without the date: installing the same service
			// from the same place again is not a new thing.
			what = append(what, fmt.Sprintf("%s runs %s", strconvQuote(name), path))
			odd = append(odd, fmt.Sprintf("%s runs %s (installed %s)", strconvQuote(name), path, day(row["last"])))
		}
	}
	if off = uniq(off); len(off) > 0 {
		notes = append(notes, plural(len(off), "service", "services")+" installed from a folder any user can write to in 30 days, disabled now ("+strings.Join(off, ", ")+")")
	}
	if gone = uniq(gone); len(gone) > 0 {
		sort.Strings(gone)
		if len(gone) > 20 {
			gone = append(gone[:20], fmt.Sprintf("and %d more", len(gone)-20))
		}
		notes = append(notes, plural(len(gone), "service", "services")+" installed from a folder any user can write to in 30 days, no longer there")
		f := Finding{
			Key: "events/" + h.Name + "/service-gone", Severity: "low", Skill: "incident-response",
			Title:          fmt.Sprintf("%s set up on %s from a folder any user can write to, and removed again", plural(len(gone), "service was", "services were"), h.Name),
			Detail:         "Windows recorded each of these being installed in the last 30 days, and none is on " + h.Name + " now, so nothing of it starts any more. Installers and updaters do this while they work, an antivirus updating itself among them. Malware can do it too, to run once with full rights:\n- " + strings.Join(gone, "\n- "),
			Recommendation: "If you recognise each name as a program you installed or that updates itself, answer \"I expect this\". If you do not recognise one, run a full scan with your antivirus.",
			Substance:      sortedUniq(goneWhat),
			Host:           h.Name, Category: "events",
		}
		f.Evidence = append(f.Evidence, r.snapEv(s, "new_services"))
		r.add(f)
	}
	if odd = uniq(odd); len(odd) > 0 {
		sort.Strings(odd)
		if len(odd) > 20 {
			odd = append(odd[:20], fmt.Sprintf("and %d more", len(odd)-20))
		}
		raise("service from a user folder", Finding{
			Key: "events/" + h.Name + "/service-path", Severity: bump("high", h.Criticality, "critical"), Skill: "incident-response",
			Title:          fmt.Sprintf("%s installed on %s from a folder any user can write to", plural(len(odd), "service was", "services were"), h.Name),
			Detail:         "A service starts with Windows and usually runs with full rights. Real software installs its services under Program Files or Windows; one that runs from a temporary, download or per-user folder is a common way for malware to survive a restart. Some updaters and game anti-cheat tools do this too:\n- " + strings.Join(odd, "\n- "),
			Recommendation: "For each one, check that you recognise the program and its publisher (right-click the file, Properties, Digital Signatures). If you do not, disconnect " + h.Name + " from the network, then disable the service with `sc.exe config <name> start= disabled` and scan the file.",
			Fixes:          disable,
			Substance:      sortedUniq(what),
		}, "new_services")
	}

	if n := sum(sys, "41", "6008").n; n > 0 {
		notes = append(notes, plural(n, "unexpected shutdown", "unexpected shutdowns")+" in 30 days")
	}
	crashes := 0
	for _, row := range s.Rows("events_application") {
		n, _ := strconv.Atoi(row["n"])
		crashes += n
	}
	notes = append(notes, plural(crashes, "program crash or hang", "program crashes or hangs")+" "+within("reach_application", "Application", 7))
	// Cleared logs and unexpected shutdowns are read from the System log.
	if w := within("reach_system", "System", 30); !strings.HasPrefix(w, "in 30 days") || strings.Contains(w, "not read") {
		notes = append(notes, "the System log was read "+w)
	}
	if len(short) > 0 {
		notes = append(notes, "a log that forgets this soon can be made larger, from a window opened as administrator on "+h.Name+": wevtutil sl \""+short[0]+"\" /ms:104857600")
	}
	if len(bad) > 0 {
		r.check(h.Name, "logs and scan records", "fail", strings.Join(bad, ", ")+"; also: "+strings.Join(notes, "; "))
		return
	}
	r.check(h.Name, "logs and scan records", "pass", strings.Join(notes, "; "))
}

// UserFolderService reads the data of one "service installed" event (7045)
// and reports whether the service runs from a folder any user can write to.
// The live watch uses the same rule.
func UserFolderService(data string) (name, path string, ok bool) {
	var ev struct {
		EventData struct{ ServiceName, ImagePath string }
	}
	if json.Unmarshal([]byte(data), &ev) != nil {
		return "", "", false
	}
	// The program is what is judged, not what is passed to it: a service
	// under Program Files that writes its log to a temporary folder runs from
	// Program Files.
	p := strings.ToLower(collect.ProgramOnly(ev.EventData.ImagePath))
	for _, dir := range []string{`\appdata\`, `\temp\`, `\tmp\`, `\users\public\`, `\downloads\`, `\programdata\temp`} {
		if strings.Contains(p, dir) {
			return ev.EventData.ServiceName, ev.EventData.ImagePath, true
		}
	}
	return "", "", false
}

// RunsFromTemp reports whether a program path is in a temporary folder.
func RunsFromTemp(path string) bool { return runsFromTemp(path) }

// day shortens an event timestamp to its date.
func day(ts string) string {
	if len(ts) >= 10 {
		return ts[:10]
	}
	return ts
}
