package assess

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/decoy"
	"whitehat/internal/snapshot"
)

// knownScanners are the full paths of the programs on Windows that read every
// file as part of their work: the scanners of Microsoft Defender and
// Malwarebytes, and the search indexer. A read of a decoy file by one of them
// is counted and said, and is not a finding and not an alarm; without this,
// every scan would be one.
//
// What that costs: the program path comes from the event, which is host
// data. It never chooses an action here; it only decides whether a read is
// shown as a finding. These folders can be written to by administrators and
// the system only, so a program cannot simply be given one of these names.
// But code that runs inside one of these programs, or someone who already
// has administrator rights and replaces one, reads a decoy unseen. Defender
// is matched in its two install places only, Malwarebytes' service in its
// default one, the indexer in System32 only, and the drive is taken to be C:.
// Another program of Malwarebytes is not one of them: only the service scans.
var knownScanners = []string{
	`c:\program files\windows defender\msmpeng.exe`,
	`c:\program files\malwarebytes\anti-malware\mbamservice.exe`,
	`c:\windows\system32\searchprotocolhost.exe`,
	`c:\windows\system32\searchindexer.exe`,
}

// defenderPlatform is where Defender's updated scanner lives, one folder per
// version: ...\Platform\4.18.25010.11-0\MsMpEng.exe.
const defenderPlatform = `c:\programdata\microsoft\windows defender\platform\`

// KnownScanner reports whether a program path is one of the virus scanners or
// indexers whitehat knows (see knownScanners). The live watch uses the same
// rule.
func KnownScanner(path string) bool {
	p := strings.ToLower(path)
	for _, s := range knownScanners {
		if p == s {
			return true
		}
	}
	if !strings.HasPrefix(p, defenderPlatform) {
		return false
	}
	version, exe, ok := strings.Cut(p[len(defenderPlatform):], `\`)
	if !ok || exe != "msmpeng.exe" || version == "" {
		return false
	}
	for _, c := range version {
		if (c < '0' || c > '9') && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// DecoySignInWords are whitehat's words for the Security events read for the
// decoy account. The live watch uses the same words.
var DecoySignInWords = map[string]string{
	"4624": "signed in",
	"4625": "failed sign-in",
	"4648": "sign-in tried with a typed name and password",
	"4722": "the account was enabled",
	"4724": "its password was set anew",
	"4738": "the account was changed",
}

// DecoySignInUsed reports whether an event number means the decoy account
// was used, enabled or changed, which a disabled account that nobody knows
// the password of never is by accident.
func DecoySignInUsed(eventid string) bool {
	return eventid == "4624" || eventid == "4722" || eventid == "4724" || eventid == "4738"
}

// DecoySignInLine says one decoy sign-in event in words that stay the same
// from one collection to the next: what happened and, for a sign-in, where
// it came from.
func DecoySignInLine(row map[string]string) string {
	what := DecoySignInWords[row["eventid"]]
	if what == "" {
		return ""
	}
	switch row["eventid"] {
	case "4722", "4724", "4738":
		return row["account"] + ": " + what
	}
	from := row["source"]
	if from == "" {
		from = "this computer or an address Windows did not record"
	}
	return row["account"] + ": " + what + " from " + from
}

// DecoyReadLine says one decoy read in words that stay the same from one
// collection to the next: which file and which program.
func DecoyReadLine(row map[string]string) string {
	program := row["program"]
	if program == "" {
		program = "a program Windows did not name"
	}
	return row["path"] + " read by " + program
}

// decoyEvents reports what the Security log holds about this host's decoys:
// reads of the decoy files, where the owner switched that auditing on
// (whitehat decoy audit), and sign-in attempts on the decoy account. The
// collector kept only the events about the recorded decoys and a few fixed
// fields of each (internal/collect, decoyevents.go).
func (r *run) decoyEvents(h charter.Host, s *snapshot.Snapshot) {
	t, ok := s.Tables["decoys"]
	if !ok || t.Error != "" {
		return // the decoys check has said so
	}
	files, audited := 0, 0
	for _, row := range t.Rows {
		if row["kind"] == "" || row["kind"] == decoy.KindFile {
			files++
			if row["audited"] == "true" {
				audited++
			}
		}
	}
	account := decoy.AccountIn(t.Rows)
	elevated := true
	for _, w := range s.Warnings {
		elevated = elevated && !strings.HasPrefix(w, "not-elevated")
	}
	// readable says why a table of decoy events cannot be judged, or "".
	readable := func(table string) string {
		tab, ok := s.Tables[table]
		switch {
		case s.Platform != "windows":
			return "not read: this is seen only on Windows"
		case !elevated:
			return "not read: the collector ran without administrator rights, and the Security log needs them"
		case !ok:
			return "not read: this snapshot was collected by a version that does not ask; collect again with this one"
		case tab.Error != "":
			return "not read: " + tab.Error
		}
		return ""
	}
	// since says how far back the answer reaches. The Security log has a fixed
	// size and forgets its oldest lines.
	since := func() string {
		first := ""
		for _, row := range s.Rows("reach_security") {
			first = row["first"]
		}
		at, err := time.Parse(time.RFC3339Nano, first)
		switch {
		case err != nil:
			return "in 30 days at most (how far back the Security log goes was not read)"
		case at.After(s.CollectedAt.Add(-30 * 24 * time.Hour)):
			return "since " + day(first) + ", which is as far back as the Security log goes"
		}
		return "in 30 days"
	}
	const cut = "; the log held more such events than the collector takes, so older ones were not looked at"
	type tally struct {
		n    int
		last string
		sids map[string]bool
	}
	gather := func(table string, line func(map[string]string) string, skip func(map[string]string) bool) (by map[string]*tally, skipped int, limit bool) {
		by = map[string]*tally{}
		for _, row := range s.Rows(table) {
			if row["marker"] != "" {
				limit = limit || row["marker"] == "limit"
				continue
			}
			l := line(row)
			if l == "" {
				continue
			}
			if skip != nil && skip(row) {
				skipped++
				continue
			}
			e := by[l]
			if e == nil {
				e = &tally{sids: map[string]bool{}}
				by[l] = e
			}
			e.n++
			if row["datetime"] > e.last {
				e.last = row["datetime"]
			}
			if row["sid"] != "" {
				e.sids[row["sid"]] = true
			}
		}
		return by, skipped, limit
	}
	lines := func(by map[string]*tally) (substance, detail []string, total int, last string) {
		for l := range by {
			substance = append(substance, l)
		}
		sort.Strings(substance)
		for _, l := range substance {
			e := by[l]
			d := fmt.Sprintf("%s: %s, last on %s", l, plural(e.n, "time", "times"), day(e.last))
			if len(e.sids) > 0 {
				var sids []string
				for sid := range e.sids {
					sids = append(sids, sid)
				}
				sort.Strings(sids)
				d += ", as account " + strings.Join(sids, ", ")
			}
			detail = append(detail, d)
			total += e.n
			if e.last > last {
				last = e.last
			}
		}
		return substance, detail, total, last
	}

	// Reads of the decoy files.
	if files > 0 {
		why := readable("decoy_reads")
		if why == "" && audited == 0 {
			why = "not read: Windows was never asked to log reads of the decoy files on this host (whitehat decoy audit, from a window opened as administrator there)"
		}
		by, scans, limit := gather("decoy_reads", DecoyReadLine, func(row map[string]string) bool { return KnownScanner(row["program"]) })
		substance, detail, total, last := lines(by)
		note := ""
		if scans > 0 {
			note += "; " + plural(scans, "read", "reads") + " by a virus scanner (Microsoft Defender, Malwarebytes) or Windows' search indexer not counted"
		}
		if audited < files {
			note += "; " + plural(files-audited, "decoy file is", "decoy files are") + " not audited"
		}
		if limit {
			note += cut
		}
		switch {
		case why != "":
			r.check(h.Name, "decoy reads", "skip", why)
		case total == 0:
			r.check(h.Name, "decoy reads", "pass", fmt.Sprintf("no read of %s %s%s", plural(audited, "audited decoy file", "audited decoy files"), since(), note))
		default:
			r.check(h.Name, "decoy reads", "fail", plural(total, "read", "reads")+" of a decoy file "+since()+note)
			paths := map[string]bool{}
			for _, row := range s.Rows("decoy_reads") {
				if row["marker"] == "" && !KnownScanner(row["program"]) {
					paths[row["path"]] = true
				}
			}
			scanned := ""
			if scans > 0 {
				scanned = fmt.Sprintf(" Reads by a virus scanner (Microsoft Defender, Malwarebytes) and by Windows' search indexer are left out: %d.", scans)
			}
			r.add(Finding{
				Key: "decoy/" + h.Name + "/read", Host: h.Name, Category: "decoy", Skill: "incident-response", Severity: "high",
				Title: fmt.Sprintf("%s read on %s", plural(len(paths), "decoy file was", "decoy files were"), h.Name),
				Detail: "Decoy files have tempting names and no purpose, so nothing legitimate opens them. A person or a program looking through files for passwords does. Windows logged these reads (which program, how often, when last, and the number of the account it ran as):\n- " +
					strings.Join(detail, "\n- ") + "\n" + "A backup, sync or search program of yours reads files too." + scanned,
				Recommendation: "If you opened the file yourself, or the program is a backup, sync or search tool that you run, say that you expect it: your answer speaks for that program and that file, and a different reader is still reported. " +
					"If you cannot explain a reader, treat " + h.Name + " as compromised: find that program, scan it, check what else it read, and consider the emergency stop while you look.",
				Evidence:  []string{r.snapEv(s, "decoy_reads"), r.snapEv(s, "decoys")},
				Facts:     map[string]string{"reads": strconv.Itoa(total), "last": day(last)},
				Substance: substance,
			})
		}
	}

	// Sign-ins on the decoy account.
	if account != "" {
		why := readable("decoy_signins")
		by, _, limit := gather("decoy_signins", DecoySignInLine, nil)
		substance, detail, total, last := lines(by)
		note := ""
		if limit {
			note = cut
		}
		switch {
		case why != "":
			r.check(h.Name, "decoy sign-ins", "skip", why)
		case total == 0:
			r.check(h.Name, "decoy sign-ins", "pass", "no sign-in attempt on the decoy account "+account+" "+since()+note)
		default:
			used := false
			for _, row := range s.Rows("decoy_signins") {
				used = used || row["marker"] == "" && DecoySignInUsed(row["eventid"])
			}
			f := Finding{
				Key: "decoy/" + h.Name + "/signin", Host: h.Name, Category: "decoy", Skill: "incident-response", Severity: "high",
				Title: "Someone tried to sign in to the decoy account on " + h.Name,
				Detail: "The account " + account + " is a decoy: whitehat created it disabled and in no group, with a random password that is kept nowhere, so nobody has a reason to use it. A sign-in attempt means someone is trying account names, or found the name in a decoy file. Windows logged:\n- " +
					strings.Join(detail, "\n- "),
				Recommendation: "If you tried the account yourself, say that you expect it: your answer speaks for that kind of attempt from that address, and another is still reported. " +
					"If you did not, find out which computer the attempts came from and what on " + h.Name + " it can reach (file sharing, Remote Desktop, SSH), and close or restrict that.",
				Evidence:  []string{r.snapEv(s, "decoy_signins"), r.snapEv(s, "decoys")},
				Facts:     map[string]string{"events": strconv.Itoa(total), "last": day(last), "account": account},
				Substance: substance,
			}
			if used {
				f.Severity = "critical"
				f.Title = "The decoy account on " + h.Name + " was used, enabled or changed"
				f.Recommendation = "If you enabled, changed or signed in to the account yourself, say that you expect it, and run `whitehat decoy remove` on " + h.Name + " if you no longer want it. " +
					"If you did not, treat " + h.Name + " as compromised: only someone with administrator rights can enable an account or set its password. Disable the account, check the administrators list and recent sign-ins, and consider the emergency stop while you look."
			}
			r.check(h.Name, "decoy sign-ins", "fail", plural(total, "event", "events")+" on the decoy account "+account+" "+since()+note)
			r.add(f)
		}
	}
}

// decoyAccountOf returns the decoy account a snapshot records for its host,
// or "". The new-account finding leaves it out: whitehat's owner created it.
func decoyAccountOf(s *snapshot.Snapshot) string { return decoy.AccountIn(s.Rows("decoys")) }
