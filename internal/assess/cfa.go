package assess

import (
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/snapshot"
)

// Controlled folder access is Microsoft Defender's own ransomware protection:
// only programs Windows trusts may change the files in Documents, Pictures,
// Desktop and the other protected folders. Turned straight on it can stop a
// program the person uses (an older editor, a game that saves into
// Documents), so whitehat offers it in two steps: audit mode first, which
// stops nothing and only notes what it would have stopped, and after two
// weeks fully on, with the count of what it noted. Both are presses on the
// finding (the controls cfa-audit and cfa-on); whitehat sets neither alone.

// CFAWatch is how long audit mode watches before whitehat offers to turn the
// protection fully on.
const CFAWatch = 14 * 24 * time.Hour

// cfaMode reads the collector's answer: the mode ("0" off, "1" on, "2" audit,
// "3" and "4" disks only) and whether a policy sets it.
func cfaMode(s *snapshot.Snapshot) (mode string, policy bool) {
	mode = "0" // not set: off, as Windows comes
	for _, row := range s.Rows("ransomware_protection") {
		if !strings.EqualFold(row["name"], "EnableControlledFolderAccess") {
			continue
		}
		v := strings.TrimSpace(row["data"])
		if strings.Contains(strings.ToLower(row["key"]), `\policies\`) {
			mode, policy = v, true
		} else if !policy {
			mode = v
		}
	}
	return mode, policy
}

// controlledFolders turns Controlled folder access into findings.
func (r *run) controlledFolders(h charter.Host, s *snapshot.Snapshot) {
	const name = "Controlled folder access"
	if s.Platform != "windows" || !s.Has("ransomware_protection") {
		return
	}
	for _, p := range s.Rows("security_products") {
		if strings.EqualFold(p["type"], "Antivirus") && strings.EqualFold(p["state"], "On") && !strings.Contains(strings.ToLower(p["name"]), "defender") {
			r.check(h.Name, name, "skip", "another antivirus is on; Controlled folder access is Microsoft Defender's, and "+p["name"]+" has its own protections")
			return
		}
	}
	mode, policy := cfaMode(s)
	noted, stopped := 0, 0
	for _, row := range s.Rows("events_defender") {
		n, _ := strconv.Atoi(row["n"])
		switch row["eventid"] {
		case "1124":
			noted += n
		case "1123":
			stopped += n
		}
	}
	ev := []string{r.snapEv(s, "ransomware_protection")}
	if s.Has("events_defender") {
		ev = append(ev, r.snapEv(s, "events_defender"))
	}
	fixes := func(id string) []Fix {
		if policy {
			return nil // a value set by hand would not take
		}
		return []Fix{{"control", id}}
	}
	managed := ""
	if policy {
		managed = " A policy of your organization sets this on " + h.Name + ", so ask whoever manages it; whitehat leaves it alone."
	}
	switch mode {
	case "1":
		note := "on"
		if stopped > 0 {
			note += "; it stopped " + plural(stopped, "change", "changes") + " in 30 days (Windows Security, Protection history, names the programs; allow one you trust there)"
		}
		r.check(h.Name, name, "pass", note)
	case "2":
		since := r.cfaAuditSince(h, s)
		days := int(r.in.Now.Sub(since) / (24 * time.Hour))
		if r.in.Now.Sub(since) < CFAWatch {
			r.check(h.Name, name, "pass", "in audit mode since "+since.UTC().Format("2006-01-02")+"; whitehat offers to turn it fully on after two weeks")
			return
		}
		what := "It noted no change it would have stopped in the last 30 days, so turning it fully on should get in the way of nothing you use."
		if noted > 0 {
			what = "In the last 30 days it noted " + plural(noted, "change", "changes") + " it would have stopped. Windows Security, Virus & threat protection, Protection history, names the programs that made them; allow there each one you use and trust (Ransomware protection, \"Allow an app through Controlled folder access\") before you turn it fully on."
		}
		r.add(Finding{
			Key: "ransomware/" + h.Name + "/cfa-audit", Host: h.Name, Category: "ransomware", Severity: bump("low", h.Criticality, "medium"),
			Title:          "Windows' ransomware protection on " + h.Name + " has only watched for " + plural(days, "day", "days") + ": it can now be turned fully on",
			Detail:         "Controlled folder access has been in audit mode on " + h.Name + " since " + since.UTC().Format("2006-01-02") + ": it notes each program Windows does not trust that changes files in your protected folders, and stops none of them. " + what,
			Recommendation: "Press Fix this to turn it fully on; Undo puts it back to audit mode." + managed,
			Evidence:       ev,
			Facts:          map[string]string{"since": since.UTC().Format("2006-01-02"), "noted": strconv.Itoa(noted)},
			Substance:      []string{"ransomware protection on " + h.Name + " only watches"},
			Fixes:          fixes("cfa-on"),
		})
		r.check(h.Name, name, "fail", "audit mode only, for "+plural(days, "day", "days"))
	case "0":
		r.add(Finding{
			Key: "ransomware/" + h.Name + "/cfa-off", Host: h.Name, Category: "ransomware", Severity: bump("low", h.Criticality, "medium"),
			Title: "Windows' ransomware protection is off on " + h.Name,
			Detail: "Controlled folder access, Microsoft Defender's protection against ransomware, is off on " + h.Name + ". With it on, only programs Windows trusts may change the files in Documents, Pictures, Desktop and the other protected folders, which is what ransomware needs to do. " +
				"Windows comes with it off because it can stop a program you use, so whitehat turns it on in two steps: first it only watches, for two weeks, and then whitehat says what it would have stopped and offers to turn it fully on.",
			Recommendation: "Press Fix this to start the first step (audit mode, which stops nothing); Undo turns it off again." + managed,
			Evidence:       ev,
			Substance:      []string{"ransomware protection is off on " + h.Name},
			Fixes:          fixes("cfa-audit"),
		})
		r.check(h.Name, name, "fail", "off")
	default:
		r.check(h.Name, name, "pass", "set to protect disks only ("+mode+")")
	}
}

// cfaAuditSince is when the host's kept inventories first show audit mode
// without a break up to now; the current one when none earlier does.
func (r *run) cfaAuditSince(h charter.Host, s *snapshot.Snapshot) time.Time {
	since := time.Time{}
	for _, p := range r.in.History[h.Name] {
		if p == nil || !p.Has("ransomware_protection") || p.CollectedAt.After(s.CollectedAt) {
			continue
		}
		if m, _ := cfaMode(p); m == "2" {
			if since.IsZero() {
				since = p.CollectedAt
			}
		} else {
			since = time.Time{}
		}
	}
	if since.IsZero() {
		since = s.CollectedAt
	}
	return since
}
