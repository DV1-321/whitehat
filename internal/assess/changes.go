package assess

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/drift"
	"whitehat/internal/snapshot"
)

// HostChanges is what differs between a host's newest snapshot and the one
// before it.
type HostChanges struct {
	Host        string         `json:"host"`
	From        time.Time      `json:"from"`
	To          time.Time      `json:"to"`
	FromFile    string         `json:"from_file"`
	FromSHA256  string         `json:"from_sha256"`
	Changes     []drift.Change `json:"changes"`
	NotCompared []string       `json:"not_compared,omitempty"`
	Review      []string       `json:"review,omitempty"` // the kinds of change that became findings
}

func (r *run) prevEv(p *snapshot.Snapshot, table string) string {
	return r.evidence(Evidence{
		ID: "prev:" + p.Host + ":" + table, Kind: "snapshot",
		Summary: fmt.Sprintf("%s on %s in the previous snapshot, collected %s (%d rows)", table, p.Host, p.CollectedAt.Format("2006-01-02 15:04 UTC"), len(p.Tables[table].Rows)),
		Source:  p.File, Retrieved: p.CollectedAt.Format(time.RFC3339), SHA256: p.SHA256,
	})
}

// changes compares the newest snapshot of a host with the previous one. Every
// difference is recorded for the report and the host model. A few kinds of
// difference are also raised as findings, because they are how an intruder
// keeps access: a new administrator, a new account, a new SSH key, a new
// listening port. A change finding lasts until the next snapshot, which
// becomes the new baseline.
func (r *run) changes(h charter.Host, s *snapshot.Snapshot) {
	if r.in.Previous == nil {
		return // the caller did not ask for a comparison
	}
	p := r.in.Previous[h.Name]
	if p == nil {
		r.check(h.Name, "changes", "skip", "first snapshot of this host; nothing to compare it with yet")
		return
	}
	list, notCompared := drift.Compare(p, s)
	hc := &HostChanges{Host: h.Name, From: p.CollectedAt, To: s.CollectedAt, FromFile: p.File, FromSHA256: p.SHA256, Changes: list, NotCompared: notCompared}
	if r.res.Changes == nil {
		r.res.Changes = map[string]*HostChanges{}
	}
	r.res.Changes[h.Name] = hc
	since := p.CollectedAt.Format("2006-01-02 15:04 UTC")
	const ifYours = "If you made this change, there is nothing to do: the next snapshot becomes the new baseline and this finding goes away. If you did not, treat it as a sign that someone else has access to "

	pick := func(table, kind string) (subjects []string) {
		for _, c := range list {
			if c.Table == table && c.Kind == kind {
				subjects = append(subjects, c.Subject)
			}
		}
		return subjects
	}
	raise := func(label string, f Finding, tables ...string) {
		for _, t := range tables {
			f.Evidence = append(f.Evidence, r.snapEv(s, t), r.prevEv(p, t))
		}
		f.Host, f.Category, f.Skill = h.Name, "change", "incident-response"
		if f.Facts == nil {
			f.Facts = map[string]string{}
		}
		f.Facts["since"] = p.CollectedAt.Format("2006-01-02")
		r.add(f)
		hc.Review = append(hc.Review, label)
	}

	// The machine itself: a different hardware UUID means the two snapshots
	// were not taken on the same computer.
	if a, b := p.First("system_info")["uuid"], s.First("system_info")["uuid"]; a != "" && b != "" && a != b {
		raise("different hardware", Finding{
			Key: "change/" + h.Name + "/hardware", Severity: "high",
			Title:          "The snapshot of " + h.Name + " comes from different hardware than the previous one",
			Detail:         fmt.Sprintf("The hardware UUID was %s in the snapshot of %s and is %s now. Either %s was replaced or rebuilt, or one of the two snapshots was taken on another computer and labelled %s.", a, since, b, h.Name, h.Name),
			Recommendation: "If you replaced or reinstalled " + h.Name + ", nothing more is needed. Otherwise check where the snapshot file came from before trusting anything in this report about " + h.Name + ".",
		}, "system_info")
	}
	if added := pick("admins", "added"); len(added) > 0 {
		raise("new administrator", Finding{
			Key: "change/" + h.Name + "/admins", Severity: bump("medium", h.Criticality, "high"),
			Title:          fmt.Sprintf("%s gained %s since the previous snapshot", h.Name, plural(len(added), "administrator", "administrators")),
			Detail:         "These accounts have administrator (or sudo) rights now and did not in the snapshot of " + since + ":\n- " + strings.Join(added, "\n- "),
			Recommendation: ifYours + h.Name + ": remove the rights, then check the account's recent sign-ins and what it installed.",
		}, "admins")
	}
	// The decoy account (whitehat decoy account) is new by the owner's own
	// hand and is not reported as a new account. If it gains administrator
	// rights, the finding above still says so.
	added := pick("users", "added")
	if da := decoyAccountOf(s); da != "" {
		var rest []string
		for _, u := range added {
			if !strings.EqualFold(u, da) {
				rest = append(rest, u)
			}
		}
		added = rest
	}
	if len(added) > 0 {
		raise("new account", Finding{
			Key: "change/" + h.Name + "/users", Severity: bump("low", h.Criticality, "medium"),
			Title:          fmt.Sprintf("%s has %s since the previous snapshot", h.Name, plural(len(added), "new local account", "new local accounts")),
			Detail:         "These local accounts exist now and did not in the snapshot of " + since + ". Installing some software creates service accounts, so a new account is often harmless:\n- " + strings.Join(added, "\n- "),
			Recommendation: ifYours + h.Name + ": disable the account and find out what created it.",
		}, "users")
	}
	keys := pick("authorized_keys", "added")
	keyTables := []string{}
	if len(keys) > 0 {
		keyTables = append(keyTables, "authorized_keys")
	}
	for _, c := range list {
		if c.Table == "ssh_server_files" && c.Kind != "removed" && strings.HasSuffix(strings.ToLower(c.Subject), "administrators_authorized_keys") {
			keys = append(keys, c.Subject+" ("+c.Kind+")")
			keyTables = append(keyTables, "ssh_server_files")
		}
	}
	if len(keys) > 0 {
		raise("new SSH key", Finding{
			Key: "change/" + h.Name + "/ssh-keys", Severity: bump("medium", h.Criticality, "high"),
			Title:          "The SSH keys that can log in to " + h.Name + " changed since the previous snapshot",
			Detail:         "A key in an authorized_keys file lets its owner log in without a password. Compared with the snapshot of " + since + " (keys are shown as fingerprints; on Windows the agent sees only that the administrators' key file changed, never what is in it):\n- " + strings.Join(keys, "\n- "),
			Recommendation: ifYours + h.Name + ": remove the key you do not recognise and check the SSH log for sign-ins with it.",
		}, keyTables...)
	}
	// New listeners. On Linux every unlisted port is already a finding, so this
	// adds something only on Windows, where unlisted system ports are not.
	if s.Platform == "windows" {
		var lines []string
		for _, c := range list {
			if c.Table != "listening_ports" || c.Kind != "added" {
				continue
			}
			proto := map[string]string{"6": "tcp", "17": "udp"}[c.Row["protocol"]]
			port, _ := strconv.Atoi(c.Row["port"])
			scope := addrScope(c.Row["address"])
			if proto == "" || port <= 0 || scope == "loopback" {
				continue
			}
			if exp, ok := r.in.Charter.Expected(h.Name, port, proto); ok && bindAllows(exp.Bind, scope) {
				continue
			}
			line := fmt.Sprintf("%d/%s on %s (%s; process %s", port, proto, c.Row["address"], scopeLabel[scope], orUnknown(c.Row["process"]))
			if c.Row["process_path"] != "" {
				line += ", " + c.Row["process_path"]
			}
			lines = append(lines, line+")")
		}
		if lines = uniq(lines); len(lines) > 0 {
			raise("new listening port", Finding{
				Key: "change/" + h.Name + "/listeners", Severity: bump("low", h.Criticality, "medium"),
				Title:  fmt.Sprintf("%s has %s since the previous snapshot", h.Name, plural(len(lines), "new listening port", "new listening ports")),
				Detail: "These ports are reachable from other machines now and were not open in the snapshot of " + since + ". Ports in the range Windows assigns by itself (49152 and up) are listed only when a program that was not listening there before opened one:\n- " + strings.Join(lines, "\n- "),
				Recommendation: "Check that you recognise each program. Add the ports you want to Expected listeners in the charter; close or investigate the rest. " +
					"Without a charter entry this finding goes away with the next snapshot, which becomes the new baseline.",
			}, "listening_ports")
		}
	}

	note := fmt.Sprintf("%s since %s", plural(len(list), "change", "changes"), since)
	if len(hc.Review) > 0 {
		r.check(h.Name, "changes", "fail", note+"; to review: "+strings.Join(hc.Review, ", "))
		return
	}
	r.check(h.Name, "changes", "pass", note+"; none of the kinds that need review (administrators, accounts, SSH keys, hardware, new ports on Windows)")
}
