package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"

	"whitehat/internal/charter"
)

// The charter is the one file that says what whitehat may do. A round
// remembers the rules it last knew, and when the charter no longer matches
// them it says so until the owner accepts the change ("whitehat charter
// -accept"). Nothing is blocked meanwhile: the charter stays the owner's file
// and binds whitehat as written.
//
// What this is for: an edit the owner did not make. A mistake, another
// program, or something that wants whitehat to be allowed more. What it is
// not: a lock. The record is a file in the same folder, so whoever can edit
// the charter with the owner's rights can edit the record too.

const seenFile = "charter-seen.json"

// termKeys are the parts of the charter a round remembers, in the order they
// are reported: every rule that allows whitehat something, how long records
// are kept, and which hosts there are and how they are reached.
var termKeys = []string{"auto_actions", "auto_actions_also", "emergency_isolation", "scheduled_collection", "remote_fixes", "cluster_collector", "self_repair", "self_update", "finding_fixes", "auto_answers", "model_fixes",
	"cloud_models", "share_decisions", "remote_view", "remote_answers", "mcp", "notifications", "containment", "live_drill", "unused_ports", "log_retention_days", "hosts", "ssh"}

// actsAlone are rules newer than some records that let whitehat change this
// computer by itself: a record written before one existed means it was off.
var actsAlone = map[string]bool{"self_update": true, "live_drill": true, "unused_ports": true}

// Terms is those parts of one charter, by name.
type Terms map[string]string

// TermsOf reads them from a charter.
func TermsOf(c *charter.Charter) Terms {
	r := c.Rules
	also := append([]string(nil), r.AutoAlso...)
	sort.Strings(also)
	var hosts, ssh []string
	for _, h := range c.Hosts {
		hosts = append(hosts, h.Name)
		if h.SSH != "" {
			ssh = append(ssh, h.Name+"="+h.SSH)
		}
	}
	sort.Strings(hosts)
	sort.Strings(ssh)
	none := func(v []string) string {
		if len(v) == 0 {
			return "none"
		}
		return strings.Join(v, ",")
	}
	return Terms{
		"auto_actions": r.AutoActions, "auto_actions_also": none(also), "emergency_isolation": r.EmergencyIsolation,
		"scheduled_collection": r.ScheduledCollection, "remote_fixes": r.RemoteFixes, "cluster_collector": r.ClusterCollector, "self_repair": r.SelfRepair, "self_update": r.SelfUpdate, "finding_fixes": r.FindingFixes, "auto_answers": r.AutoAnswers, "model_fixes": r.ModelFixes,
		"cloud_models": none(r.CloudModels), "share_decisions": r.ShareDecisions, "remote_view": r.RemoteView, "remote_answers": r.RemoteAnswers, "mcp": r.MCP, "notifications": r.Notifications,
		"containment": r.Containment, "live_drill": r.LiveDrill, "unused_ports": r.UnusedPorts,
		"log_retention_days": strconv.Itoa(r.LogRetentionDays), "hosts": none(hosts), "ssh": none(ssh),
	}
}

// Seen is the charter as a round last knew it.
type Seen struct {
	At     time.Time `json:"at"`
	SHA256 string    `json:"sha256"`
	Terms  Terms     `json:"terms"`
}

// SeenCharter reads the record; ok is false when there is none.
func SeenCharter(env string) (s Seen, ok bool) {
	p := filepath.Join(env, Dir, seenFile)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return s, false
	}
	b, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(b, &s) != nil || s.Terms == nil {
		return Seen{}, false
	}
	return s, true
}

// AcceptCharter records the charter as it is now as the one the owner means.
func AcceptCharter(env string, c *charter.Charter, now time.Time) error {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(Seen{At: now.UTC(), SHA256: c.SHA256, Terms: TermsOf(c)}, "", "  ")
	return safefile.Write(filepath.Join(dir, seenFile), append(b, '\n'), 0o640)
}

// AcceptRule records one rule as the owner's, when a record exists. The
// Settings page and "whitehat alone" use it after they wrote that rule on the
// owner's own press or command,
// so the owner is not asked about a change they just made there.
func AcceptRule(env, key string, c *charter.Charter) error {
	s, ok := SeenCharter(env)
	if !ok {
		return nil
	}
	s.Terms[key] = TermsOf(c)[key]
	b, _ := json.MarshalIndent(s, "", "  ")
	return safefile.Write(filepath.Join(env, Dir, seenFile), append(b, '\n'), 0o640)
}

// plain keeps a value from the record to what a rule's value can hold.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune("._@=,-", r):
			return r
		}
		return -1
	}, s)
	if len(s) > 120 {
		s = wording.Cut(s, 120)
	}
	if s == "" {
		return "nothing"
	}
	return s
}

// CharterChanges says, in whitehat's own words, what differs between the
// charter a round last knew and the one there is now. Empty: nothing.
func CharterChanges(was, is Terms) []string {
	var out []string
	for _, k := range termKeys {
		a, known := was[k]
		b := is[k]
		if !known && actsAlone[k] {
			// A rule that lets whitehat change this computer by itself: a
			// record written before it existed means it was not allowed, so
			// allowing it since is a change to tell of.
			a, known = "off", true
		}
		if !known && k == "containment" && b == "auto" {
			// Blocking alone is newer than the record; "allowed" was not.
			out = append(out, "containment now lets whitehat block a known attacker address by itself (auto)")
			continue
		}
		if !known || a == b {
			continue // a rule this record was written before: nothing to compare
		}
		switch k {
		case "hosts":
			out = append(out, "the hosts were "+plain(a)+" and are now "+plain(b))
		case "ssh":
			out = append(out, "where fixes can be sent was "+plain(a)+" and is now "+plain(b))
		default:
			out = append(out, k+" went from "+plain(a)+" to "+plain(b))
		}
	}
	return out
}

// Urgent counts the needs of a round that call for the owner now and that the
// round before did not have. It is what a round shows a message box for.
func Urgent(before, now []Need) int {
	had := map[string]bool{}
	for _, n := range before {
		had[n.Kind+"\x00"+n.Host] = true
	}
	count := 0
	for _, n := range now {
		if n.Rank <= urgentRank && !had[n.Kind+"\x00"+n.Host] {
			count++
		}
	}
	return count
}
