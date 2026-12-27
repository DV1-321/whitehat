// Package assess turns a charter, host snapshots and threat feeds into findings.
// Every check is deterministic: the same inputs always give the same findings,
// and every finding names the evidence it rests on. The language model, if one
// is used, only rewords these findings; it never decides them.
package assess

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"whitehat/internal/badaddr"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/feeds"
	"whitehat/internal/hunt"
	"whitehat/internal/router"
	"whitehat/internal/rules"
	"whitehat/internal/scan"
	"whitehat/internal/snapshot"
	"whitehat/internal/usage"
)

// Input is everything one assessment reads.
type Input struct {
	Charter   *charter.Charter
	Snapshots map[string]*snapshot.Snapshot
	// Previous holds, per host, the snapshot before the newest one. When it is
	// not nil, each host's newest snapshot is compared with it. Nil turns the
	// comparison off.
	Previous map[string]*snapshot.Snapshot
	// History holds, per host, every retained snapshot, oldest first. When it
	// is not nil, each host's whole history (and Alerts) is searched for small
	// signs that add up over days. Nil turns the look-back off.
	History map[string][]*snapshot.Snapshot
	// Alerts are the live watch's recorded alerts, for the look-back.
	Alerts []hunt.Alert
	// Scan is the newest network scan (whitehat scan), or nil when there is none.
	Scan             *scan.Scan
	SnapshotProblems []string
	// Rules are the checks the owner added to the built-in ones (internal/rules).
	Rules []rules.Rule
	// Looks are the answers to closer looks that the round kept.
	Looks []Look
	Feeds *feeds.Data
	// Evidence holds, per host whose inventory was compared with the witness
	// copy of its evidence record, the problems found (internal/locker); a
	// host that was compared and is in order has an empty entry.
	Evidence map[string][]string
	// BadAddr is the lists of known attacker addresses (internal/badaddr);
	// nil when they are not downloaded.
	BadAddr *badaddr.List
	// Router is what the agent's round last read from the home router
	// (internal/router); nil when it has not asked it.
	Router *router.Reading
	// PortUse is this computer's record of which of its listening ports other
	// computers use, and since when each administrator is one
	// (internal/usage); nil when there is none. It speaks for the host it
	// names only.
	PortUse *usage.Ledger
	// Closed lists the ports whitehat closed at this computer's firewall
	// because nobody used them (internal/contain); nil when not known.
	Closed []int
	Now    time.Time
	Ctx    context.Context
}

// Finding is one thing that needs a person's attention.
type Finding struct {
	ID             string            `json:"id"`
	Key            string            `json:"key"` // stable across runs: category/host/subject
	Host           string            `json:"host"`
	Category       string            `json:"category"`
	Severity       string            `json:"severity"`
	Title          string            `json:"title"`
	Detail         string            `json:"detail"`
	Recommendation string            `json:"recommendation"`
	Skill          string            `json:"skill,omitempty"`
	Evidence       []string          `json:"evidence"`
	CVEs           []string          `json:"cves,omitempty"`
	KEV            []string          `json:"kev,omitempty"`
	Facts          map[string]string `json:"facts,omitempty"`
	// Substance names what the finding is about, one line for each thing, in
	// words that stay the same from one collection to the next (no dates, no
	// counts). The owner's "I expect this" speaks for these things and for no
	// others (internal/decide, Covers). Empty: the title and detail are it.
	Substance []string `json:"substance,omitempty"`
	// Fixes are what whitehat could do about this finding if a person asks
	// (see internal/remediate). Naming one here changes nothing by itself,
	// and the fix checks the computer again before it acts.
	Fixes []Fix `json:"fixes,omitempty"`
	// FixesPartial: the fixes cover only part of what the finding is about, so
	// all of them done does not make the finding fixed.
	FixesPartial bool `json:"fixes_partial,omitempty"`
	// Risk is the finding's place in the order "fix this first" (risk.go); nil
	// for a finding that is not ranked.
	Risk *Risk `json:"risk,omitempty"`
}

// Fix names one built-in fix: a kind from internal/remediate and the control,
// service, task or startup entry it would act on.
type Fix struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
}

// Evidence is one record a finding relies on, with its provenance.
type Evidence struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // snapshot, charter, kev, epss, osv, msrc, rule
	Summary   string `json:"summary"`
	Source    string `json:"source"`
	Retrieved string `json:"retrieved,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	License   string `json:"license,omitempty"`
}

// Check records that something was examined, and how it came out.
type Check struct {
	Host   string `json:"host"`
	Name   string `json:"name"`
	Status string `json:"status"` // pass, fail, skip
	Note   string `json:"note,omitempty"`
}

// Result is the outcome of one assessment.
type Result struct {
	Environment string              `json:"environment"`
	GeneratedAt time.Time           `json:"generated_at"`
	Charter     *charter.Charter    `json:"-"`
	Findings    []Finding           `json:"findings"`
	Evidence    map[string]Evidence `json:"evidence"`
	Checks      []Check             `json:"checks"`
	Asks        []Ask               `json:"asks,omitempty"`
	// Habits are things that happen regularly, measured so that the agent's
	// round can say when one changes; HabitHosts are the hosts they were
	// read on (internal/agent, habits.go).
	Habits      []Habit                 `json:"habits,omitempty"`
	HabitHosts  []string                `json:"habit_hosts,omitempty"`
	Changes     map[string]*HostChanges `json:"changes,omitempty"`
	Coverage    []string                `json:"coverage"`
	Hosts       map[string]*HostView    `json:"-"`
	Notes       map[string]*CVENote     `json:"-"`
	ThreatBrief []feeds.KEVEntry        `json:"threat_brief,omitempty"`
	Feeds       []FeedStatus            `json:"feeds"`
}

// FeedStatus summarizes one feed for the report.
type FeedStatus struct {
	Source    string    `json:"source"`
	FetchedAt time.Time `json:"fetched_at"`
	SHA256    string    `json:"sha256"`
	License   string    `json:"license"`
	URL       string    `json:"url"`
	Stale     bool      `json:"stale"`
	Note      string    `json:"note,omitempty"`
}

// Counts tallies findings by severity.
func (r *Result) Counts() map[string]int {
	c := map[string]int{}
	for _, f := range r.Findings {
		c[f.Severity]++
	}
	return c
}

// FindingByID looks up a finding.
func (r *Result) FindingByID(id string) (Finding, bool) {
	for _, f := range r.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

var sevRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

// SevRank orders severities.
func SevRank(s string) int { return sevRank[s] }

var critRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

func maxSev(a, b string) string {
	if sevRank[b] > sevRank[a] {
		return b
	}
	return a
}

func lowerSev(s string) string {
	switch s {
	case "critical":
		return "high"
	case "high":
		return "medium"
	case "medium":
		return "low"
	}
	return "info"
}

// bump raises a severity one level on a critical host, up to the given cap.
func bump(sev, hostCrit, capSev string) string {
	if hostCrit != "critical" {
		return sev
	}
	up := map[string]string{"info": "low", "low": "medium", "medium": "high", "high": "critical", "critical": "critical"}[sev]
	if sevRank[up] > sevRank[capSev] {
		return capSev
	}
	return up
}

type run struct {
	in    Input
	res   *Result
	ctx   context.Context
	addrs map[string]string // address -> host of the charter (ssh.go)
}

// Look is the answer a host gave to a closer look the agent's round asked
// for (collect.Looks), kept by the round after the inventory that carried it
// is no longer the newest.
type Look struct {
	Host, Name string
	At         time.Time
	Rows       []map[string]string
}

// Ask is a closer look this assessment would like a host to take. The
// assessment asks nobody: the round reads this and writes the request
// (internal/agent, looks.go).
type Ask struct {
	Host string `json:"host"`
	Look string `json:"look"`
	Why  string `json:"why"`
}

// look returns the answer to a closer look: from the host's newest inventory
// when that carries it, else the one the round kept.
func (r *run) look(host, name string) (time.Time, []map[string]string, bool) {
	table := "look_" + name
	if s := r.in.Snapshots[host]; s != nil && s.Has(table) {
		return s.CollectedAt, s.Rows(table), true
	}
	for _, l := range r.in.Looks {
		if l.Host == host && l.Name == name {
			return l.At, l.Rows, true
		}
	}
	return time.Time{}, nil, false
}

// ask notes a closer look for the round to request, when the host has a
// collector that can take it.
func (r *run) ask(host, name, why string) bool {
	s := r.in.Snapshots[host]
	if s == nil {
		return false
	}
	if _, ok := collect.LookFor(name, s.Platform); !ok {
		return false
	}
	for _, a := range r.res.Asks {
		if a.Host == host && a.Look == name {
			return true
		}
	}
	r.res.Asks = append(r.res.Asks, Ask{Host: host, Look: name, Why: why})
	return true
}

// Run performs the assessment.
func Run(in Input) *Result {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	ctx := in.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if in.Feeds == nil {
		in.Feeds = &feeds.Data{OSVZips: map[string]string{}, Metas: map[string]feeds.Meta{}}
	}
	if in.Snapshots == nil {
		in.Snapshots = map[string]*snapshot.Snapshot{}
	}
	r := &run{in: in, ctx: ctx, res: &Result{
		Environment: in.Charter.Environment,
		GeneratedAt: in.Now,
		Charter:     in.Charter,
		Evidence:    map[string]Evidence{},
		Hosts:       map[string]*HostView{},
		Notes:       map[string]*CVENote{},
	}}
	for _, s := range in.Snapshots {
		sanitize(s)
	}
	for _, s := range in.Previous {
		sanitize(s)
	}
	// The history is read by the comparison and the device list as well as
	// the look-back.
	for _, list := range in.History {
		for _, s := range list {
			sanitize(s)
		}
	}
	for _, l := range in.Looks {
		for _, row := range l.Rows {
			for k, v := range row {
				row[k] = feeds.Clean(v)
			}
		}
	}
	r.evidenceCharter()
	r.feedStatus()
	r.coverage()
	for _, h := range in.Charter.Hosts {
		s := in.Snapshots[h.Name]
		v := r.hostView(h, s)
		r.res.Hosts[h.Name] = v
		if s == nil {
			// A host without a collector is still seen from outside.
			if h.Collector == "none" {
				r.outside(h, &snapshot.Snapshot{}, v)
				r.sshProbe(h, &snapshot.Snapshot{})
			}
			continue
		}
		// A phone is read over adb, not by osquery: its snapshot has other
		// tables and other checks. A snapshot of the wrong kind for its host
		// is not assessed at all.
		phone, adb := s.Platform == "android", h.Collector == "adb"
		cluster, k8s := s.Platform == collect.K8sPlatform, h.Collector == "k8s"
		if phone || adb || cluster || k8s {
			if phone && adb {
				r.android(h, s, v)
				r.custom(h, s)
				r.outside(h, s, v)
			} else if cluster && k8s {
				r.kubernetes(h, s, v)
				r.custom(h, s)
			} else {
				r.check(h.Name, "platform", "fail", "the newest snapshot is for "+s.Platform+", which does not fit this host in the charter")
				r.cover(fmt.Sprintf("The newest snapshot for %s is a %s one, but the charter says os %s with collector %s; it was not assessed (%s).", h.Name, s.Platform, h.OS, h.Collector, s.File))
				// Not assessed must never mean "nothing found": a host that
				// sends the wrong kind of inventory would hide everything
				// else about itself that way.
				r.add(Finding{
					Key: "coverage/" + h.Name + "/wrong-platform", Host: h.Name, Category: "coverage", Severity: "high",
					Title:          fmt.Sprintf("The newest inventory of %s is of the wrong kind, so %s was not checked", h.Name, h.Name),
					Detail:         fmt.Sprintf("The charter says %s runs %s and is read with the collector %s, but its newest inventory says it is a %s system. whitehat ran none of its checks on it: nothing about %s in this report is current. A mistake when copying files can cause this. So can a host that was tampered with and now sends a false inventory.", h.Name, h.OS, h.Collector, s.Platform, h.Name),
					Recommendation: "Look at the file " + s.File + " in the inventory folder. If it was filed under the wrong host name, move or delete it and collect again. If you did not put it there, treat " + h.Name + " as possibly tampered with.",
					Evidence:       []string{r.ruleEv("inventory-fits-host", "an inventory must be of the system and collector the charter names for its host", "whitehat")},
				})
			}
			continue
		}
		r.collectorIntegrity(h, s)
		r.exposure(h, s, v)
		r.builtPrograms(h, s)
		r.builtModules(h, s)
		switch s.Platform {
		case "windows":
			r.installedPrograms(h, s)
			r.windowsUpdates(h, s, v)
			r.windowsDotNet(h, s)
			r.windowsProtection(h, s, v)
			r.windowsFirewall(h, s)
			r.windowsEvents(h, s)
			r.windowsBanner(h, s)
			r.windowsEncryption(h, s)
			r.windowsTunnels(h, s)
		case "linux":
			r.lifecycle(h, s, v)
			r.packageVulns(h, s, v)
			r.pendingUpdates(h, s, v)
			r.kernelReboot(h, s, v)
			r.kernelCmdline(h, s)
			r.kernelSysctl(h, s)
			r.secureBoot(h, s)
			r.keyFiles(h, s)
			r.linuxEncryption(h, s)
			r.linuxTunnels(h, s)
			r.containers(h, s)
			r.linuxFirewall(h, s)
		default:
			if s.Platform == "darwin" {
				r.macFirewall(h, s)
				r.check(h.Name, "platform", "skip", "missing macOS updates, installed programs with published weaknesses and the SSH server's settings are not checked on a Mac in this version")
				break
			}
			r.check(h.Name, "platform", "skip", "only the checks that fit every system are made for "+s.Platform+" in this version")
		}
		r.antivirusInUse(h, s, v)
		r.sshAccess(h, s)
		r.hardening(h, s)
		if s.Platform == "windows" {
			r.secureBoot(h, s)
		}
		r.autostart(h, s)
		r.decoys(h, s)
		r.decoyEvents(h, s)
		r.evidenceRecord(h, s)
		r.alarmTest(h, s)
		r.restoreTest(h, s)
		r.knownBad(h, s)
		r.unusedPorts(h, s)
		r.unusedAdmins(h, s)
		r.backups(h, s)
		r.bitlockerKey(h, s)
		r.controlledFolders(h, s)
		r.changes(h, s)
		r.custom(h, s)
		r.outside(h, s, v)
		r.sshProbe(h, s)
		r.firewallOutside(h, s)
	}
	r.neighbours()
	r.homeRouter()
	r.patterns()
	r.threatBrief()
	r.finish()
	return r.res
}

// sanitize replaces control characters (line breaks included) in everything a
// snapshot carries. Host data is untrusted: these strings end up in reports
// and in the model's input, where a line break could start a heading, a fake
// finding or a new instruction.
func sanitize(s *snapshot.Snapshot) {
	s.Osquery.Version, s.Osquery.Path = feeds.Clean(s.Osquery.Version), feeds.Clean(s.Osquery.Path)
	s.Collector.Version, s.Collector.User = feeds.Clean(s.Collector.Version), feeds.Clean(s.Collector.User)
	for i := range s.Warnings {
		s.Warnings[i] = feeds.Clean(s.Warnings[i])
	}
	for name, t := range s.Tables {
		t.Error = feeds.Clean(t.Error)
		for _, row := range t.Rows {
			for k, v := range row {
				row[k] = feeds.Clean(v)
			}
		}
		s.Tables[name] = t
	}
}

func (r *run) add(f Finding) {
	f.Evidence = uniq(f.Evidence)
	f.CVEs = uniq(f.CVEs)
	f.KEV = uniq(f.KEV)
	if s := r.in.Snapshots[f.Host]; strings.HasPrefix(f.Key, "firewall/") && s != nil && s.Platform == "windows" {
		f.Fixes = append(f.Fixes, Fix{"control", "firewall-on"}, Fix{"control", "firewall-inbound"})
	}
	for _, id := range f.Evidence {
		if _, ok := r.res.Evidence[id]; !ok {
			panic("finding " + f.Key + " cites unknown evidence " + id)
		}
	}
	r.res.Findings = append(r.res.Findings, f)
}

func (r *run) check(host, name, status, note string) {
	r.res.Checks = append(r.res.Checks, Check{Host: host, Name: name, Status: status, Note: note})
}

func (r *run) cover(note string) {
	for _, c := range r.res.Coverage {
		if c == note {
			return
		}
	}
	r.res.Coverage = append(r.res.Coverage, note)
}

func (r *run) evidence(e Evidence) string {
	if _, ok := r.res.Evidence[e.ID]; !ok {
		r.res.Evidence[e.ID] = e
	}
	return e.ID
}

func (r *run) snapEv(s *snapshot.Snapshot, table string) string {
	t := s.Tables[table]
	summary := fmt.Sprintf("%s on %s, collected %s (%d rows)", table, s.Host, s.CollectedAt.Format("2006-01-02 15:04 UTC"), len(t.Rows))
	if t.Source == "apt-simulation" {
		summary = fmt.Sprintf("apt-get simulation on %s, collected %s", s.Host, s.CollectedAt.Format("2006-01-02 15:04 UTC"))
	}
	return r.evidence(Evidence{
		ID: "snap:" + s.Host + ":" + table, Kind: "snapshot", Summary: summary,
		Source: s.File, Retrieved: s.CollectedAt.Format(time.RFC3339), SHA256: s.SHA256,
	})
}

func (r *run) evidenceCharter() {
	c := r.in.Charter
	for _, sec := range []string{"hosts", "crown-jewels", "expected-listeners", "rules"} {
		r.evidence(Evidence{
			ID: "charter:" + sec, Kind: "charter", Summary: "CHARTER.md, section " + strings.ReplaceAll(sec, "-", " "),
			Source: c.Path, SHA256: c.SHA256,
		})
	}
}

// feedEv records evidence from a stored feed. metaKey is the feed's source key
// (kev, epss, osv/Debian, msrc/2026-Nov) and evID the evidence identifier.
func (r *run) feedEv(metaKey, evID, summary string) string {
	m := r.in.Feeds.Metas[metaKey]
	ret := ""
	if !m.FetchedAt.IsZero() {
		ret = m.FetchedAt.Format(time.RFC3339)
	}
	return r.evidence(Evidence{
		ID: evID, Kind: strings.SplitN(metaKey, "/", 2)[0], Summary: summary,
		Source: m.URL, Retrieved: ret, SHA256: m.SHA256, License: m.License,
	})
}

func (r *run) ruleEv(id, summary, source string) string {
	return r.evidence(Evidence{ID: "rule:" + id, Kind: "rule", Summary: summary, Source: source})
}

func (r *run) kevEv(cve string) (string, bool) {
	e, ok := r.in.Feeds.KEV.Get(cve)
	if !ok {
		return "", false
	}
	s := fmt.Sprintf("%s: %s %s, %q, added %s", e.CVE, e.Vendor, e.Product, e.Name, e.DateAdded)
	if strings.EqualFold(e.Ransomware, "Known") {
		s += "; known ransomware use"
	}
	return r.feedEv("kev", "kev:"+e.CVE, s), true
}

func (r *run) epssEv(cve string) (string, feeds.EPSSScore, bool) {
	sc, ok := r.in.Feeds.EPSS.Get(cve)
	if !ok {
		return "", sc, false
	}
	date := ""
	if r.in.Feeds.EPSS != nil {
		date = r.in.Feeds.EPSS.ScoreDate
	}
	return r.feedEv("epss", "epss:"+cve, fmt.Sprintf("%s: EPSS %.3f (percentile %.3f) as of %s", cve, sc.Score, sc.Percentile, date)), sc, true
}

func (r *run) finish() {
	res := r.res
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		ha, _ := r.in.Charter.Host(a.Host)
		hb, _ := r.in.Charter.Host(b.Host)
		if critRank[ha.Criticality] != critRank[hb.Criticality] {
			return critRank[ha.Criticality] > critRank[hb.Criticality]
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Key < b.Key
	})
	for i := range res.Findings {
		res.Findings[i].ID = fmt.Sprintf("F-%03d", i+1)
	}
	r.rank()
	sort.SliceStable(res.Checks, func(i, j int) bool {
		if res.Checks[i].Host != res.Checks[j].Host {
			return res.Checks[i].Host < res.Checks[j].Host
		}
		return res.Checks[i].Name < res.Checks[j].Name
	})
	// Knowledge notes for every CVE a finding names.
	for _, f := range res.Findings {
		for _, c := range f.CVEs {
			n := r.note(c)
			n.Findings = append(n.Findings, f.ID)
		}
	}
	for _, k := range res.ThreatBrief {
		r.note(k.CVE)
	}
}

func uniq(in []string) []string {
	if len(in) == 0 {
		return in
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func listLimit(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + fmt.Sprintf(", and %d more", len(items)-n)
}

// A Habit is something that happens regularly between two hosts of the
// charter, as one inventory shows it. The assessment only measures; the
// agent's round remembers and compares.
type Habit struct {
	Key     string    `json:"key"`
	Host    string    `json:"host"`  // the host it was read on
	About   string    `json:"about"` // what it is, in whitehat's own words
	PerHour float64   `json:"per_hour"`
	Last    time.Time `json:"last"` // the last time it happened
	At      time.Time `json:"at"`   // when the inventory was collected
}
