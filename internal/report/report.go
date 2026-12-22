// Package report writes the assessment to the environment folder as Markdown:
// the report itself, a machine-readable copy, one model file per host and one
// knowledge note per CVE that matters here. These files are the agent's local
// database; they are regenerated on every run and never sent anywhere.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"whitehat/internal/assess"
	"whitehat/internal/llm"
	"whitehat/internal/pdf"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// Options say where to look for remediation skills and whether to write PDF
// copies of the report.
type Options struct {
	SkillDirs []string
	PDF       bool
}

// InitialName is the extra copy kept of an environment's first report.
const InitialName = "initial-assessment"

// Write saves every output and returns the paths written, report first.
func Write(env string, res *assess.Result, sum *llm.Summary, opt Options) ([]string, error) {
	for _, d := range []string{"reports", "model", "knowledge"} {
		if err := safefile.MkdirAll(filepath.Join(env, d), 0o750); err != nil {
			return nil, err
		}
	}
	// The first assessment of an environment is its baseline: it gets its own
	// title and a copy under a fixed name, so it is easy to find later.
	earlier, _ := filepath.Glob(filepath.Join(env, "reports", "*-findings.json"))
	initial := len(earlier) == 0
	// Files are named by the minute. An assessment made in the same minute as
	// another one (the look after a fix that took seconds) takes the next
	// free minute for its name, so that it does not write over the one that
	// found what was fixed: undoing the fix reads that one. The time inside
	// the file stays the true one, and that is what orders assessments.
	at := res.GeneratedAt.UTC()
	stamp := at.Format("2006-01-02T1504Z")
	for i := 0; i < 60; i++ {
		if _, err := os.Lstat(filepath.Join(env, "reports", stamp+"-findings.json")); err != nil {
			break
		}
		at = at.Add(time.Minute)
		stamp = at.Format("2006-01-02T1504Z")
	}
	skills := loadSkills(opt.SkillDirs)
	var paths []string

	text := reportMarkdown(res, sum, skills, initial, Fixed(env, res.Findings))
	title := strings.TrimPrefix(strings.SplitN(text, "\n", 2)[0], "# ")
	names := []string{stamp + "-report"}
	if initial {
		names = append(names, InitialName)
	}
	for _, name := range names {
		p := filepath.Join(env, "reports", name)
		if err := writeFile(p+".md", text); err != nil {
			return nil, err
		}
		paths = append(paths, p+".md")
		if opt.PDF {
			if err := safefile.Write(p+".pdf", pdf.FromMarkdown(text, title), 0o640); err != nil {
				return nil, err
			}
			paths = append(paths, p+".pdf")
		}
	}

	jp := filepath.Join(env, "reports", stamp+"-findings.json")
	js, _ := json.MarshalIndent(struct {
		*assess.Result
		Summary *llm.Summary `json:"model_summary,omitempty"`
	}{res, sum}, "", " ")
	if err := writeFile(jp, string(js)+"\n"); err != nil {
		return nil, err
	}
	paths = append(paths, jp)

	hosts := make([]string, 0, len(res.Hosts))
	for h := range res.Hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		p := filepath.Join(env, "model", h+".md")
		if err := writeFile(p, hostMarkdown(res, res.Hosts[h])); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	cves := make([]string, 0, len(res.Notes))
	for c := range res.Notes {
		cves = append(cves, c)
	}
	sort.Strings(cves)
	for _, c := range cves {
		if !assess.ValidNoteID(c) {
			continue // the identifier is the file name; never write an odd one
		}
		p := filepath.Join(env, "knowledge", c+".md")
		if err := writeFile(p, noteMarkdown(res, res.Notes[c])); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

func writeFile(p, s string) error {
	return safefile.Write(p, []byte(s), 0o640)
}

type skill struct {
	name, status, path string
}

func loadSkills(dirs []string) map[string]skill {
	out := map[string]skill{}
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			p := filepath.Join(d, e.Name(), "SKILL.md")
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			sk := skill{name: e.Name(), status: "draft", path: p}
			sc := bufio.NewScanner(f)
			for i := 0; sc.Scan() && i < 30; i++ {
				if k, v, ok := strings.Cut(sc.Text(), ":"); ok && strings.TrimSpace(k) == "status" {
					sk.status = strings.TrimSpace(v)
				}
			}
			f.Close()
			if _, seen := out[sk.name]; !seen { // the environment's own skills win
				out[sk.name] = sk
			}
		}
	}
	return out
}

// fixed: the findings whitehat fixed since their host was last collected, by
// key (see settle). The assessment still lists them, because it read the
// inventory from before the fix; the report says so at each one.
func reportMarkdown(res *assess.Result, sum *llm.Summary, skills map[string]skill, initial bool, fixed map[string]time.Time) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	c := res.Counts()
	if initial {
		w("# Initial assessment: %s\n\n", res.Environment)
	} else {
		w("# Security report: %s\n\n", res.Environment)
	}
	w("Generated %s by whitehat. This report recommends; nothing was changed on any host.\n\n", res.GeneratedAt.UTC().Format("2006-01-02 15:04 UTC"))
	if initial {
		w("This is the first assessment of this environment. It is the baseline: it shows the state the hosts were in when whitehat was installed, and later reports say what is new and what was resolved since. A copy is kept as `reports/%s.md`.\n\n", InitialName)
	}

	// The computed summary always comes first: it cannot be talked into
	// anything. The model's wording, when accepted, is an extra.
	w("## Summary\n\n%s\n\n", md(deterministicSummary(res)))
	if sum != nil && sum.Accepted {
		w("**In plain English** (written by the local model %s): %s\n\n", md(sum.Model), md(sum.Text))
		w("*The agent checked that every sentence above cites findings below and that every number, version, CVE and host name in it comes from those findings. It cannot check the wording itself; where the two differ, the findings are right.*\n\n")
	} else if sum != nil {
		w("*The local model's summary (%s) was not used: %s.*\n\n", md(sum.Model), md(oneLine(sum.Reason, 300)))
	}
	w("| Critical | High | Medium | Low | Info |\n|---|---|---|---|---|\n| %d | %d | %d | %d | %d |\n\n", c["critical"], c["high"], c["medium"], c["low"], c["info"])
	if len(fixed) > 0 {
		w("%s counted above whitehat has fixed since the host was last read. The inventory this assessment read is from before the fix, so the finding is still listed; each is marked below, and the next collection from the host confirms it.\n\n", plural(len(fixed), "finding", "findings"))
	}

	w("## Hosts\n\n| Host | Role | Criticality | Inventory | Findings |\n|---|---|---|---|---|\n")
	for _, h := range res.Charter.Hosts {
		v := res.Hosts[h.Name]
		inv := "none"
		if v != nil && !v.Collected.IsZero() {
			inv = v.Collected.UTC().Format("2006-01-02 15:04")
		}
		n := 0
		for _, f := range res.Findings {
			if f.Host == h.Name {
				n++
			}
		}
		w("| [%s](../model/%s.md) | %s | %s | %s | %d |\n", h.Name, h.Name, esc(h.Role), h.Criticality, inv, n)
	}
	w("\n")

	w("## Findings\n\n")
	if len(res.Findings) == 0 {
		w("No findings.\n\n")
	} else {
		w("| ID | Severity | Host | Finding |\n|---|---|---|---|\n")
		for _, f := range res.Findings {
			title := cell(f.Title)
			if _, ok := fixed[f.Key]; ok {
				title += " (fixed by whitehat, to be confirmed)"
			}
			w("| [%s](#%s) | %s | %s | %s |\n", f.ID, strings.ToLower(f.ID), f.Severity, f.Host, title)
		}
		w("\n")
		for _, f := range res.Findings {
			w("### %s\n\n", f.ID)
			w("**%s** · %s · %s\n\n", md(f.Title), f.Severity, f.Host)
			if at, ok := fixed[f.Key]; ok {
				w("**Fixed by whitehat %s.** The fix's own check confirmed it. This assessment read an inventory from before the fix; the next collection from %s confirms it for good, or brings the finding back.\n\n", at.UTC().Format("2006-01-02 15:04 UTC"), md(f.Host))
			}
			w("%s\n\n", mdBlock(f.Detail))
			w("**What to do:** %s\n\n", mdBlock(f.Recommendation))
			if f.Skill != "" {
				if sk, ok := skills[f.Skill]; ok {
					state := "draft: review it before use"
					if sk.status == "approved" {
						state = "approved"
					}
					w("**Skill:** `%s` (%s)\n\n", f.Skill, state)
				} else {
					w("**Skill:** `%s` (not installed)\n\n", f.Skill)
				}
			}
			if len(f.KEV) > 0 {
				w("**Known exploited:** %s\n\n", strings.Join(links(f.KEV), ", "))
			}
			w("**Evidence:** %s\n\n", strings.Join(codeList(f.Evidence), ", "))
		}
	}

	if len(res.ThreatBrief) > 0 {
		w("## Watch list\n\n")
		w("Added to CISA's known-exploited list in the last 30 days, for products these hosts run, but not matched to a vulnerable version here. Check whether they apply.\n\n")
		w("| CVE | Product | Added | Vulnerability |\n|---|---|---|---|\n")
		for _, k := range res.ThreatBrief {
			w("| [%s](../knowledge/%s.md) | %s %s | %s | %s |\n", md(k.CVE), k.CVE, cell(k.Vendor), cell(k.Product), md(k.DateAdded), cell(k.Name))
		}
		w("\n")
	}

	if res.Changes != nil {
		w("## Changes since the previous snapshot\n\n")
		w("Each host's newest snapshot compared with the one before it. The full list for a host is in its model file.\n\n")
		w("| Host | Compared with | Added | Removed | Changed | To review |\n|---|---|---|---|---|---|\n")
		for _, h := range res.Charter.Hosts {
			hc := res.Changes[h.Name]
			if hc == nil {
				continue
			}
			n := map[string]int{}
			for _, c := range hc.Changes {
				n[c.Kind]++
			}
			review := "nothing"
			if len(hc.Review) > 0 {
				review = strings.Join(hc.Review, ", ")
			}
			w("| [%s](../model/%s.md) | %s | %d | %d | %d | %s |\n", h.Name, h.Name, hc.From.UTC().Format("2006-01-02 15:04"), n["added"], n["removed"], n["changed"], cell(review))
		}
		w("\n")
	}

	w("## What was checked\n\n| Host | Check | Result | Note |\n|---|---|---|---|\n")
	for _, ch := range res.Checks {
		w("| %s | %s | %s | %s |\n", ch.Host, ch.Name, ch.Status, cell(oneLine(ch.Note, 160)))
	}
	w("\n## What was not checked\n\n")
	for _, cv := range res.Coverage {
		w("- %s\n", md(cv))
	}
	w("\n## Threat data used\n\n| Source | Fetched | SHA-256 | License | Note |\n|---|---|---|---|---|\n")
	for _, f := range res.Feeds {
		fetched := "-"
		if !f.FetchedAt.IsZero() {
			fetched = f.FetchedAt.UTC().Format("2006-01-02 15:04")
		}
		w("| %s | %s | `%s` | %s | %s |\n", f.Source, fetched, short(f.SHA256), cell(f.License), cell(f.Note))
	}
	w("\n## Evidence\n\nEach finding above cites these records. Snapshots and the charter are files in this environment folder; feed records come from the downloads listed above.\n\n")
	w("| ID | What it says | Source | Retrieved | SHA-256 |\n|---|---|---|---|---|\n")
	ids := make([]string, 0, len(res.Evidence))
	for id := range res.Evidence {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		e := res.Evidence[id]
		w("| `%s` | %s | %s | %s | `%s` |\n", id, cell(oneLine(e.Summary, 200)), esc(sourceLabel(e.Source)), e.Retrieved, short(e.SHA256))
	}
	return b.String()
}

func deterministicSummary(res *assess.Result) string {
	c := res.Counts()
	if len(res.Findings) == 0 {
		return "No findings. See What was checked and What was not checked below."
	}
	var urgent []string
	for _, f := range res.Findings {
		if f.Severity == "critical" || f.Severity == "high" {
			urgent = append(urgent, fmt.Sprintf("%s (%s)", f.Title, f.ID))
		}
	}
	s := fmt.Sprintf("%d findings: %d critical, %d high, %d medium, %d low.", len(res.Findings), c["critical"], c["high"], c["medium"], c["low"])
	if len(urgent) > 0 {
		max := 5
		if len(urgent) < max {
			max = len(urgent)
		}
		s += " Start with: " + strings.Join(urgent[:max], "; ") + "."
		if len(urgent) > max {
			s += fmt.Sprintf(" %d more are critical or high.", len(urgent)-max)
		}
	}
	return s
}

func hostMarkdown(res *assess.Result, v *assess.HostView) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("---\nhost: %s\nos: %s\ncriticality: %s\n", v.Name, v.OS, v.Criticality)
	if !v.Collected.IsZero() {
		w("collected: %s\nsnapshot_sha256: %s\nosquery: %s\n", v.Collected.UTC().Format(time.RFC3339), v.SnapshotSHA, v.OsqueryVersion)
	}
	w("updated: %s\n---\n\n", res.GeneratedAt.UTC().Format(time.RFC3339))
	w("# %s\n\n%s\n\n", v.Name, esc(v.Role))
	if v.Collected.IsZero() {
		w("No inventory has been collected for this host yet.\n")
		return b.String()
	}
	w("## System\n\n")
	item := func(k, val string) {
		if strings.TrimSpace(val) != "" {
			w("- %s: %s\n", k, md(val))
		}
	}
	item("Operating system", strings.TrimSpace(v.OSName+" "+v.OSVersion))
	item("Windows build", v.WindowsBuild)
	item("Microsoft product name", v.Product)
	item("Proxmox VE", v.ProxmoxVersion)
	item("Kernel", v.Kernel)
	item("Kernel arguments", v.KernelArgs)
	item("Architecture", v.Arch)
	if v.UptimeDays > 0 {
		item("Uptime", fmt.Sprintf("%.1f days", v.UptimeDays))
	}
	item("Secure Boot", v.SecureBoot)
	w("\n## Software\n\n")
	item("Packages or programs", fmt.Sprint(v.Packages))
	if v.VulnFixable+v.VulnUnfixed+v.VulnLow > 0 {
		item("Packages with advisories", fmt.Sprintf("%d with fixes available, %d without a fix yet, %d known-exploited; %d minor issues the distribution does not plan to fix", v.VulnFixable, v.VulnUnfixed, v.VulnKEV, v.VulnLow))
	}
	if v.Pending > 0 || v.AptListsAge != "" {
		item("Pending updates", fmt.Sprintf("%d (%d from security repositories)", v.Pending, v.PendingSecurity))
		item("Package lists refreshed", v.AptListsAge+" before collection")
	}
	if len(v.Containers) > 0 {
		item("Containers", strings.Join(v.Containers, "; "))
	}
	if len(v.Antivirus)+len(v.KernelGuard)+len(v.SecurityCenter)+len(v.Encryption) > 0 {
		w("\n## Protection\n\n")
		for _, s := range v.Antivirus {
			w("- Antivirus: %s\n", md(s))
		}
		for _, s := range v.SecurityCenter {
			w("- %s\n", md(s))
		}
		for _, s := range v.KernelGuard {
			w("- %s\n", md(s))
		}
		for _, s := range v.Encryption {
			w("- %s\n", md(s))
		}
	}
	w("\n## Network\n\n")
	if len(v.Listeners) == 0 {
		w("No listeners reachable from other machines.\n")
	} else {
		w("Listeners reachable from other machines (loopback-only ports are left out):\n\n| Port | Proto | Address | Scope | Process | Program file | In charter |\n|---|---|---|---|---|---|---|\n")
		for _, l := range v.Listeners {
			w("| %d | %s | %s | %s | %s | %s | %s |\n", l.Port, l.Proto, cell(l.Address), l.Scope, cell(l.Process), cell(l.Path), map[bool]string{true: "yes", false: "no"}[l.Expected])
		}
	}
	if len(v.Outside) > 0 {
		w("\nSeen from outside (network scan):\n\n")
		for _, o := range v.Outside {
			w("- %s\n", md(o))
		}
	}
	if len(v.Tunnels) > 0 {
		w("\nTunnel software found: %s. Add the ones you rely on to the charter's Crown jewels as kind `tunnel`.\n", md(strings.Join(v.Tunnels, ", ")))
	}
	w("\n## Accounts\n\n")
	item("Local accounts", fmt.Sprint(v.Accounts))
	item("Administrators", strings.Join(v.Admins, ", "))
	if hc := res.Changes[v.Name]; hc != nil {
		w("\n## Changes since %s\n\n", hc.From.UTC().Format("2006-01-02 15:04 UTC"))
		if len(hc.Changes) == 0 {
			w("Nothing that the agent compares has changed.\n")
		}
		for i, c := range hc.Changes {
			if i == maxChangeLines {
				w("- and %d more; the findings file in reports/ has all of them\n", len(hc.Changes)-i)
				break
			}
			w("- %s\n", md(oneLine(c.Line(), 300)))
		}
		if len(hc.NotCompared) > 0 {
			w("\nNot compared, because one of the two snapshots lacks the table: %s.\n", md(strings.Join(hc.NotCompared, ", ")))
		}
	}
	w("\n## Findings\n\n")
	n := 0
	for _, f := range res.Findings {
		if f.Host == v.Name {
			w("- %s (%s): %s\n", f.ID, f.Severity, md(f.Title))
			n++
		}
	}
	if n == 0 {
		w("None.\n")
	}
	return b.String()
}

// maxChangeLines caps the change list in a host's model file.
const maxChangeLines = 200

func noteMarkdown(res *assess.Result, n *assess.CVENote) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("---\ncve: %s\nknown_exploited: %t\n", n.CVE, n.KEV != nil)
	if n.EPSS != nil {
		w("epss: %.5f\nepss_percentile: %.5f\n", n.EPSS.Score, n.EPSS.Percentile)
	}
	w("hosts: [%s]\nfindings: [%s]\nupdated: %s\nsources:\n", strings.Join(n.Hosts, ", "), strings.Join(n.Findings, ", "), res.GeneratedAt.UTC().Format(time.RFC3339))
	for _, f := range res.Feeds {
		use := (f.Source == "kev" && n.KEV != nil) || (f.Source == "epss" && n.EPSS != nil) || (f.Source == "ssvc" && n.SSVC != nil)
		for _, m := range n.MSRC {
			use = use || f.Source == "msrc/"+m.Month
		}
		for _, o := range n.OSV {
			use = use || f.Source == "osv/"+strings.SplitN(o.Ecosystem, ":", 2)[0]
		}
		if use {
			w("  - source: %s\n    url: %s\n    retrieved: %s\n    sha256: %s\n    license: %q\n", f.Source, f.URL, f.FetchedAt.UTC().Format(time.RFC3339), f.SHA256, f.License)
		}
	}
	w("---\n\n# %s\n\n", n.CVE)
	if k := n.KEV; k != nil {
		w("## Known exploited (CISA KEV)\n\n- %s %s: %s\n- Added %s", md(k.Vendor), md(k.Product), md(k.Name), md(k.DateAdded))
		if k.DueDate != "" {
			w(", federal due date %s", md(k.DueDate))
		}
		w("\n")
		if strings.EqualFold(k.Ransomware, "Known") {
			w("- Known to be used in ransomware campaigns\n")
		}
		if k.ShortDescription != "" {
			w("- %s\n", md(oneLine(k.ShortDescription, 600)))
		}
		w("\n")
	}
	if n.EPSS != nil {
		w("## Exploit prediction (FIRST EPSS)\n\n%.1f%% estimated chance of exploitation in the next 30 days (higher than %.1f%% of scored CVEs).\n\n", n.EPSS.Score*100, n.EPSS.Percentile*100)
	}
	if s := n.SSVC; s != nil {
		w("## CISA's assessment (SSVC)\n\n")
		switch s.Exploitation {
		case "active":
			w("- Exploitation: seen in real attacks\n")
		case "poc":
			w("- Exploitation: a public proof of concept exists\n")
		case "none":
			w("- Exploitation: none known when CISA looked\n")
		}
		switch s.Automatable {
		case "yes":
			w("- An attack on it can be automated\n")
		case "no":
			w("- An attack on it cannot be automated\n")
		}
		if s.Impact != "" {
			w("- What an attacker gains: %s control\n", s.Impact)
		}
		w("\n")
	}
	if len(n.MSRC) > 0 {
		w("## Microsoft\n\n")
		for _, m := range n.MSRC {
			ex := ""
			if m.Exploited {
				ex = ", marked exploited"
			}
			w("- %s release: %s (%s%s), fixed by KB%s\n", md(m.Month), md(m.Title), md(m.Severity), ex, md(m.KB))
		}
		w("\n")
	}
	if len(n.OSV) > 0 {
		w("## Distribution advisories (OSV)\n\n")
		for _, o := range n.OSV {
			fixed := "no fixed version yet"
			if o.Fixed != "" {
				fixed = "fixed in " + o.Fixed
			}
			w("- %s: %s in %s, %s", md(o.ID), md(o.Package), md(o.Ecosystem), md(fixed))
			if o.Urgency != "" {
				w(" (urgency: %s)", md(o.Urgency))
			}
			if o.Summary != "" {
				w(". %s", md(oneLine(o.Summary, 200)))
			}
			w("\n")
		}
		w("\n")
	}
	if len(n.Hosts) > 0 {
		w("## Affects\n\n%s\n", strings.Join(n.Hosts, ", "))
	}
	return b.String()
}

// md makes one piece of text safe to place inline in a Markdown file. Text in
// reports comes partly from hosts and feeds (process names, package names,
// advisory titles), which the agent treats as untrusted. Line breaks become
// spaces, so nothing can start a heading or a list; brackets and angle
// brackets are escaped, so nothing can become a link, an image or HTML; and
// "://" is written with an entity, so a bare address is not turned into a link.
func md(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	return mdEscaper.Replace(s)
}

var mdEscaper = strings.NewReplacer(`\`, `\\`, "[", `\[`, "]", `\]`, "<", "&lt;", "://", ":&#47;/")

// mdBlock does the same for text the agent composed with its own line breaks
// (the "- " lists in a finding's detail): each line is made safe on its own.
func mdBlock(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = md(l)
	}
	return strings.Join(lines, "\n")
}

// cell is md for a table cell.
func cell(s string) string { return esc(md(s)) }

func esc(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return wording.Cut(s, n)
	}
	return s
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func codeList(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = "`" + id + "`"
	}
	return out
}

func links(cves []string) []string {
	out := make([]string, len(cves))
	for i, c := range cves {
		if !assess.ValidNoteID(c) {
			out[i] = md(c)
			continue
		}
		out[i] = fmt.Sprintf("[%s](../knowledge/%s.md)", c, c)
	}
	return out
}

func sourceLabel(src string) string {
	if strings.HasPrefix(src, "http") {
		return src
	}
	return filepath.Base(src)
}
