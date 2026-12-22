package report

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
	"whitehat/internal/lastread"
	"whitehat/internal/pdf"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

// Periods are the digests whitehat can write, and how many days each covers.
var Periods = map[string]int{"daily": 1, "weekly": 7, "monthly": 30}

// pastRun is one earlier assessment, read back from its findings file.
type pastRun struct {
	Environment string           `json:"environment"`
	At          time.Time        `json:"generated_at"`
	Findings    []assess.Finding `json:"findings"`
	Checks      []assess.Check   `json:"checks"`
	Coverage    []string         `json:"coverage"`
	Asks        []assess.Ask     `json:"asks"`
	Habits      []assess.Habit   `json:"habits"`
	HabitHosts  []string         `json:"habit_hosts"`
	file        string
	// settled: findings of this run that whitehat fixed after the host was
	// last collected, by key, with the time (see settle in dashboard.go).
	settled map[string]time.Time
	// expected: findings of this run the owner said they expect, by key, with
	// that answer (see quiet in expected.go).
	expected map[string]decide.Decision
	// alike: those among expected that whitehat set aside by itself, the way
	// the owner answered them before (see alike in expected.go).
	alike map[string]bool
	// waiting: the findings that wait on a maker, with what the page says of
	// each (see await).
	waiting map[string]string
}

func loadRuns(env string, now time.Time) (runs []pastRun, unread []string) {
	files, _ := filepath.Glob(filepath.Join(env, "reports", "*-findings.json"))
	for _, f := range files {
		r, err := lastread.File(f, func(b []byte) (pastRun, error) {
			var r pastRun
			err := json.Unmarshal(b, &r)
			return r, err
		})
		// What was remembered is shared; this run's lists are its own, since
		// they are sorted and marked further on.
		r.Findings = append([]assess.Finding(nil), r.Findings...)
		r.Checks = append([]assess.Check(nil), r.Checks...)
		r.Coverage = append([]string(nil), r.Coverage...)
		r.Asks = append([]assess.Ask(nil), r.Asks...)
		r.Habits = append([]assess.Habit(nil), r.Habits...)
		r.HabitHosts = append([]string(nil), r.HabitHosts...)
		if err != nil || r.At.IsZero() {
			unread = append(unread, filepath.Base(f))
			continue
		}
		if r.At.After(now) {
			continue
		}
		r.file = filepath.Base(f)
		runs = append(runs, r)
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].At.Before(runs[j].At) })
	return runs, unread
}

var sevOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

func sortFindings(fs []assess.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if sevOrder[a.Severity] != sevOrder[b.Severity] {
			return sevOrder[a.Severity] < sevOrder[b.Severity]
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.Key < b.Key
	})
}

// WriteDigest writes the daily, weekly or monthly digest: what is open now,
// what appeared and what was resolved during the period. It reads only the
// findings files of earlier assessments in this environment; it collects and
// assesses nothing itself. With withPDF it also writes a PDF copy.
func WriteDigest(env, period string, now time.Time, withPDF bool) ([]string, error) {
	days, ok := Periods[period]
	if !ok {
		return nil, fmt.Errorf("period %q is not one of daily, weekly, monthly", period)
	}
	runs, unread := loadRuns(env, now)
	if len(runs) == 0 {
		return nil, fmt.Errorf("no assessment found in %s; run: whitehat assess -env %s", filepath.Join(env, "reports"), wording.Arg(env))
	}
	settle(env, &runs[len(runs)-1])
	decided, _ := decide.Load(env)
	quiet(env, &runs[len(runs)-1], decided)
	await(env, &runs[len(runs)-1], now)
	text := digestMarkdown(runs, unread, period, days, now)
	base := filepath.Join(env, "reports", now.UTC().Format("2006-01-02")+"-"+period)
	if err := writeFile(base+".md", text); err != nil {
		return nil, err
	}
	paths := []string{base + ".md"}
	if withPDF {
		title := strings.TrimPrefix(strings.SplitN(text, "\n", 2)[0], "# ")
		if err := safefile.Write(base+".pdf", pdf.FromMarkdown(text, title), 0o640); err != nil {
			return nil, err
		}
		paths = append(paths, base+".pdf")
	}
	return paths, nil
}

func digestMarkdown(runs []pastRun, unread []string, period string, days int, now time.Time) string {
	const day = "2006-01-02"
	const stamp = "2006-01-02 15:04 UTC"
	start := now.Add(-time.Duration(days) * 24 * time.Hour)
	latest := runs[len(runs)-1]
	var baseline *pastRun
	var inPeriod []pastRun
	firstSeen := map[string]time.Time{}
	for i := range runs {
		r := &runs[i]
		if r.At.After(start) {
			inPeriod = append(inPeriod, *r)
		} else {
			baseline = r
		}
		cur := map[string]bool{}
		for _, f := range r.Findings {
			cur[f.Key] = true
			if _, ok := firstSeen[f.Key]; !ok {
				firstSeen[f.Key] = r.At
			}
		}
		// A finding that went away and came back is open since it came back.
		for k := range firstSeen {
			if !cur[k] {
				delete(firstSeen, k)
			}
		}
	}
	noEarlier := baseline == nil
	if noEarlier {
		baseline = &runs[0]
	}
	keys := func(r *pastRun) map[string]assess.Finding {
		m := map[string]assess.Finding{}
		for _, f := range r.Findings {
			m[f.Key] = f
		}
		return m
	}
	then, nowOpen := keys(baseline), keys(&latest)
	// What the owner said they expect is neither open nor resolved; it has
	// its own list below.
	var expected []assess.Finding
	for k, f := range nowOpen {
		if _, ok := latest.expected[k]; ok {
			expected = append(expected, f)
			delete(nowOpen, k)
		}
	}
	sortFindings(expected)
	// What whitehat fixed since the host was last read is not open either, and
	// not yet resolved: the next collection says so. It has its own list too.
	var fixed []assess.Finding
	for k, f := range nowOpen {
		if _, ok := latest.settled[k]; ok {
			fixed = append(fixed, f)
			delete(nowOpen, k)
		}
	}
	sortFindings(fixed)
	// What waits on a maker has nothing to do in it yet: its own list as well.
	var waiting []assess.Finding
	for k, f := range nowOpen {
		if _, ok := latest.waiting[k]; ok {
			waiting = append(waiting, f)
			delete(nowOpen, k)
		}
	}
	sortFindings(waiting)
	set := func(k string) bool {
		_, exp := latest.expected[k]
		_, done := latest.settled[k]
		_, waits := latest.waiting[k]
		return exp || done || waits
	}
	// Seen at any time in the period, so a finding that came and went still shows as resolved.
	seen := keys(baseline)
	for i := range inPeriod {
		for k, f := range keys(&inPeriod[i]) {
			seen[k] = f
		}
	}
	var added, resolved, still []assess.Finding
	for k, f := range nowOpen {
		if _, ok := then[k]; ok {
			still = append(still, f)
		} else {
			added = append(added, f)
		}
	}
	for k, f := range seen {
		if _, ok := nowOpen[k]; !ok && !set(k) {
			resolved = append(resolved, f)
		}
	}
	sortFindings(added)
	sortFindings(resolved)
	sortFindings(still)
	count := func(m map[string]assess.Finding) map[string]int {
		c := map[string]int{}
		for _, f := range m {
			c[f.Severity]++
		}
		return c
	}
	cThen, cNow := count(then), count(nowOpen)

	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	w("# %s security report: %s\n\n", strings.ToUpper(period[:1])+period[1:], md(latest.Environment))
	w("Covers %s to %s. Written %s by whitehat from %s in this period. Writing this report changed nothing on any computer.\n\n",
		start.UTC().Format(day), now.UTC().Format(day), now.UTC().Format(stamp), plural(len(inPeriod), "assessment", "assessments"))

	w("## Summary\n\n")
	w("%s open as of %s: %d critical, %d high, %d medium, %d low, %d info. ", plural(len(nowOpen), "finding is", "findings are"), latest.At.UTC().Format(stamp),
		cNow["critical"], cNow["high"], cNow["medium"], cNow["low"], cNow["info"])
	switch {
	case len(runs) == 1:
		w("This is the only assessment so far (the initial assessment), so there is nothing to compare it with yet.\n\n")
	case len(inPeriod) == 0:
		w("No assessment was run in this period, so nothing is known to have changed. Run `whitehat assess` to bring the picture up to date.\n\n")
	default:
		w("Compared with the assessment of %s: %d new, %d resolved, %d still open.\n\n", baseline.At.UTC().Format(stamp), len(added), len(resolved), len(still))
		if noEarlier {
			w("There is no assessment from before this period, so the comparison starts at the first one in it.\n\n")
		}
	}
	w("| Severity | At the start | Now | Change |\n|---|---|---|---|\n")
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		w("| %s | %d | %d | %+d |\n", s, cThen[s], cNow[s], cNow[s]-cThen[s])
	}
	w("\n")

	var ranked []assess.Finding
	for _, f := range latest.Findings {
		if !set(f.Key) && f.Risk != nil && f.Risk.Order > 0 {
			ranked = append(ranked, f)
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].Risk.Order < ranked[j].Risk.Order })
	if len(ranked) > 0 {
		w("## Fix first\n\n")
		w("The order is a fixed rule: weaknesses used in real attacks, then those with a public exploit or likely to be attacked soon (EPSS at or above the charter's threshold), then by severity. Between two that are equal, the host that more of the network can reach comes first. What a host can be reached from says nothing about which program is weak.\n\n")
		w("| # | Severity | Host | Finding | Why here |\n|---|---|---|---|---|\n")
		for i, f := range ranked {
			if i == 10 {
				break
			}
			w("| %d | %s | %s | %s | %s |\n", f.Risk.Order, f.Severity, cell(f.Host), cell(f.Title), cell(f.Risk.Why()))
		}
		if len(ranked) > 10 {
			w("\n%d more are ranked; the findings file of the newest assessment has every place.\n", len(ranked)-10)
		}
		w("\n")
	}
	var urgent []assess.Finding
	for _, f := range latest.Findings {
		if !set(f.Key) && (f.Severity == "critical" || f.Severity == "high") {
			urgent = append(urgent, f)
		}
	}
	sortFindings(urgent)
	if len(urgent) > 0 {
		w("## What to do first\n\n")
		for i, f := range urgent {
			if i == 5 {
				w("%d more critical or high findings are listed below.\n\n", len(urgent)-i)
				break
			}
			w("### %s (%s, %s)\n\n%s\n\n", md(f.Title), f.Severity, md(f.Host), mdBlock(f.Recommendation))
		}
	}

	table := func(title, empty string, fs []assess.Finding, since bool) {
		w("## %s\n\n", title)
		if len(fs) == 0 {
			w("%s\n\n", empty)
			return
		}
		if since {
			w("| Severity | Host | Finding | Open since | Days |\n|---|---|---|---|---|\n")
		} else {
			w("| Severity | Host | Finding |\n|---|---|---|\n")
		}
		for _, f := range fs {
			if since {
				first := firstSeen[f.Key]
				w("| %s | %s | %s | %s | %d |\n", f.Severity, cell(f.Host), cell(f.Title), first.UTC().Format(day), int(now.Sub(first).Hours()/24))
			} else {
				w("| %s | %s | %s |\n", f.Severity, cell(f.Host), cell(f.Title))
			}
		}
		w("\n")
	}
	table("New in this period", "Nothing new.", added, false)
	table("Resolved in this period", "Nothing was resolved.", resolved, false)
	table("Still open", "Nothing carried over.", still, true)
	if len(fixed) > 0 {
		w("## Fixed by whitehat, to be confirmed\n\nNot counted as open above. The fix's own check confirmed each one; the next collection from the host confirms it for good, or brings the finding back.\n\n| Severity | Host | Finding | Fixed |\n|---|---|---|---|\n")
		for _, f := range fixed {
			w("| %s | %s | %s | %s |\n", f.Severity, cell(f.Host), cell(f.Title), latest.settled[f.Key].UTC().Format(stamp))
		}
		w("\n")
	}
	if len(expected) > 0 {
		w("## You said you expect these\n\nNot counted as open above. One comes back as open when it is about something more than when you answered, or becomes more severe.\n\n| Severity | Host | Finding | Your answer |\n|---|---|---|---|\n")
		for _, f := range expected {
			w("| %s | %s | %s | %s |\n", f.Severity, cell(f.Host), cell(f.Title), latest.expected[f.Key].At.UTC().Format(day))
		}
		w("\n")
	}
	if len(waiting) > 0 {
		w("## Waiting on the maker\n\nNot counted as open above: there is nothing to install for these yet. One comes back as open when a fixed version is out, or when it is about something more.\n\n| Severity | Host | Finding |\n|---|---|---|\n")
		for _, f := range waiting {
			w("| %s | %s | %s |\n", f.Severity, cell(f.Host), cell(f.Title))
		}
		w("\n")
	}

	hosts := map[string]*[3]int{}
	tally := func(fs []assess.Finding, i int) {
		for _, f := range fs {
			if hosts[f.Host] == nil {
				hosts[f.Host] = &[3]int{}
			}
			hosts[f.Host][i]++
		}
	}
	for _, f := range nowOpen {
		tally([]assess.Finding{f}, 0)
	}
	tally(added, 1)
	tally(resolved, 2)
	names := make([]string, 0, len(hosts))
	for h := range hosts {
		names = append(names, h)
	}
	sort.Strings(names)
	if len(names) > 0 {
		w("## By host\n\n| Host | Open now | New | Resolved |\n|---|---|---|---|\n")
		for _, h := range names {
			label := h
			if label == "" {
				label = "(environment)"
			}
			w("| %s | %d | %d | %d |\n", cell(label), hosts[h][0], hosts[h][1], hosts[h][2])
		}
		w("\n")
	}

	w("## Where the detail is\n\n")
	w("The evidence for every open finding is in the full report of the newest assessment: `%s`.\n\n", md(strings.TrimSuffix(latest.file, "-findings.json")+"-report.md"))
	if len(inPeriod) > 0 {
		w("Assessments in this period:\n\n")
		for _, r := range inPeriod {
			w("- %s: %s\n", r.At.UTC().Format(stamp), plural(len(r.Findings), "finding", "findings"))
		}
		w("\n")
	}
	if len(unread) > 0 {
		w("Not used, because they could not be read: %s.\n", md(strings.Join(unread, ", ")))
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
