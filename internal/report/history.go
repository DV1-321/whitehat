package report

import (
	"html/template"
	"io"
	"sort"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
)

// The history page: every assessment whitehat still has, what has stayed
// open longest, and the changes that came and went without the owner's
// answer. It reads the findings files and the decisions; it assesses nothing
// and writes nothing.
//
// A change (a new administrator, a new account, a new listener) is a finding
// only until the next inventory, which becomes the new baseline. So a change
// nobody answered would otherwise leave the overview by itself. Here it stays
// listed until the owner answers it or its assessment is trimmed.

// HistoryRun is one assessment.
type HistoryRun struct {
	At, Report                        string
	Open, New, Resolved               int
	Critical, High, Medium, Low, Info int
	First                             bool
}

// HistoryOpen is a finding that is open now, with the day it first appeared.
type HistoryOpen struct {
	Severity, Host, Title, Since string
	Days                         int
}

// HistoryChange is a change that is no longer a finding and was not answered.
type HistoryChange struct {
	Severity, Host, Title, Seen, Key string
}

// HistoryView is what the history page shows.
type HistoryView struct {
	Title, Version, Written string
	Runs                    []HistoryRun
	Oldest                  []HistoryOpen
	Unanswered              []HistoryChange
	Unread                  []string
	// Dev shows the technical notes too: the page's developer mode.
	Dev bool
}

// maxHistoryRuns bounds the table of assessments; the newest are kept.
const maxHistoryRuns = 120

// History reads the history of an environment.
func History(env string, now time.Time) *HistoryView {
	const day, stamp = "2006-01-02", "2006-01-02 15:04 UTC"
	runs, unread := loadRuns(env, now)
	v := &HistoryView{Title: "History", Version: Version, Written: now.UTC().Format(stamp), Unread: unread}
	if len(runs) == 0 {
		return v
	}
	firstSeen := map[string]time.Time{}
	var prev map[string]bool
	for i, r := range runs {
		hr := HistoryRun{At: r.At.UTC().Format(stamp), Open: len(r.Findings), First: i == 0}
		if len(r.file) > len("-findings.json") {
			hr.Report = r.file[:len(r.file)-len("-findings.json")] + "-report.md"
		}
		cur := map[string]bool{}
		for _, f := range r.Findings {
			cur[f.Key] = true
			if _, ok := firstSeen[f.Key]; !ok {
				firstSeen[f.Key] = r.At
			}
			if prev != nil && !prev[f.Key] {
				hr.New++
			}
			switch f.Severity {
			case "critical":
				hr.Critical++
			case "high":
				hr.High++
			case "medium":
				hr.Medium++
			case "low":
				hr.Low++
			default:
				hr.Info++
			}
		}
		for k := range prev {
			if !cur[k] {
				hr.Resolved++
			}
		}
		// A finding that went away and came back is open since it came back.
		for k := range firstSeen {
			if !cur[k] {
				delete(firstSeen, k)
			}
		}
		prev = cur
		v.Runs = append(v.Runs, hr)
	}
	// Newest first, and not more than fit a page.
	for i, j := 0, len(v.Runs)-1; i < j; i, j = i+1, j-1 {
		v.Runs[i], v.Runs[j] = v.Runs[j], v.Runs[i]
	}
	if len(v.Runs) > maxHistoryRuns {
		v.Runs = v.Runs[:maxHistoryRuns]
	}

	// Open means what the overview counts as open: not what whitehat fixed
	// since the host was last read, not what the owner said they expect, and
	// not what waits on a maker.
	latest := &runs[len(runs)-1]
	settle(env, latest)
	decided, _ := decide.Load(env)
	quiet(env, latest, decided)
	await(env, latest, now)
	open := latest.stillOpen()
	sort.SliceStable(open, func(i, j int) bool { return firstSeen[open[i].Key].Before(firstSeen[open[j].Key]) })
	for i, f := range open {
		if i == 15 {
			break
		}
		first := firstSeen[f.Key]
		v.Oldest = append(v.Oldest, HistoryOpen{Severity: f.Severity, Host: f.Host, Title: f.Title, Since: first.UTC().Format(day), Days: int(now.Sub(first).Hours() / 24)})
	}

	v.Unanswered = unansweredChanges(env, runs)
	return v
}

// unansweredChanges returns the changes of earlier assessments that are not
// findings now and that no decision of the owner speaks for, newest first.
// A decision speaks for a change when it was made on the same evidence.
func unansweredChanges(env string, runs []pastRun) []HistoryChange {
	const stamp = "2006-01-02 15:04 UTC"
	decisions, _ := decide.Load(env)
	answered := func(f assess.Finding) bool {
		for _, d := range decisions {
			if d.Key == f.Key && decide.SameEvidence(d.Evidence, f.Evidence) {
				return true
			}
		}
		return false
	}
	latest := runs[len(runs)-1]
	now := map[string]bool{}
	for _, f := range latest.Findings {
		now[f.Key] = true
	}
	var out []HistoryChange
	seen := map[string]bool{}
	for i := len(runs) - 2; i >= 0; i-- {
		for _, f := range runs[i].Findings {
			// One line for each change: the key and the day it is counted from.
			id := f.Key + " " + f.Facts["since"]
			if f.Category != "change" || now[f.Key] || seen[id] {
				continue
			}
			seen[id] = true
			if answered(f) {
				continue
			}
			out = append(out, HistoryChange{Severity: f.Severity, Host: f.Host, Title: f.Title, Seen: runs[i].At.UTC().Format(stamp), Key: f.Key})
		}
	}
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}

var historyTmpl = template.Must(template.New("history").Funcs(template.FuncMap{"side": func(dev bool) template.HTML { return SideNav("history", dev) }}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="referrer" content="same-origin">
<meta name="viewport" content="width=device-width, initial-scale=1">
` + ColorSchemeMeta + `<title>History · Tenkai Security</title>
<style>:root{color-scheme:dark;--bg:#14171d;--side:#0e1116;--card:#1d222b;--raise:#262c37;--text:#e8ebf0;--muted:#9aa3b2;--line:#2c3340;--bad:#ff7b6b;--warn:#f2b84b;--note:#8fb4ff;--good:#5fd08f}
` + LightStyle + `*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;min-height:100vh}
main{flex:1;min-width:0;width:100%;max-width:1180px;margin:0 auto;padding:24px 28px 56px}
h1{font-size:1.35rem;margin:0 0 6px}h2{font-size:1.1rem;margin:34px 0 6px}
p{margin:0 0 8px}a{color:var(--note)}
.muted{color:var(--muted);font-size:.88rem}
button{font:inherit;cursor:pointer}
` + SideStyle + `@media (max-width:820px){main{padding:16px 14px 40px}}
.card{background:var(--card);border-radius:14px;padding:10px 18px 14px;margin-top:10px;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.9rem}
td,th{text-align:left;padding:5px 12px 5px 0;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600;border-top:0}
td.n,th.n{text-align:right;white-space:nowrap}
.critical,.high{color:var(--bad);font-weight:600}.medium{color:var(--warn);font-weight:600}.low,.info{color:var(--muted)}
.up{color:var(--warn)}.down{color:var(--good)}
main:not(.dev) .tech{display:none!important}main.dev .easy{display:none!important}</style>
</head>
<body>
{{side .Dev}}
<main{{if .Dev}} class="dev"{{end}}>
<h1>History</h1>
<p class="muted">whitehat v{{.Version}} · read {{.Written}}</p>
{{if not .Runs}}<div class="card"><p>No assessment has been saved yet.</p></div>{{else}}
<h2 id="unanswered">Changes that passed without your answer</h2>
<p class="muted">A change is a finding only until the next inventory. These were seen, are no longer findings, and you have not said whether you expected them.</p>
<div class="card">{{if .Unanswered}}<table><tr><th>Severity</th><th>Host</th><th>Change</th><th>Last seen in the assessment of</th></tr>
{{range .Unanswered}}<tr><td class="{{.Severity}}">{{.Severity}}</td><td>{{.Host}}</td><td>{{.Title}}</td><td>{{.Seen}}</td></tr>
{{end}}</table>
<p class="muted easy">These are for you to read. If you recognise them all, nothing more is needed. If one is a surprise, treat it as a problem and start with <b>Check this computer</b> on the overview.</p><p class="muted tech">To answer one in a terminal: <code>whitehat decisions -env &lt;folder&gt;</code> lists what you have answered; the report of that assessment has the detail.</p>{{else}}<p>None. Every change whitehat still has a record of is either still a finding or was answered.</p>{{end}}</div>

<h2 id="oldest">Open the longest</h2>
<div class="card">{{if .Oldest}}<table><tr><th>Severity</th><th>Host</th><th>Finding</th><th>First seen</th><th class="n">Days</th></tr>
{{range .Oldest}}<tr><td class="{{.Severity}}">{{.Severity}}</td><td>{{if .Host}}{{.Host}}{{else}}(environment){{end}}</td><td>{{.Title}}</td><td>{{.Since}}</td><td class="n">{{.Days}}</td></tr>
{{end}}</table>{{else}}<p>Nothing is open.</p>{{end}}</div>
<p class="muted tech">"First seen" is the oldest assessment whitehat still has that lists the finding. Records are trimmed after the number of days the charter sets, so a finding can be older than this says.</p>

<h2 id="runs">Assessments</h2>
<div class="card"><table><tr><th>When</th><th class="n">Open</th><th class="n">New</th><th class="n">Resolved</th><th class="n">Critical</th><th class="n">High</th><th class="n">Medium</th><th class="n">Low</th><th class="n">Info</th><th>Report</th></tr>
{{range .Runs}}<tr><td>{{.At}}</td><td class="n">{{.Open}}</td><td class="n{{if .New}} up{{end}}">{{if .First}}-{{else}}{{.New}}{{end}}</td><td class="n{{if .Resolved}} down{{end}}">{{if .First}}-{{else}}{{.Resolved}}{{end}}</td><td class="n">{{.Critical}}</td><td class="n">{{.High}}</td><td class="n">{{.Medium}}</td><td class="n">{{.Low}}</td><td class="n">{{.Info}}</td><td>{{if .Report}}<a href="/{{.Report}}">open</a>{{end}}</td></tr>
{{end}}</table></div>
<p class="muted tech">New and resolved compare each assessment with the one before it. Each row is what that assessment found: a finding fixed since, or one you said you expect, is still in its counts.</p>
{{end}}
{{if .Unread}}<p class="muted tech">Not used, because they could not be read: {{range $i, $f := .Unread}}{{if $i}}, {{end}}{{$f}}{{end}}.</p>{{end}}
<p class="muted"><span id="times"></span></p>
</main>
</body>
</html>
`))

// WriteHistory writes the history page.
func WriteHistory(w io.Writer, v *HistoryView) error { return historyTmpl.Execute(w, v) }
