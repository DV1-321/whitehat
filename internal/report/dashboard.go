package report

import (
	"bytes"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"whitehat/internal/assess"
)

// DashboardName is the one-page overview kept in an environment's reports folder.
const DashboardName = "dashboard.html"

// staleDays is how old the newest assessment may be before the page says so.
const staleDays = 7

// trendRuns is how many assessments the trend chart shows.
const trendRuns = 14

// WriteDashboard writes reports/dashboard.html: one page that says how the
// environment is doing, what to do first and how each host stands. It is a
// plain file to open in a browser. It contains no script and loads nothing
// from the network (its content policy forbids both), so it needs no server
// and no listening port. Like the digest, it reads only the findings files of
// earlier assessments.
func WriteDashboard(env string, now time.Time) (string, error) {
	page, err := DashboardHTML(env, now, nil)
	if err != nil {
		return "", err
	}
	p := filepath.Join(env, "reports", DashboardName)
	return p, writeFile(p, string(page))
}

// Action is a button on the live page ("whitehat ui").
type Action struct {
	ID, Label, Hint string
}

// ActionResult is what the last pressed button produced.
type ActionResult struct {
	Title, Output string
	Failed        bool
	Confirm       *Action // a second button the person must press to go ahead
}

// Live turns the overview into the page "whitehat ui" serves: the same
// content, plus buttons that post back to the local server. Still no script.
type Live struct {
	Actions []Action
	Result  *ActionResult
	Notice  string // a standing message, e.g. that this computer is isolated
	Search  *Search
	Feeds   *FeedsAuto
}

// FeedsAuto describes the automatic threat-data updates of the live page.
type FeedsAuto struct {
	Every   string // the current interval in words, e.g. "5 minutes"
	Last    string // what the last update did; empty before the first one
	Choices []FeedsChoice
}

// FeedsChoice is one interval the person can pick.
type FeedsChoice struct {
	Minutes int
	Label   string
	Current bool
}

// Search is the answer to something typed into the live page's search box:
// some of the page's own buttons.
type Search struct {
	Query   string
	Matches []Action
	By      string // how the matches were chosen
}

// DashboardHTML renders the overview. With live set it adds the buttons, and
// an environment that has no assessment yet still gets a page to start from.
func DashboardHTML(env string, now time.Time, live *Live) ([]byte, error) {
	runs, unread := loadRuns(env, now)
	var v dashView
	switch {
	case len(runs) > 0:
		v = dashboardView(runs, unread, now)
		stem := strings.TrimSuffix(runs[len(runs)-1].file, "-findings.json") + "-report"
		for ext, dst := range map[string]*string{".md": &v.Report, ".pdf": &v.PDF} {
			if _, err := os.Stat(filepath.Join(env, "reports", stem+ext)); err == nil {
				*dst = stem + ext
			}
		}
	case live != nil:
		abs, _ := filepath.Abs(env)
		v = dashView{Environment: filepath.Base(abs), Written: now.UTC().Format("2006-01-02 15:04 UTC"), Class: "note",
			Headline: "No assessment yet", Subline: "Collect an inventory from each host, then press Re-assess now. Run doctor shows what is missing."}
	default:
		return nil, fmt.Errorf("no assessment found in %s; run: whitehat assess -env %s", filepath.Join(env, "reports"), env)
	}
	v.FormAction = "'none'"
	if live != nil {
		v.Live, v.FormAction = live, "'self'"
		// The live page is also the answer to a button press, at /run/<id>.
		// A relative link from there would point at /run/<file>, which does
		// not exist, so the live page links from the root.
		if v.Report != "" {
			v.Report = "/" + v.Report
		}
		if v.PDF != "" {
			v.PDF = "/" + v.PDF
		}
	}
	var b bytes.Buffer
	if err := dashboardTmpl.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

type dashFinding struct {
	Title, Host, Severity, Class string
	Detail, Todo, Evidence       string
	Since                        string
	Days                         int
	Exploited                    bool
}

type dashHost struct {
	Name, Class, Status   string
	Urgent, Plan, Minor   int
	Passed, Failed, Skips int
	Findings              []dashFinding
}

type dashTile struct {
	N            int
	Label, Class string
}

type dashBar struct {
	X, Y, H, UY, UH int
	Label, Tip      string
}

type dashView struct {
	Environment, Checked, Written string
	AgeDays                       int
	Stale                         bool
	Class, Headline, Subline      string
	Tiles                         []dashTile
	First                         []dashFinding
	MoreUrgent                    int
	Hosts                         []dashHost
	Bars                          []dashBar
	ChartW                        int
	Compared                      string
	New, Resolved                 []dashFinding
	Coverage, Unread              []string
	Report, PDF                   string
	Live                          *Live
	FormAction                    string // the content policy's form-action source
	Likely, Warning               []HostAlert
}

// sevClass folds the five severities into the three levels the page shows.
func sevClass(sev string) string {
	switch sev {
	case "critical", "high":
		return "bad"
	case "medium":
		return "warn"
	}
	return "note"
}

func hostLabel(h string) string {
	if h == "" {
		return "Whole environment"
	}
	return h
}

func dashboardView(runs []pastRun, unread []string, now time.Time) dashView {
	const day = "2006-01-02"
	const stamp = "2006-01-02 15:04 UTC"
	latest := runs[len(runs)-1]
	firstSeen := map[string]time.Time{}
	for _, r := range runs {
		for _, f := range r.Findings {
			if _, ok := firstSeen[f.Key]; !ok {
				firstSeen[f.Key] = r.At
			}
		}
	}
	item := func(f assess.Finding) dashFinding {
		first := firstSeen[f.Key]
		return dashFinding{
			Title: f.Title, Host: hostLabel(f.Host), Severity: f.Severity, Class: sevClass(f.Severity),
			Detail: f.Detail, Todo: f.Recommendation, Evidence: strings.Join(f.Evidence, ", "),
			Since: first.UTC().Format(day), Days: int(now.Sub(first).Hours() / 24), Exploited: len(f.KEV) > 0,
		}
	}
	open := append([]assess.Finding(nil), latest.Findings...)
	sortFindings(open)

	v := dashView{
		Environment: latest.Environment,
		Checked:     latest.At.UTC().Format(stamp),
		Written:     now.UTC().Format(stamp),
		AgeDays:     int(now.Sub(latest.At).Hours() / 24),
		Coverage:    latest.Coverage,
		Unread:      unread,
	}
	v.Stale = v.AgeDays >= staleDays
	v.Likely, v.Warning = Compromise(latest.Findings)
	for i := range v.Likely {
		v.Likely[i].Host = hostLabel(v.Likely[i].Host)
	}
	for i := range v.Warning {
		v.Warning[i].Host = hostLabel(v.Warning[i].Host)
	}

	n := map[string]int{}
	hosts := map[string]*dashHost{}
	host := func(name string) *dashHost {
		if hosts[name] == nil {
			hosts[name] = &dashHost{Name: hostLabel(name)}
		}
		return hosts[name]
	}
	for _, c := range latest.Checks {
		h := host(c.Host)
		switch c.Status {
		case "pass":
			h.Passed++
		case "fail":
			h.Failed++
		default:
			h.Skips++
		}
	}
	for _, f := range open {
		h, d := host(f.Host), item(f)
		n[d.Class]++
		switch d.Class {
		case "bad":
			h.Urgent++
			if len(v.First) < 3 {
				v.First = append(v.First, d)
			}
		case "warn":
			h.Plan++
		default:
			h.Minor++
		}
		h.Findings = append(h.Findings, d)
	}
	v.MoreUrgent = n["bad"] - len(v.First)

	names := make([]string, 0, len(hosts))
	for name := range hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		h := hosts[name]
		switch {
		case h.Urgent > 0:
			h.Class, h.Status = "bad", "Act now"
		case h.Plan > 0:
			h.Class, h.Status = "warn", "Plan a fix"
		case h.Minor > 0:
			h.Class, h.Status = "note", "Minor notes"
		default:
			h.Class, h.Status = "good", "Nothing found"
		}
		if name == "" && len(h.Findings) == 0 {
			continue // environment-wide checks with nothing to show
		}
		v.Hosts = append(v.Hosts, *h)
	}

	switch {
	case n["bad"] > 0:
		v.Class, v.Headline = "bad", "Needs attention now"
		v.Subline = plural(n["bad"], "finding is", "findings are") + " critical or high. Start with the list below."
	case n["warn"] > 0:
		v.Class, v.Headline = "warn", "Some things to fix"
		v.Subline = "Nothing is urgent. " + plural(n["warn"], "finding", "findings") + " should be planned."
	case len(open) > 0:
		v.Class, v.Headline = "note", "In good shape"
		v.Subline = "Only minor notes are open."
	default:
		v.Class, v.Headline = "good", "Nothing found"
		v.Subline = "The last assessment raised no findings. See what was not checked, below."
	}

	var added, resolved []assess.Finding
	if len(runs) > 1 {
		prev := runs[len(runs)-2]
		v.Compared = prev.At.UTC().Format(stamp)
		was, is := map[string]bool{}, map[string]bool{}
		for _, f := range prev.Findings {
			was[f.Key] = true
		}
		for _, f := range open {
			is[f.Key] = true
			if !was[f.Key] {
				added = append(added, f)
			}
		}
		for _, f := range prev.Findings {
			if !is[f.Key] {
				resolved = append(resolved, f)
			}
		}
		sortFindings(resolved)
		for _, f := range added {
			v.New = append(v.New, item(f))
		}
		for _, f := range resolved {
			v.Resolved = append(v.Resolved, item(f))
		}
	}
	v.Tiles = []dashTile{
		{n["bad"], "Act now", "bad"},
		{n["warn"], "Plan a fix", "warn"},
		{n["note"], "Minor", "note"},
		{len(added), "New since last check", "plain"},
		{len(resolved), "Resolved since last check", "plain"},
	}

	// Trend: one bar per assessment, the urgent part drawn on top in red.
	shown := runs
	if len(shown) > trendRuns {
		shown = shown[len(shown)-trendRuns:]
	}
	const barW, gap, chartH = 26, 10, 90
	max := 1
	for _, r := range shown {
		if len(r.Findings) > max {
			max = len(r.Findings)
		}
	}
	for i, r := range shown {
		urgent := 0
		for _, f := range r.Findings {
			if sevClass(f.Severity) == "bad" {
				urgent++
			}
		}
		h, uh := len(r.Findings)*chartH/max, urgent*chartH/max
		label := r.At.UTC().Format("01-02")
		if i > 0 && label == shown[i-1].At.UTC().Format("01-02") {
			label = "" // several assessments on one day: date the first only
		}
		v.Bars = append(v.Bars, dashBar{
			X: i * (barW + gap), Y: chartH - h, H: h, UY: chartH - h, UH: uh,
			Label: label,
			Tip:   fmt.Sprintf("%s: %s open, %d critical or high", r.At.UTC().Format(stamp), plural(len(r.Findings), "finding", "findings"), urgent),
		})
	}
	v.ChartW = len(shown)*(barW+gap) - gap
	return v
}

var dashboardTmpl = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action {{.FormAction}}">
<meta name="referrer" content="{{if .Live}}same-origin{{else}}no-referrer{{end}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tenkai Security Overview</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--text:#1c2330;--muted:#5d6878;--line:#dfe3ea;
--bad:#c0392b;--bad-bg:#fdecea;--warn:#a86400;--warn-bg:#fff4dc;--note:#2c5f9e;--note-bg:#e8f0fb;--good:#1e7a46;--good-bg:#e5f5ec}
@media (prefers-color-scheme:dark){:root{--bg:#12161d;--card:#1b212b;--text:#e6eaf0;--muted:#9aa5b5;--line:#2d3644;
--bad:#ff8a7a;--bad-bg:#3a1d1a;--warn:#f2b84b;--warn-bg:#3a2d12;--note:#8ab6f2;--note-bg:#1a2a40;--good:#6fd39b;--good-bg:#15301f}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:1.5rem;margin:0}
h2{font-size:1.1rem;margin:32px 0 12px}
p{margin:0 0 8px}
.muted{color:var(--muted);font-size:.9rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.banner{margin-top:16px;border-left:6px solid var(--c);background:var(--cb)}
.banner strong{font-size:1.4rem;color:var(--c)}
.bad{--c:var(--bad);--cb:var(--bad-bg)}.warn{--c:var(--warn);--cb:var(--warn-bg)}
.note{--c:var(--note);--cb:var(--note-bg)}.good{--c:var(--good);--cb:var(--good-bg)}
.plain{--c:var(--text);--cb:var(--card)}
.stale{margin-top:12px;border-color:var(--warn);color:var(--warn)}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:12px}
.tile b{display:block;font-size:1.9rem;line-height:1.1;color:var(--c)}
.hosts{grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.host h3{margin:0 0 4px;font-size:1.05rem;overflow-wrap:anywhere}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:.8rem;font-weight:600;color:var(--c);background:var(--cb);white-space:nowrap}
.first{margin-top:12px;border-left:6px solid var(--bad)}
.first h3{margin:0 0 6px;font-size:1rem}
.text{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 8px}
details{border-top:1px solid var(--line);padding:8px 0}
summary{cursor:pointer;overflow-wrap:anywhere}
details .body{padding:8px 0 4px 4px}
ul{margin:0;padding-left:20px}
li{overflow-wrap:anywhere}
a{color:var(--note)}
svg{max-width:100%;height:auto}
.bar{fill:var(--line)}.barbad{fill:var(--bad)}
svg text{fill:var(--muted);font-size:9px}
.actions{grid-template-columns:repeat(auto-fit,minmax(200px,1fr))}
.actions form,.match{margin:0;display:flex;flex-direction:column;gap:6px}
.find{margin:12px 0}.find label{font-weight:600;display:block;margin-bottom:6px}
.find>div:first-of-type{display:flex;gap:8px;flex-wrap:wrap}
.find input{flex:1;min-width:220px;font:inherit;padding:9px 12px;border-radius:9px;border:1px solid var(--line);background:var(--bg);color:var(--text);box-shadow:inset 0 2px 4px rgba(0,0,0,.12)}
button{font:inherit;font-weight:600;padding:10px 13px;border-radius:9px;border:1px solid var(--note);border-bottom-width:4px;
background:var(--note-bg) linear-gradient(180deg,rgba(255,255,255,.28),rgba(255,255,255,0) 45%,rgba(0,0,0,.10));color:var(--note);cursor:pointer;text-align:left;
box-shadow:0 3px 6px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.35);transition:transform .06s,box-shadow .06s}
button:hover,button:focus-visible{background-color:var(--note);color:var(--card)}
button:active{transform:translateY(3px);border-bottom-width:1px;margin-bottom:3px;box-shadow:0 0 2px rgba(0,0,0,.3),inset 0 2px 4px rgba(0,0,0,.25)}
@media (prefers-reduced-motion:reduce){button{transition:none}}
button.stop{border-color:var(--line);background-color:var(--card);color:var(--muted)}
.result{margin-top:12px;border-left:6px solid var(--c)}
.result h2{margin:0 0 8px}
button.danger{border-color:var(--bad);background-color:var(--bad);color:#fff}
button.danger:hover,button.danger:focus-visible{background-color:var(--bad-bg);color:var(--bad)}
.feeds{margin-top:12px}.feeds .every{margin:10px 0;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.feeds button{padding:6px 11px}
button:disabled{cursor:default;background:var(--note);color:var(--card);box-shadow:none;transform:none}
.notice{margin-top:12px;border:2px solid var(--bad);color:var(--bad);font-weight:600}
.signs{margin-top:12px;border-left:6px solid var(--warn)}
details.alert{border:0;padding:0;margin-top:12px}
details.alert>summary{list-style:none;padding:10px 14px;border-radius:10px;background:var(--bad);color:#fff;font-weight:700}
details.alert[open]{position:fixed;inset:0;z-index:9;margin:0;background:rgba(0,0,0,.72);display:flex;flex-direction:column;align-items:center;justify-content:center;padding:16px}
details.alert[open]>summary{order:2;margin-top:12px;background:var(--card);color:var(--text);border:1px solid var(--line)}
details.alert .box{order:1;max-width:640px;max-height:80vh;overflow:auto;background:var(--card);border:3px solid var(--bad);border-radius:12px;padding:20px}
details.alert .box h2{margin:0 0 8px;color:var(--bad);font-size:1.3rem}
.when-open{display:none}details.alert[open] .when-open{display:inline}details.alert[open] .when-closed{display:none}
pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.45 ui-monospace,Consolas,monospace;max-height:420px;overflow:auto}
</style>
</head>
<body>
<main>
<h1>Tenkai Security Overview</h1>
<p class="muted">{{if .Checked}}Last assessment {{.Checked}}{{if .AgeDays}} ({{.AgeDays}} {{if eq .AgeDays 1}}day{{else}}days{{end}} ago){{end}}. {{end}}Page written {{.Written}}.</p>
{{if .Likely}}<details class="alert" open><summary><span class="when-open">Close this warning</span><span class="when-closed">Likely compromise: show the warning again</span></summary>
<div class="box"><h2>Likely compromise</h2>
<p>The last assessment found two or more different signs of an intrusion on the same host. This is a rule, not a certainty, and it reflects the last collection, not this minute.</p>
{{range .Likely}}<p><b>{{.Host}}</b></p><ul>{{range .Signs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p><b>If you cannot explain every sign above:</b></p>
<ul><li>Take that computer off the network: pull the cable or switch Wi-Fi off{{if .Live}}, or use Emergency stop if it is this computer{{end}}.</li>
<li>Do not sign in to bank, mail or password-manager accounts from it.</li>
<li>From another device, change the passwords you used on it.</li>
<li>Leave it switched on and follow the incident-response skill; the findings below say where to look.</li></ul></div></details>{{end}}
{{if .Warning}}<div class="card signs"><b>Warning signs</b> (one each, so not treated as a compromise; check that you can explain them)
<ul>{{range .Warning}}<li>{{.Host}}: {{range .Signs}}{{.}}{{end}}</li>{{end}}</ul></div>{{end}}
{{with .Live}}{{if .Notice}}<div class="card notice">{{.Notice}}</div>{{end}}
{{with .Result}}<div class="card result {{if .Failed}}bad{{else}}good{{end}}"><h2>{{.Title}}{{if .Failed}}: did not finish cleanly{{end}}</h2><pre>{{.Output}}</pre>
{{with .Confirm}}<form method="post" action="/run/{{.ID}}"><p><button class="danger">{{.Label}}</button></p><p class="muted">{{.Hint}}</p></form>{{end}}</div>{{end}}
<form class="card find" method="post" action="/find"><label for="q">What do you want to do?</label>
<div><input id="q" name="q" type="search" maxlength="200" autocomplete="off" placeholder="for example: is my firewall on, clean up old files, I think I was hacked" value="{{with .Search}}{{.Query}}{{end}}"><button>Find</button></div>
{{with .Search}}{{if .Matches}}<p class="muted">{{.By}}</p><div class="grid actions">
{{range .Matches}}<div class="match"><button formaction="/run/{{.ID}}"{{if eq .ID "emergency"}} class="danger"{{end}}>{{.Label}}</button><span class="muted">{{.Hint}}</span></div>
{{end}}</div>{{else if .Query}}<p class="muted">{{.By}}No button matches that. Try other words, or pick from the list below.</p>{{end}}{{end}}</form>
<div class="grid actions">
{{range .Actions}}<form class="card" method="post" action="/run/{{.ID}}"><button{{if eq .ID "stop"}} class="stop"{{end}}{{if eq .ID "emergency"}} class="danger"{{end}}>{{.Label}}</button><span class="muted">{{.Hint}}</span></form>
{{end}}</div>
{{with .Feeds}}<form class="card feeds" method="post"><strong>Threat data is updated every {{.Every}}</strong> while this page is running.{{if .Last}} {{.Last}}{{end}}
<div class="every">Update every: {{range .Choices}}<button formaction="/feeds-every/{{.Minutes}}"{{if .Current}} disabled{{end}}>{{.Label}}</button> {{end}}</div>
<span class="muted">It downloads CISA KEV, EPSS, OSV and Microsoft release data, and only what has changed since the last check. It uses the internet and sends nothing about your hosts.</span></form>{{end}}
<p class="muted">The buttons run whitehat on this computer, as you. Only Fix protections, Emergency stop and Reconnect change this computer, and only if the charter allows it. Trim logs removes old dated files from the environment folder. No button collects from a host. The page is served only to this computer.</p>{{end}}
{{if .Stale}}<div class="card stale">This picture is {{.AgeDays}} days old. Collect from the hosts and run <code>whitehat assess</code> to bring it up to date.</div>{{end}}

<div class="card banner {{.Class}}"><strong>{{.Headline}}</strong><p>{{.Subline}}</p></div>

<div class="grid">
{{range .Tiles}}<div class="card tile {{.Class}}"><b>{{.N}}</b>{{.Label}}</div>
{{end}}</div>

{{if .First}}<h2>What to do first</h2>
{{range .First}}<div class="card first"><h3>{{.Title}}</h3>
<p class="muted">{{.Host}} · {{.Severity}} · open since {{.Since}}{{if .Exploited}} · being exploited in the wild{{end}}</p>
<p class="text">{{.Todo}}</p></div>
{{end}}{{if .MoreUrgent}}<p class="muted">{{.MoreUrgent}} more critical or high {{if eq .MoreUrgent 1}}finding is{{else}}findings are{{end}} listed under the hosts below.</p>{{end}}{{end}}

<h2>Hosts</h2>
<div class="grid hosts">
{{range .Hosts}}<div class="card host {{.Class}}"><h3>{{.Name}}</h3>
<p><span class="pill {{.Class}}">{{.Status}}</span></p>
<p class="muted">{{.Urgent}} urgent · {{.Plan}} to plan · {{.Minor}} minor<br>Checks: {{.Passed}} passed, {{.Failed}} failed, {{.Skips}} not possible</p>
{{range .Findings}}<details><summary><span class="pill {{.Class}}">{{.Severity}}</span> {{.Title}}</summary>
<div class="body"><p class="text">{{.Detail}}</p>
<p><b>What to do</b></p><p class="text">{{.Todo}}</p>
<p class="muted">Open since {{.Since}} ({{.Days}} {{if eq .Days 1}}day{{else}}days{{end}}). Evidence: {{.Evidence}}</p></div></details>
{{end}}</div>
{{end}}</div>

{{if .Compared}}<h2>Since the last check</h2>
<div class="card"><p class="muted">Compared with the assessment of {{.Compared}}.</p>
{{if .New}}<p><b>New</b></p><ul>{{range .New}}<li><span class="pill {{.Class}}">{{.Severity}}</span> {{.Host}}: {{.Title}}</li>{{end}}</ul>{{end}}
{{if .Resolved}}<p><b>Resolved</b></p><ul>{{range .Resolved}}<li>{{.Host}}: {{.Title}}</li>{{end}}</ul>{{end}}
{{if not .New}}{{if not .Resolved}}<p>Nothing changed.</p>{{end}}{{end}}</div>{{end}}

{{if .Bars}}<h2>Trend</h2>
<div class="card"><p class="muted">Open findings at each assessment; the red part is critical or high.</p>
<svg viewBox="0 0 {{.ChartW}} 104" width="{{.ChartW}}" role="img" aria-label="Open findings per assessment">
{{range .Bars}}<g><title>{{.Tip}}</title><rect class="bar" x="{{.X}}" y="{{.Y}}" width="26" height="{{.H}}"/><rect class="barbad" x="{{.X}}" y="{{.UY}}" width="26" height="{{.UH}}"/><text x="{{.X}}" y="102">{{.Label}}</text></g>
{{end}}</svg></div>{{end}}

<h2>What this page does not tell you</h2>
<div class="card">
{{if .Coverage}}<details><summary>{{len .Coverage}} things were not checked</summary><div class="body"><ul>{{range .Coverage}}<li>{{.}}</li>{{end}}</ul></div></details>{{else}}<p>The last assessment listed nothing as unchecked.</p>{{end}}
{{if .Unread}}<p class="muted">Earlier assessments that could not be read: {{range $i, $u := .Unread}}{{if $i}}, {{end}}{{$u}}{{end}}.</p>{{end}}
<p>{{if .Report}}The evidence for every finding is in the <a href="{{.Report}}">full report</a>{{if .PDF}} (<a href="{{.PDF}}">PDF</a>){{end}}.{{else}}The evidence for every finding is in the full report in this folder.{{end}}</p>
<p class="muted">whitehat recommends; nothing was changed on any host. This page runs no script and loads nothing from the network.</p>
</div>
</main>
</body>
</html>
`))
