package report

// dashboardPage is the overview page: a side bar, a column of status rows
// next to a score, then the detail sections. It is one self-contained file:
// no script, no font, image or style sheet from anywhere else. The side bar
// switches between the page's sections, which are shown one at a time with
// the CSS :target rule; a browser without :has() shows them all, one below
// the other. A section's scroll margin is huge on purpose: opening one must
// leave the window at the top, where the result of the last button is.
const dashboardPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action {{.FormAction}}">
<meta name="referrer" content="{{if .Live}}same-origin{{else}}no-referrer{{end}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
{{with .Live}}{{if .Reload}}<meta http-equiv="refresh" content="{{.Reload}};url=/">
{{else}}{{with .Result}}{{if .Reload}}<meta http-equiv="refresh" content="{{.Reload}};url=/#findings">
{{end}}{{end}}{{end}}{{end}}<title>Tenkai Security Overview</title>
<style>
:root{color-scheme:dark;--bg:#14171d;--side:#0e1116;--card:#1d222b;--raise:#262c37;--text:#e8ebf0;--muted:#9aa3b2;--line:#2c3340;
--bad:#ff7b6b;--bad-bg:#3a1d1a;--warn:#f2b84b;--warn-bg:#3a2d12;--note:#8fb4ff;--note-bg:#1a2a40;--good:#5fd08f;--good-bg:#15301f}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;min-height:100vh}
.side{flex:0 0 92px;background:var(--side);position:sticky;top:0;height:100vh;display:flex;flex-direction:column;align-items:center;gap:6px;padding:14px 6px;overflow:auto}
.brand{font-weight:700;font-size:.82rem;line-height:1.15;text-align:center;margin-bottom:14px;letter-spacing:.02em}
.brand span{display:block;color:var(--muted);font-weight:500}
.side a{display:flex;flex-direction:column;align-items:center;gap:6px;width:100%;padding:10px 2px;border-radius:10px;color:var(--text);text-decoration:none;font-size:.78rem}
.side a:hover,.side a:focus-visible{background:var(--raise)}
.side a svg{width:26px;height:26px;padding:4px;border-radius:8px;stroke:var(--note)}
.side a.n-home svg{background:var(--raise)}
@supports selector(:has(a)){
.page{display:none}
.page:target,.page:has(:target),main:not(:has(.page:target,.page :target)) .home{display:block}
body:has(.page:not(.home):target,.page:not(.home) :target) .side a.n-home svg{background:none}
body:has(#findings:target) .side a[href="#findings"] svg,body:has(#changes:target) .side a[href="#changes"] svg,
body:has(#tools:target,#tools :target) .side a[href="#tools"] svg,body:has(#about:target) .side a[href="#about"] svg{background:var(--raise)}
}
.page{scroll-margin-top:9999px}
.page>h2:first-child{margin-top:22px}
details.card{border-top:0;margin-top:12px}
details.first>summary span{display:block;font-weight:400}
details.group{border:0;padding:0;margin-top:12px}
details.group>summary{font-weight:600;padding:10px 16px;border-radius:12px;background:var(--card)}
details.group>.grid{margin-top:10px}
.ico{fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
main{flex:1;min-width:0;max-width:1060px;padding:24px 28px 56px}
h1{font-size:1.35rem;margin:0}
h2{font-size:1.05rem;margin:34px 0 12px;scroll-margin-top:16px}
p{margin:0 0 8px}
.muted{color:var(--muted);font-size:.88rem}
.head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap}
.ver{color:var(--muted);font-size:.8rem;font-variant-numeric:tabular-nums;white-space:nowrap}
.upd{color:var(--warn);font-weight:600}
.updnow{margin:0}
.card{background:var(--card);border-radius:14px;padding:16px 18px;box-shadow:0 4px 14px rgba(0,0,0,.28)}
.bad{--c:var(--bad);--cb:var(--bad-bg)}.warn{--c:var(--warn);--cb:var(--warn-bg)}
.note{--c:var(--note);--cb:var(--note-bg)}.good{--c:var(--good);--cb:var(--good-bg)}
.plain{--c:var(--text);--cb:var(--card)}
.dash{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(250px,1fr);gap:18px;margin-top:18px;align-items:start}
.rows{display:flex;flex-direction:column;gap:14px}
.row{display:flex;align-items:center;gap:14px}
.row .badge{flex:0 0 42px;height:42px;border-radius:50%;background:var(--raise);display:grid;place-items:center;color:var(--note)}
.row .badge svg{width:22px;height:22px}
.row .what{flex:1;min-width:0}
.row .what b{display:block;font-size:1rem}
.row .what span{font-size:.88rem;color:var(--c,var(--muted));font-weight:600;overflow-wrap:anywhere}
.row .what span.quiet{color:var(--muted);font-weight:400}
.row form{margin:0}
.score{text-align:center;padding-bottom:20px}
.score h2{margin:2px 0 6px;font-size:1rem}
.score svg{width:100%;max-width:230px;height:auto}
.gauge-track{stroke:var(--raise)}.gauge-value{stroke:var(--c)}
.gauge-n{fill:var(--text);font-size:44px;font-weight:700}.gauge-l{fill:var(--text);font-size:15px;font-weight:600}.gauge-s{fill:var(--muted);font-size:11px}
.score .sub{margin:6px 0 10px}
.stale{margin-top:14px;color:var(--warn);border:1px solid var(--warn)}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:14px}
.tiles{grid-template-columns:repeat(auto-fit,minmax(110px,1fr))}
.tile b{display:block;font-size:1.8rem;line-height:1.1;color:var(--c)}
.hosts{grid-template-columns:repeat(auto-fit,minmax(280px,1fr))}
.host h3{margin:0 0 4px;font-size:1.05rem;overflow-wrap:anywhere}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:.78rem;font-weight:600;color:var(--c);background:var(--cb);white-space:nowrap}
.first{margin-top:12px;border-left:5px solid var(--bad)}
.first h3{margin:0 0 6px;font-size:1rem}
.text{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 8px}
details{border-top:1px solid var(--line);padding:8px 0}
summary{cursor:pointer;overflow-wrap:anywhere}
details .body{padding:8px 0 4px 4px}
details.later{border:0;padding:0 0 8px}
ul{margin:0;padding-left:20px}
li{overflow-wrap:anywhere}
a{color:var(--note)}
.trend svg{max-width:100%;height:auto}
.bar{fill:var(--raise)}.barbad{fill:var(--bad)}
.trend svg text{fill:var(--muted);font-size:9px}
.actions{grid-template-columns:repeat(auto-fit,minmax(210px,1fr))}
.actions form,.match{margin:0;display:flex;flex-direction:column;gap:8px;align-items:flex-start}
.find{margin:12px 0}.find label{font-weight:600;display:block;margin-bottom:8px}
.find>div:first-of-type{display:flex;gap:8px;flex-wrap:wrap}
.find input{flex:1;min-width:220px;font:inherit;padding:8px 14px;border-radius:99px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
button,.btn{font:inherit;font-weight:600;font-size:.9rem;padding:7px 20px;border-radius:99px;border:1px solid var(--note);background:transparent;color:var(--note);cursor:pointer;text-decoration:none;display:inline-block;white-space:nowrap;transition:background-color .12s,color .12s}
button:hover,button:focus-visible,.btn:hover,.btn:focus-visible{background:var(--note);color:var(--side)}
@media (prefers-reduced-motion:reduce){button,.btn{transition:none}}
button.stop{border-color:var(--line);color:var(--muted)}
button.stop:hover,button.stop:focus-visible{background:var(--raise);color:var(--text)}
button.danger{border-color:var(--bad);background:var(--bad);color:var(--side)}
button.danger:hover,button.danger:focus-visible{background:transparent;color:var(--bad)}
button:disabled{cursor:default;background:var(--note);color:var(--side)}
/* A pressed button says so until the answer comes: some take minutes, and the page runs no script that could. */
form:not(:invalid) button:focus:not(:focus-visible){cursor:progress;opacity:.8}
form:not(:invalid) button:focus:not(:focus-visible)::after{content:" \00b7  working\2026";font-weight:400}
.result{margin-top:14px;border-left:5px solid var(--c)}
.result h2{margin:0 0 8px}
.feeds{margin-top:12px;scroll-margin-top:16px}.feeds .every{margin:10px 0;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.feeds button{padding:5px 14px}
.fixit{margin:10px 0 2px;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.fixit input{font:inherit;padding:6px 12px;min-width:200px;border-radius:99px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
.brief{margin-top:14px;border-left:5px solid var(--note)}
.brief h3{margin:14px 0 2px;font-size:.98rem}
.brief li{margin:8px 0}
.ask{margin-top:12px;border-left:5px solid var(--warn)}
.ask h3{margin:6px 0 4px;font-size:1rem}
.alone{margin-top:12px;border-left:5px solid var(--good)}
.alone.quiet-run{border-left-color:var(--warn)}
.alone li{margin:6px 0}
.notice{margin-top:14px;border:2px solid var(--bad);color:var(--bad);font-weight:600}
.checked{margin-top:14px;border-left:5px solid var(--c)}.checked p{font-weight:600}.checked li{margin:4px 0}
.fixing{margin-top:14px;border-left:5px solid var(--c)}.fixing h2{margin:0 0 2px}
.fixing progress{width:100%;height:14px;margin:10px 0 8px;accent-color:var(--c)}
.fixing .act{color:var(--warn);font-weight:700;font-size:1.05rem}.fixing form{margin-top:8px}
.signs{margin-top:14px;border-left:5px solid var(--warn)}
details.alert{border:0;padding:0;margin-top:14px}
details.alert>summary{list-style:none;padding:10px 16px;border-radius:12px;background:var(--bad);color:var(--side);font-weight:700}
details.alert[open]{position:fixed;inset:0;z-index:9;margin:0;background:rgba(0,0,0,.78);display:flex;flex-direction:column;align-items:center;justify-content:center;padding:16px}
details.alert[open]>summary{order:2;margin-top:12px;background:var(--card);color:var(--text);border:1px solid var(--line)}
details.alert .box{order:1;max-width:640px;max-height:80vh;overflow:auto;background:var(--card);border:3px solid var(--bad);border-radius:14px;padding:20px}
details.alert .box h2{margin:0 0 8px;color:var(--bad);font-size:1.3rem}
.when-open{display:none}details.alert[open] .when-open{display:inline}details.alert[open] .when-closed{display:none}
pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.45 ui-monospace,Consolas,monospace;max-height:420px;overflow:auto}
@media (max-width:820px){body{flex-direction:column}.side{flex:none;position:static;height:auto;width:100%;flex-direction:row;justify-content:center;flex-wrap:wrap;padding:8px}
.brand{margin:0 10px 0 0}.side a{width:auto;padding:6px 10px}main{padding:16px 14px 40px}.dash{grid-template-columns:1fr}.row{flex-wrap:wrap}}
@media print{.side{display:none}body{display:block}.page{display:block!important}}
</style>
</head>
<body>
<nav class="side" aria-label="Sections">
<div class="brand">Tenkai<span>Security</span></div>
<a class="n-home" href="#top"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/></svg>Dashboard</a>
<a href="#findings"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M12 8v5M12 16v.5"/></svg>Findings</a>
{{if or .Compared .Bars}}<a href="#changes"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>Changes</a>
{{end}}{{if .Live}}<a href="#tools"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3v7M6 14v7M12 3v3M12 10v11M18 3v10M18 17v4"/><circle cx="6" cy="12" r="2"/><circle cx="12" cy="8" r="2"/><circle cx="18" cy="15" r="2"/></svg>Tools</a>
{{end}}<a href="#about"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/></svg>Not checked</a>
{{if .Live}}<a href="/history"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>History</a>
<a href="/settings"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/></svg>Settings</a>
{{end}}
</nav>
<main id="top">
<div class="head"><h1>Tenkai Security Overview</h1>{{if .Version}}<span class="ver" title="The version of whitehat that wrote this page">whitehat v{{.Version}}{{with .Live}}{{if .Update}} · <a class="upd" href="{{.UpdateURL}}" target="_blank" rel="noopener noreferrer" title="Opens the page of that release, which says what is new">Update available: v{{.Update}}</a>{{end}}{{end}}</span>{{with .Live}}{{if .CanUpdate}}<form class="updnow" method="post" action="/run/update-now"><button>Update now</button></form>{{end}}{{end}}{{end}}</div>
<p class="muted">{{if .Checked}}Last assessment {{.Checked}}{{if .AgeDays}} ({{.AgeDays}} {{if eq .AgeDays 1}}day{{else}}days{{end}} ago){{end}}. {{end}}Page written {{.Written}}.</p>
{{if .Likely}}<details class="alert" open><summary><span class="when-open">Close this warning</span><span class="when-closed">Likely compromise: show the warning again</span></summary>
<div class="box"><h2>Likely compromise</h2>
<p>The last assessment found two or more different signs of an intrusion on the same host, or contact with a botnet's command server. This is a rule, not a certainty, and it reflects the last collection, not this minute.</p>
{{range .Likely}}<p><b>{{.Host}}</b></p><ul>{{range .Signs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p><b>If you cannot explain every sign above:</b></p>
<ul><li>Take that computer off the network: pull the cable or switch Wi-Fi off{{if .Live}}, or use Emergency stop if it is this computer{{end}}.</li>
<li>Do not sign in to bank, mail or password-manager accounts from it.</li>
<li>From another device, change the passwords you used on it.</li>
<li>Leave it switched on and follow the incident-response skill; the findings below say where to look.</li></ul></div></details>{{end}}
{{with .Live}}{{with .Progress}}<div class="card fixing {{.Class}}" role="status"><h2>{{.Head}}</h2><p class="muted">{{.Title}}</p>
<progress max="100" value="{{.Percent}}">{{.Percent}}%</progress>
{{if .Line}}<p><b>{{.Line}}</b> {{.Doing}}</p>{{end}}{{if .Act}}<p class="act">Your turn: {{.Act}}</p>{{end}}{{if .Result}}<p>{{.Result}}</p>{{end}}{{if .Since}}<p class="muted">{{.Since}}</p>{{end}}
{{if .Log}}<details><summary>Details</summary><pre>{{.Log}}</pre></details>{{end}}
{{if .CanClose}}<form method="post" action="/run/progress-close"><button>Close</button></form>{{end}}</div>{{end}}{{end}}
{{if .Warning}}<div class="card signs"><b>Warning signs</b> (one each, so not treated as a compromise; check that you can explain them)
<ul>{{range .Warning}}<li>{{.Host}}: {{range .Signs}}{{.}}{{end}}</li>{{end}}</ul></div>{{end}}
{{with .Live}}{{if .Notice}}<div class="card notice">{{.Notice}}</div>{{end}}
{{if .Self}}<div class="card signs">{{if .SelfWeak}}<b>whitehat's own scheduled tasks on this computer should be registered again.</b> {{if .SelfRisk}}They run; until they are registered again, a program running as your account could use them to gain administrator rights.{{else}}They run, but not always: each line says when they do not.{{end}}{{else}}<b>whitehat's own scheduled tasks are not working on this computer.</b> What should run by itself here may not have run, so this page can be older than it looks.{{end}}
<ul>{{range .Self}}<li>{{.}}</li>{{end}}</ul>
<form method="post" action="/run/start-with"><p><button>Start with this computer</button></p></form>
<p class="muted">To put it right: {{.SelfFix}}. The button &ldquo;Run doctor&rdquo; under Tools shows the same list.</p></div>{{end}}
{{if .Checked}}<div class="card checked {{or .CheckedTone "note"}}"><p>{{.Checked}}</p>{{with .CheckedLines}}<ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}</div>{{end}}
{{with .Result}}<div class="card result {{if .Refused}}warn{{else if .Failed}}bad{{else}}good{{end}}"><h2>{{.Title}}{{if .Refused}}: not possible yet, nothing was changed{{else if .Failed}}: did not finish cleanly{{end}}</h2><pre>{{.Output}}</pre>
{{with .Confirm}}<form method="post" action="/run/{{.ID}}"><p><button class="danger">{{.Label}}</button></p><p class="muted">{{.Hint}}</p></form>{{end}}</div>{{end}}{{end}}
{{if .Stale}}<div class="card stale">This picture is {{.AgeDays}} days old. Collect from the hosts and run <code>whitehat assess</code> to bring it up to date.</div>{{end}}

<section class="page home">
<div class="dash">
<div class="rows">
<div class="card row"><div class="badge"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="7"/><circle cx="12" cy="12" r="2"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/></svg></div>
<div class="what"><b>Assessment</b><span class="quiet">{{if .Checked}}Last run {{.Checked}}{{else}}Not run yet{{end}}{{with .Live}}{{if .Auto}}. {{.Auto}}{{end}}{{end}}</span></div>
{{if .Live}}<form method="post" action="/run/assess"><button>Re-assess</button></form>{{end}}</div>
<div class="card row {{.Class}}"><div class="badge"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg></div>
<div class="what"><b>Findings</b><span>{{.Headline}}</span></div>
<a class="btn" href="#findings">See details</a></div>
{{with .Live}}{{with .Feeds}}<div class="card row"><div class="badge"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 18a5 5 0 0 1 .5-9.9A6 6 0 0 1 19 10a4 4 0 0 1-1 8"/><path d="M12 12v8M9 17l3 3 3-3"/></svg></div>
<div class="what"><b>Threat data</b><span class="quiet">Updated every {{.Every}} while this page runs</span></div>
<a class="btn" href="#feeds">Change</a></div>{{end}}
<div class="card row"><div class="badge"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg></div>
<div class="what"><b>Live watch</b><span class="quiet">Checks this computer for signs of an attack in progress</span></div>
<form method="post" action="/run/watch-status"><button>Status</button></form></div>
<div class="card row"><div class="badge"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 13h6M9 17h6"/></svg></div>
<div class="what"><b>Decoy files</b><span class="quiet">Bait files that report when something changes them</span></div>
<form method="post" action="/run/decoy-status"><button>Check</button></form></div>{{end}}
</div>
<div class="card score {{.ScoreClass}}">
<h2>Security score</h2>
{{if .HasScore}}<svg viewBox="0 0 200 172" role="img" aria-label="Security score {{.Score}} out of 100: {{.ScoreLabel}}">
<circle class="gauge-track" cx="100" cy="100" r="80" fill="none" stroke-width="15" stroke-linecap="round" stroke-dasharray="377 503" transform="rotate(135 100 100)"/>
{{if .ScoreDash}}<circle class="gauge-value" cx="100" cy="100" r="80" fill="none" stroke-width="15" stroke-linecap="round" stroke-dasharray="{{.ScoreDash}} 503" transform="rotate(135 100 100)"/>{{end}}
<text class="gauge-s" x="100" y="72" text-anchor="middle">out of 100</text>
<text class="gauge-n" x="100" y="114" text-anchor="middle">{{.Score}}</text>
<text class="gauge-l" x="100" y="138" text-anchor="middle">{{.ScoreLabel}}</text></svg>
<p class="sub">{{.Subline}}</p>
<p class="muted">It starts at 100 and each open finding takes points off: critical 25, high 15, medium 5, low 1. It shows how much is open, as of the last assessment. It does not measure how safe you are.</p>
{{else}}<p class="sub"><b>{{.Headline}}</b></p><p class="muted">{{.Subline}}</p>{{if and .Live .FirstRead}}<form method="post" action="/run/{{.FirstRead}}"><p><button>Check this computer</button></p></form><p class="muted">Reads this computer and changes nothing on it. Windows asks for administrator approval; it takes a few minutes.</p>{{end}}<p class="muted">There is no score until a computer has been read and assessed.</p>{{end}}
</div>
</div>

<div class="grid tiles">
{{range .Tiles}}<div class="card tile {{.Class}}"><b>{{.N}}</b>{{.Label}}</div>
{{end}}</div>

{{with .Agent}}<h2>The agent's list</h2>
<div class="card agent{{if .Quiet}} quiet-run{{end}}">
{{if .Ran}}<p class="muted">Last round {{.At}}.{{if .Quiet}} <b>That is more than a day ago, so the scheduled task for it may have stopped.</b>{{end}} {{if .Steps}}By itself it {{range $i, $s := .Steps}}{{if $i}}; {{end}}{{$s.Did}}{{if $s.Note}} ({{$s.Note}}){{end}}{{end}}.{{else}}It had nothing to do by itself: the threat data and the assessment were current.{{end}} A round reaches no host, collects nothing and fixes nothing.</p>
{{else}}<p class="muted">No round has been made yet. A round fetches threat data, assesses and writes a briefing when they are due, and reaches no host: <code>whitehat agent -env &lt;this folder&gt;</code>. This list is worked out from what is in the folder now.</p>{{end}}
{{if .Following}}<p><b>What it keeps looking into by itself</b></p>
<ul>{{range .Following}}<li>{{.}}</li>
{{end}}</ul>
<p class="muted">These are questions a briefing could not settle. At each newer inventory the local model looks again, in the inventories already collected, and is shown what it looked up before. Its opinion changes no finding.</p>{{end}}
{{if .Needs}}<p><b>What it needs from you, most urgent first</b></p>
<ol>{{range .Needs}}<li>{{.Text}}{{if .How}}<br><span class="muted">{{.How}}</span>{{end}}</li>
{{end}}</ol>
<p class="muted">The order is a fixed rule and the words are whitehat's own. No model adds to this list or ranks it.</p>
{{else}}<p>It needs nothing from you right now.</p>{{end}}</div>
{{end}}{{if .Cases}}<h2 id="cases">Open cases</h2>
<p class="muted">A case is opened when a computer shows two or more signs of an attack, or was in contact with a botnet's command server. The steps and their words are a fixed list of whitehat's. It marks a step only when this folder shows it was done; the others are yours to mark. Marking a step or closing a case writes the case file and nothing else: no computer is reached or changed.</p>
{{range .Cases}}{{$id := .ID}}<div class="card case"><p><b>{{.Host}}</b> <span class="pill bad">case open</span> <span class="muted">since {{.Opened}}{{if .From}}: {{.From}}{{end}}. {{.Done}} of {{.Total}} steps are marked. Case {{.ID}}.</span></p>
{{if .Signs}}<p>The signs:</p><ul>{{range .Signs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<ol>{{range .Steps}}<li>{{if .Done}}<span class="pill good">done</span> {{end}}{{.Text}}
{{if .Done}}<br><span class="muted">Marked by {{.By}}, {{.At}}{{if .Note}}: {{.Note}}{{end}}</span>
{{else}}{{if .How}}<br><span class="muted">{{.How}}</span>{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/case/done/{{$id}}/{{.ID}}#cases"><input type="text" name="note" maxlength="200" autocomplete="off" placeholder="What you did (optional)" aria-label="What you did"> <button>I did this</button></form>{{end}}{{end}}</li>
{{end}}</ol>
{{if .Evidence}}<p>The evidence, as it was when the case was opened{{if .Tampered}}. <b>A file is no longer as it was. Something changed or removed it after the case was opened.</b>{{end}}</p>
<ul>{{range .Evidence}}<li>{{if .Bad}}<span class="pill bad">{{.State}}</span>{{else}}<span class="pill good">{{.State}}</span>{{end}} <code>{{.Path}}</code> <span class="muted">sha256 {{.SHA}}</span></li>{{end}}</ul>{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/case/close/{{.ID}}#cases"><input type="text" name="note" maxlength="200" autocomplete="off" required placeholder="How it ended, in your words" aria-label="How it ended"> <button>Close this case</button> <span class="muted">A closed case is kept. The same signs do not open it again.</span></form>
{{else}}<p class="muted">Mark a step or close the case on the live page (<code>whitehat ui</code>), or with <code>whitehat case</code>.</p>{{end}}</div>
{{end}}{{end}}{{if .ClosedCases}}<p class="muted">{{.ClosedCases}} closed {{if eq .ClosedCases 1}}case is{{else}}cases are{{end}} kept: <code>whitehat case -env &lt;this folder&gt; -list</code></p>
{{end}}{{with .Alone}}<h2>What whitehat did by itself</h2>
<div class="card alone{{if .Quiet}} quiet-run{{end}}">
{{if .On}}<p>The charter says <code>auto_actions: safe</code>, so whitehat puts these right without asking, {{if .Away}}on the computer it runs on and, because the charter also says <code>remote_fixes: alone</code>, on its other Windows computers over your SSH access (never the updaters of your own folder there){{else}}on the computer it runs on and nowhere else{{end}}:</p>
<ul>{{range .May}}<li>{{.}}</li>{{end}}</ul>
<p class="muted">That list is compiled into whitehat: the protections it switches back on, and what you ticked under Settings, such as updates. No model, finding or inventory adds to it or starts a run{{if not .Away}}, and it reaches no other host{{end}}. Updaters run in the background, within the hour the task gives each run; most at most once a day. A protection you answered &ldquo;I expect this&rdquo; about is left as it is. To stop all of it, set the rule back to <code>auto_actions | approve</code> in CHARTER.md{{if .Away}}; to stop only what it does on the other computers, <code>remote_fixes | ssh</code>{{end}}.</p>
<p>{{if .Silent}}<b>{{.Last}}</b>{{else}}{{.Last}}{{end}}</p>
{{else if .Was}}<p>The charter no longer says <code>auto_actions: safe</code>, so whitehat changes nothing by itself now. This is what it did while it was allowed to:</p>
{{else}}<p>On this computer whitehat changes nothing by itself: the charter here does not say <code>auto_actions: safe</code>.</p>{{end}}
{{if .Hosts}}<p>Other computers. Each has its own whitehat, which acts only on that computer and under the copy of the charter kept there. This is its own record, read from the inventory it sent:</p>
<ul>{{range .Hosts}}<li><b>{{.Host}}</b>: {{if .Silent}}<b>{{.Last}}</b>{{else}}{{.Last}}{{end}}</li>{{end}}</ul>{{end}}
{{if .Acts}}<ul>{{range .Acts}}<li><span class="muted">{{.At}}{{if .Host}} · {{.Host}}{{end}}{{if .Over}} · from this computer, over SSH{{end}}</span> <b>{{.Title}}</b>: {{if .Failed}}<span class="pill bad">not fixed</span>{{else if .Update}}<span class="pill good">updated</span>{{else if .Fix}}<span class="pill good">fixed</span>{{else}}<span class="pill good">switched back on</span>{{end}}{{if .Again}} <span class="pill warn">again within a day</span>{{end}}
<br><span class="muted">{{.Detail}}</span>
{{if .Again}}<br>Something keeps switching this off. If it is not you, treat it as a sign of an attack and look at the findings for this computer.{{end}}
{{if and .Fix .Undo}}<br><span class="muted">To put it back as it was, {{if .Over}}on this computer{{else}}from a window opened as administrator{{end}}: <code>{{.Undo}}</code></span>{{else if .Undo}}<br><span class="muted">To put it back as it was, {{if .Remote}}on {{.Host}}, {{end}}from a window opened as administrator: <code>{{.Undo}}</code></span>{{else if .Keep}}<br><span class="muted">{{.Keep}}</span>{{else if .Fix}}{{else if .Update}}{{if not .Failed}}<br><span class="muted">whitehat takes no update out again; the program's own uninstaller or Windows' update history does.</span>{{end}}{{else if not .Failed}}<br><span class="muted">whitehat will not switch this off again. If you meant it off, switch it off in Windows Security and answer &ldquo;I expect this&rdquo; on its finding; then whitehat leaves it.</span>{{end}}</li>
{{end}}</ul>
<p class="muted">The last 30 days, newest first. Every change is also in whitehat's log of changes on the computer it was made on.</p>
{{else}}<p class="muted">It has changed nothing by itself in the last 30 days.</p>{{end}}</div>
{{end}}{{if .Questions}}<h2>Questions for you</h2>
<p class="muted">The models could not settle these between them, and the answer is something only you know. Your answer is remembered as your decision and shown to the model next time. A yes given at this computer also takes the finding out of the open ones and out of the score, for as long as it stays about the same things. The questions are whitehat's own words, not a model's.</p>
{{range .Questions}}<div class="card ask"><span class="pill {{.Class}}">{{.Severity}}</span> <span class="muted">{{.Host}}: {{.Title}}</span>
<h3>{{.Ask}}</h3>
<p class="muted">{{.Why}}</p>{{if .Peers}}
<p class="muted">{{.Peers}}</p>{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/decide/expected/{{.Key}}"><input type="text" name="note" maxlength="200" autocomplete="off" placeholder="Why (optional)" aria-label="Why"> <button>Yes, I expect this</button> <button formaction="/run/decide/unexpected/{{.Key}}">No, I do not expect this</button></form>
{{else if .Token}}<form class="fixit" method="post" action="answer"><input type="hidden" name="q" value="{{.Token}}"> <button name="a" value="yes">Yes, I expect this</button> <button name="a" value="no">No, I do not expect this</button></form>
<p class="muted">Your answer is kept with your other decisions, marked as given on this page. It closes no finding and changes nothing on any computer. To take one back: <code>whitehat decisions -forget</code> on the computer.</p>
{{else}}<p class="muted">Answer on the live page (<code>whitehat ui</code>), or with <code>whitehat decisions -key {{.Key}} -verdict expected|unexpected</code>.</p>{{end}}</div>
{{end}}{{if .MoreQuestions}}<p class="muted">{{.MoreQuestions}} more {{if eq .MoreQuestions 1}}question waits{{else}}questions wait{{end}} behind these.</p>{{end}}
{{end}}{{with .Brief}}<h2>Briefing</h2>
<div class="card brief"><p>{{.Summary}}</p>
<p class="muted">Written by whitehat on {{.At}}. {{if .Older}}<b>An assessment has run since</b>, so some of this may be out of date. {{end}}Nothing on any host was touched and nothing was changed: every finding stays open and the score is as it was. The opinions are a model's; whitehat checked only that the names and numbers in them occur in what the model looked up.</p>
{{range .Groups}}<h3>{{.Title}}</h3><p class="muted">{{.Lead}}</p>
<ul>{{range .Items}}<li><span class="pill {{.Class}}">{{.Severity}}</span> {{if .New}}<span class="pill note">new</span> {{end}}<b>{{.Host}}: {{.Title}}</b>
{{range .Opinions}}<br><span class="muted">{{.Model}}:</span> {{.Says}}{{if .Why}}. {{.Why}}{{end}}
{{end}}{{with .Note}}<br><span class="muted">{{.}}</span>{{end}}</li>
{{end}}</ul>
{{end}}<p class="muted">Open a finding under <a href="#findings">Findings</a> to see it in full, to answer it yourself{{if $.Live}} with &ldquo;I expect this&rdquo; or &ldquo;I do not expect this&rdquo;{{end}}, or to fix it.</p></div>
{{end}}{{if .First}}<h2>What to do first</h2>
{{range .First}}<details class="card first"><summary><b>{{.Title}}</b>
<span class="muted">{{.Host}} · {{.Severity}} · open since {{.Since}}{{if .ReadAgo}} · as {{.Host}} stood {{.ReadAgo}}{{end}}{{if .Exploited}} · being exploited in the wild{{end}}</span></summary>
<div class="body">{{if .AsOf}}<p class="muted">{{.AsOf}}</p>{{end}}{{if .Waiting}}<p class="text"><b>Nothing newer to install yet.</b> {{.Waiting}}</p>{{else}}<p class="text">{{.Todo}}</p>{{end}}{{if .Tried}}<p class="muted"><b>Fixing it by itself.</b> {{.Tried}}</p>{{end}}</div></details>
{{end}}{{if .MoreUrgent}}<p class="muted">{{.MoreUrgent}} more critical or high {{if eq .MoreUrgent 1}}finding is{{else}}findings are{{end}} listed under <a href="#findings">Findings</a>.</p>{{end}}{{end}}
</section>

<section class="page" id="findings">
<h2>Findings by host</h2>
{{if and $.Live .FixAll}}{{with .FixAll}}<div class="card"><form class="fixit" method="post" action="/run/fix-all/go#findings"><button>Fix all {{.N}} now</button> <span class="muted">whitehat can fix {{.N}} of the open problems on {{.Where}} by itself. It does them one after the other, reads each computer again and says what is left.{{if .Prompt}} Windows asks for administrator approval once; nothing else is asked.{{else}} Nothing else is asked.{{end}}</span></form>
<details class="later"><summary class="muted">What it will fix</summary><ul>{{range .Lines}}<li>{{.}}</li>{{end}}</ul><p class="muted">Each is the same fix as the Fix this button on that finding. A finding that needs a look from you first keeps its own button and is left alone here.</p></details></div>
{{end}}{{end}}<div class="grid hosts">
{{range .Hosts}}<div class="card host {{.Class}}"><h3>{{.Name}}</h3>
<p><span class="pill {{.Class}}">{{.Status}}</span></p>
<p class="muted">{{.Urgent}} urgent · {{.Plan}} to plan · {{.Minor}} minor<br>Checks: {{.Passed}} passed, {{.Failed}} failed, {{.Skips}} not possible</p>
{{if .AsOf}}<p class="muted"><b>Not read today.</b> {{.AsOf}}</p>{{if and $.Live .Again}}<form class="fixit" method="post" action="/run/{{.Again}}#findings"><button>Read {{.Name}} again now</button> <span class="muted">Read-only; takes a few minutes. The findings then show how it stands now.</span></form>{{end}}{{end}}
{{range .Findings}}<details><summary><span class="pill {{.Class}}">{{.Severity}}</span> {{.Title}}</summary>
<div class="body"><p class="text">{{.Detail}}</p>
<p><b>What to do</b></p>{{if .Waiting}}<p class="text"><b>Nothing newer to install yet.</b> {{.Waiting}}</p>
<details class="later"><summary class="muted">Once a fixed version is out</summary><p class="text">{{.Todo}}</p></details>
{{else}}<p class="text">{{.Todo}}</p>
{{end}}<p class="muted">Open since {{.Since}} ({{.Days}} {{if eq .Days 1}}day{{else}}days{{end}}). Evidence: {{.Evidence}}</p>
{{if .Tried}}<p class="muted"><b>Fixing it by itself.</b> {{.Tried}}</p>
{{end}}{{if .Decided}}<p class="muted">You marked this <b>{{if eq .Decided "expected"}}expected{{else}}not expected{{end}}</b> on {{.DecidedAt}}{{if .DecisionNote}}: &ldquo;{{.DecisionNote}}&rdquo;{{end}}. {{if .StillOpen}}It is open all the same: {{.StillOpen}}{{else}}It stays open.{{end}}</p>
{{if .Always}}{{if $.Live}}<form class="fixit" method="post" action="/run/decide/always/{{.Key}}#findings"><button>Always expect this here</button> <span class="muted">You have answered &ldquo;I expect this&rdquo; about this {{.Always}} times. With this, whitehat stops asking when it lists something more, unless it gets more severe. What it lists stays on this page.</span></form>
{{else}}<p class="muted">You have answered &ldquo;I expect this&rdquo; about this {{.Always}} times. To stop being asked when it lists something more: <code>whitehat decisions -key {{.Key}} -always</code></p>{{end}}{{end}}
{{end}}{{if .Peers}}<p class="muted">{{.Peers}}</p>
{{end}}{{if $.Live}}<form class="fixit" method="post" action="/run/decide/expected/{{.Key}}#findings"><input type="text" name="note" maxlength="200" autocomplete="off" placeholder="Why (optional)" aria-label="Why"> <button>I expect this</button> <button formaction="/run/decide/unexpected/{{.Key}}#findings">I do not expect this</button> <span class="muted">whitehat remembers your answer and shows it to the model. &ldquo;I expect this&rdquo; also takes the finding out of the open ones and out of the score while it stays about the same things. Nothing on any computer changes.</span></form>
{{if $.Live.CanInvestigate}}<form class="fixit" method="post" action="/run/investigate/{{.Key}}#findings"><button>Investigate</button> <span class="muted">The local model looks this up in the inventory already collected and gives an opinion. Changes nothing; can take a few minutes.</span></form>
{{end}}{{if and .Fixable $.Live.CanFix (not .Waiting)}}<form class="fixit" method="post" action="/run/fix/{{.Key}}#findings"><button>Fix this</button> <span class="muted">Starts at once and does what is said above. On this computer Windows asks for administrator approval first; nothing else is asked.</span></form>
{{else if and $.Live.CanDraft .Draft (not .Waiting)}}<form class="fixit" method="post" action="/run/propose/{{.Key}}#findings"><button>Suggest a fix</button> <span class="muted">Nothing is set up for this finding yet. The local model picks one of whitehat's built-in fixes; you approve it before anything runs.</span></form>
{{else if and .Read $.Live (not .Waiting)}}<form class="fixit" method="post" action="/run/{{.Read}}#findings"><button>{{if eq .Read "recheck"}}Check this computer{{else}}Read {{.Host}} now{{end}}</button> <span class="muted">Reads it and changes nothing on it; takes a few minutes.{{if eq .Read "recheck"}} Windows asks for administrator approval.{{end}}</span></form>
{{else if and (not .Fixable) (not .Waiting)}}<p class="muted">Nothing that whitehat can switch or install settles this one: it is a question for you. If it is as you expect, &ldquo;I expect this&rdquo; above takes it out of the open findings; otherwise follow the steps under What to do.</p>{{end}}{{else if .PhoneFix}}<form class="fixit" method="post" action="answer"><input type="hidden" name="q" value="{{.PhoneFix}}"> <button name="a" value="fix">Fix this</button> <span class="muted">Starts at once on {{.Host}} and does what is said above; whitehat then reads {{.Host}} again. Nothing else is asked. This page shows the finding as fixed when it is done; load it again in a few minutes.</span></form>{{end}}</div></details>
{{end}}</div>
{{end}}</div>
{{if .Settled}}<h2>Fixed by whitehat, to be confirmed</h2>
<div class="card"><p class="muted">whitehat applied the fix for these and its own check afterwards found the problem gone. They no longer count in the score or the lists above. The next collection of the host confirms it, or opens the finding again.</p>
<ul>{{range .Settled}}<li><span class="pill good">fixed {{.FixedAt}}</span> {{.Host}}: {{.Title}}</li>{{end}}</ul></div>{{end}}
{{if .Waiting}}<h2>Waiting on the maker</h2>
<div class="card"><p class="muted">There is nothing to install for these yet, so they do not count in the score or the lists above. whitehat compares again at each assessment; one comes back as open when a fixed version is out.</p>
{{range .Waiting}}<details><summary><span class="pill note">waiting</span> {{.Host}}: {{.Title}} <span class="muted">({{.Severity}})</span></summary>
<div class="body"><p class="text"><b>Nothing newer to install yet.</b> {{.Waiting}}</p><p class="text">{{.Detail}}</p>
{{if .Todo}}<details class="later"><summary class="muted">Once a fixed version is out</summary><p class="text">{{.Todo}}</p></details>
{{end}}
{{if and $.Live .Fixable $.Live.CanFix}}<form class="fixit" method="post" action="/run/fix/{{.Key}}#findings"><button>Look for updates again now</button> <span class="muted">Has whitehat's updaters look again, then reads the computer again.</span></form>{{end}}</div></details>
{{end}}</div>{{end}}
{{if .Expected}}<h2>You said you expect these</h2>
<div class="card"><p class="muted">You answered &ldquo;I expect this&rdquo; about each of these at this computer. They no longer count in the score, the lists above or the warning signs. One comes back as open when it is about something more than when you answered, or becomes more severe.</p>
{{range .Expected}}<details><summary><span class="pill note">{{if .Standing}}always expected, since{{else}}expected{{end}} {{.DecidedAt}}</span> {{.Host}}: {{.Title}} <span class="muted">({{.Severity}})</span></summary>
<div class="body">{{if .DecisionNote}}<p class="muted">Your words: &ldquo;{{.DecisionNote}}&rdquo;</p>{{end}}<p class="text">{{.Detail}}</p>
{{if $.Live}}<form class="fixit" method="post" action="/run/decide/unexpected/{{.Key}}#findings"><button>I do not expect this after all</button> <span class="muted">Opens the finding again.</span></form>
{{else}}<p class="muted">To open it again: <code>whitehat decisions -key {{.Key}} -verdict unexpected</code>, or forget the answer with <code>whitehat decisions -forget</code>.</p>{{end}}</div></details>
{{end}}</div>{{end}}
{{if .Follow}}<h2>Did the fixes hold?</h2>
<div class="card"><p class="muted">Every fix whitehat made in the last 30 days that has not been undone. A fix checks itself when it is made; whether it held is said by the next inventory of that host. whitehat does not fix anything again because of this list.</p>
<ul>{{range .Follow}}<li><span class="pill {{.Class}}">{{.Word}}</span> <b>{{.Host}}: {{.Title}}</b> <span class="muted">fixed {{.At}}{{if .Alone}}, by whitehat alone{{end}}</span><br>{{.Text}}</li>
{{end}}</ul></div>{{end}}</section>

{{if or .Compared .Bars}}<section class="page" id="changes">
{{if .Compared}}<h2>Since the last check</h2>
<div class="card"><p class="muted">Compared with the assessment of {{.Compared}}.</p>
{{if .New}}<p><b>New</b></p><ul>{{range .New}}<li><span class="pill {{.Class}}">{{.Severity}}</span> {{.Host}}: {{.Title}}</li>{{end}}</ul>{{end}}
{{if .Resolved}}<p><b>Resolved</b></p><ul>{{range .Resolved}}<li>{{.Host}}: {{.Title}}</li>{{end}}</ul>{{end}}
{{if not .New}}{{if not .Resolved}}<p>Nothing changed.</p>{{end}}{{end}}</div>{{end}}

{{if .Bars}}<h2>Trend</h2>
<div class="card trend"><p class="muted">Open findings at each assessment; the red part is critical or high.</p>
<svg viewBox="0 0 {{.ChartW}} 104" width="{{.ChartW}}" role="img" aria-label="Open findings per assessment">
{{range .Bars}}<g><title>{{.Tip}}</title><rect class="bar" x="{{.X}}" y="{{.Y}}" width="26" height="{{.H}}"/><rect class="barbad" x="{{.X}}" y="{{.UY}}" width="26" height="{{.UH}}"/><text x="{{.X}}" y="102">{{.Label}}</text></g>
{{end}}</svg></div>{{end}}
</section>{{end}}

{{with .Live}}<section class="page" id="tools">
<h2>Tools</h2>
<form class="card find" method="post" action="/find#tools"><label for="q">What do you want to do?</label>
<div><input id="q" name="q" type="search" maxlength="200" autocomplete="off" placeholder="for example: is my firewall on, clean up old files, I think I was hacked" value="{{with .Search}}{{.Query}}{{end}}"><button>Find</button></div>
{{with .Search}}{{if .Matches}}<p class="muted">{{.By}}</p><div class="grid actions">
{{range .Matches}}<div class="match"><button formaction="/run/{{.ID}}#tools"{{if eq .ID "emergency"}} class="danger"{{end}}>{{.Label}}</button><span class="muted">{{.Hint}}</span></div>
{{end}}</div>{{else if .Query}}<p class="muted">{{.By}}No button matches that. Try other words, or pick from the groups below.</p>{{end}}{{end}}</form>
{{range $i, $g := .Groups}}<details class="group"{{if or (not $i) (eq $g.Name "Emergency")}} open{{end}}><summary>{{$g.Name}} <span class="muted">({{len $g.Actions}})</span></summary>
<div class="grid actions">
{{range $g.Actions}}<form class="card" method="post" action="/run/{{.ID}}#tools"><button{{if eq .ID "stop"}} class="stop"{{end}}{{if eq .ID "emergency"}} class="danger"{{end}}>{{.Label}}</button><span class="muted">{{.Hint}}</span></form>
{{end}}</div></details>
{{end}}{{with .Feeds}}<form class="card feeds" id="feeds" method="post"><strong>Threat data is updated every {{.Every}}</strong> while this page is running.{{if .Last}} {{.Last}}{{end}}
<div class="every">Update every: {{range .Choices}}<button formaction="/feeds-every/{{.Minutes}}#feeds"{{if .Current}} disabled{{end}}>{{.Label}}</button> {{end}}</div>
<span class="muted">It downloads CISA KEV, EPSS, OSV and Microsoft release data, and only what has changed since the last check. It uses the internet and sends nothing about your hosts.</span></form>{{end}}
<p class="muted">The buttons run whitehat on this computer, as you. Fix protections, Emergency stop and Reconnect change this computer only if the charter allows it; Start with this computer, Update now and Self-repair change whitehat itself here. Windows asks you before each of them. Trim logs removes old dated files from the environment folder. Check this computer again reads this computer and changes nothing on it; no button reads another computer unless the charter lets whitehat reach it. The page is served only to this computer.</p></section>{{end}}

<section class="page" id="about">
<h2>What this page does not tell you</h2>
<div class="card">
{{if .Coverage}}<details open><summary>{{len .Coverage}} things were not checked</summary><div class="body"><ul>{{range .Coverage}}<li>{{.}}</li>{{end}}</ul></div></details>{{else}}<p>The last assessment listed nothing as unchecked.</p>{{end}}
{{if .Unread}}<p class="muted">Earlier assessments that could not be read: {{range $i, $u := .Unread}}{{if $i}}, {{end}}{{$u}}{{end}}.</p>{{end}}
<p>{{if .Report}}The evidence for every finding is in the <a href="{{.Report}}">full report</a>{{if .PDF}} (<a href="{{.PDF}}">PDF</a>){{end}}.{{else}}The evidence for every finding is in the full report in this folder.{{end}}</p>
<p class="muted">Looking at this page changes nothing: a change is made only when you press a button, or by what your charter lets whitehat do by itself. This page runs no script and loads nothing from the network. <span id="times"></span></p>
</div>
</section>
</main>
</body>
</html>
`
