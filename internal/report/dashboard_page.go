package report

// dashboardPage is the overview page: a side bar, one card that says how
// things stand, then the detail sections. It is one self-contained file: no
// script, no font, image or style sheet from anywhere else.
//
// The side bar switches between the page's sections, which are shown one at a
// time with the CSS :target rule; a browser without :has() shows them all, one
// below the other. A section's scroll margin is huge on purpose: opening one
// must leave the window at the top, where the result of the last button is.
//
// What belongs to one finding, or to one group of tools, is a drawer: a panel
// that slides in from the right when its row is pressed, again with :target
// and no script. Closing it is a link back to the row it came from. The live
// page's own script (internal/ui, liveScript) makes closing smoother: Esc
// closes, and the page does not move.
//
// The page has two views. The plain one is for an owner who is not an
// engineer: short sentences, the buttons, and nothing about how whitehat
// works inside. "Developer mode" adds the rest: commands, charter rows, the
// evidence, the log of a fix, the agent's list and the briefing. Everything
// marked class "tech" shows only in developer mode, everything marked "easy"
// only in the plain view. The live page keeps the choice (Live.Dev); a page
// written to a file has a tick box that switches it while the file is open.
const dashboardPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';{{if .Live}} script-src 'self'; connect-src 'self';{{end}} base-uri 'none'; form-action {{.FormAction}}">
<meta name="referrer" content="{{if .Live}}same-origin{{else}}no-referrer{{end}}">
<meta name="viewport" content="width=device-width, initial-scale=1">
` + ColorSchemeMeta + `{{with .Live}}{{if .Reload}}<noscript><meta http-equiv="refresh" content="{{.Reload}}"></noscript>
{{else}}{{with .Result}}{{if .Reload}}<meta http-equiv="refresh" content="{{.Reload}};url=/#findings">
{{end}}{{end}}{{end}}{{end}}<title>Tenkai Security Overview</title>
<style>
:root{color-scheme:dark;--bg:#14171d;--side:#0e1116;--card:#1d222b;--raise:#262c37;--text:#e8ebf0;--muted:#9aa3b2;--line:#2c3340;
--bad:#ff7b6b;--bad-bg:#3a1d1a;--warn:#f2b84b;--warn-bg:#3a2d12;--note:#8fb4ff;--note-bg:#1a2a40;--good:#5fd08f;--good-bg:#15301f}
` + LightStyle + `*{box-sizing:border-box}
html{scroll-behavior:smooth}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;min-height:100vh}
/* The two views. Without :has() a page written to a file shows everything. */
body.simple .tech,body.dev .easy{display:none!important}
@supports selector(:has(a)){
body.static:not(:has(#devsw:checked)) .tech,body.static:has(#devsw:checked) .easy{display:none!important}
body.static:not(:has(#devsw:checked)) .clamp{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:5;line-clamp:5;overflow:hidden}
body.static:not(:has(#devsw:checked)) .more:checked+.clamp{display:block}
body.static:not(:has(#devsw:checked)) .log li:nth-child(n+9){display:none}
.page{display:none}
.page:target,.page:has(:target),main:not(:has(.page:target,.page :target)) .home{display:block}
body:has(.page:not(.home):target,.page:not(.home) :target) .side a.n-home svg{background:none}
body:has(#findings:target,#findings :target) .side a[href="#findings"] svg,body:has(#activity:target,#activity :target) .side a[href="#activity"] svg,
body:has(#tools:target,#tools :target) .side a[href="#tools"] svg,body:has(#about:target) .side a[href="#about"] svg{background:var(--raise)}
}
.page{scroll-margin-top:9999px}
.page>h2:first-child{margin-top:22px}
h2.sec{font-size:1.2rem}
main{flex:1;min-width:0;width:100%;max-width:1180px;margin:0 auto;padding:24px 28px 56px}
h1{font-size:1.35rem;margin:0}
h2{font-size:1.05rem;margin:34px 0 12px;scroll-margin-top:16px}
p{margin:0 0 8px}
.muted{color:var(--muted);font-size:.88rem}
.head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap}
.ver{color:var(--muted);font-size:.8rem;font-variant-numeric:tabular-nums;white-space:nowrap}
.upd{color:var(--warn);font-weight:600}
.updnow{margin:0}
.card{background:var(--card);border-radius:14px;padding:16px 18px;box-shadow:0 4px 14px var(--shadow,rgba(0,0,0,.28))}
.bad{--c:var(--bad);--cb:var(--bad-bg)}.warn{--c:var(--warn);--cb:var(--warn-bg)}
.note{--c:var(--note);--cb:var(--note-bg)}.good{--c:var(--good);--cb:var(--good-bg)}
.plain{--c:var(--text);--cb:var(--card)}
/* The card that says how things stand: the score, one sentence, one button. */
.hero{display:grid;grid-template-columns:210px minmax(0,1fr);gap:26px;align-items:center;margin-top:18px;padding:22px 24px}
.hero.bare{grid-template-columns:minmax(0,1fr)}
.hero .gauge{text-align:center}
.hero .gauge svg{width:100%;max-width:210px;height:auto}
.hero .gauge p{margin:0;font-weight:600}
.hero h2{margin:0 0 4px;font-size:1.5rem;line-height:1.2;color:var(--c,var(--text))}
.hero .sub{font-size:1rem;margin:0 0 14px}
.acts{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:0 0 10px}
.acts form{margin:0}
.gauge-track{stroke:var(--raise)}.gauge-value{stroke:var(--c)}
.gauge-n{fill:var(--text);font-size:44px;font-weight:700}.gauge-l{fill:var(--text);font-size:15px;font-weight:600}.gauge-s{fill:var(--muted);font-size:11px}
.rows{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:12px;margin-top:14px}
.row{display:flex;align-items:center;gap:14px}
.row .badge{flex:0 0 42px;height:42px;border-radius:50%;background:var(--raise);display:grid;place-items:center;color:var(--note)}
.row .badge svg{width:22px;height:22px}
.row .what{flex:1;min-width:0}
.row .what b{display:block;font-size:1rem}
.row .what span{font-size:.88rem;color:var(--c,var(--muted));font-weight:600;overflow-wrap:anywhere}
.row .what span.quiet{color:var(--muted);font-weight:400}
.row form{margin:0}
.stale{margin-top:14px;color:var(--warn);border:1px solid var(--warn)}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:14px}
.tiles{grid-template-columns:repeat(auto-fit,minmax(110px,1fr))}
.tile{display:block;color:var(--text);text-decoration:none;transition:background-color .12s}
a.tile:hover,a.tile:focus-visible{background:var(--raise)}
.tile b{display:block;font-size:1.8rem;line-height:1.1;color:var(--c)}
.hosts{grid-template-columns:repeat(auto-fit,minmax(300px,1fr));align-items:start}
.host h3{margin:0 0 4px;font-size:1.05rem;overflow-wrap:anywhere}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-size:.78rem;font-weight:600;color:var(--c);background:var(--cb);white-space:nowrap}
.first{margin-top:12px;border-left:5px solid var(--bad)}
.text{white-space:pre-wrap;overflow-wrap:anywhere;margin:0 0 8px}
/* The plain view shows the first lines of a long text; "Show all" is a tick box, since the page runs no script. */
.more{position:absolute;opacity:0;pointer-events:none}
body.simple .clamp{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:5;line-clamp:5;overflow:hidden}
body.simple .more:checked+.clamp{display:block}
.morel{display:inline-block;color:var(--note);cursor:pointer;font-size:.88rem;margin:0 0 8px;text-decoration:underline}
.more:checked+.clamp+.morel{display:none}
.more:focus-visible+.clamp+.morel{outline:2px solid var(--note);outline-offset:2px}
/* A row that opens a drawer, or leads to another section. */
a.item{display:flex;align-items:center;gap:10px;padding:11px 6px;border-top:1px solid var(--line);color:var(--text);text-decoration:none;scroll-margin:45vh 0;border-radius:6px}
a.item:hover,a.item:focus-visible{background:var(--raise)}
a.item .t{flex:1;min-width:0;overflow-wrap:anywhere}
a.item .t .muted{display:block}
a.item::after{content:"\203A";color:var(--muted);font-size:1.5rem;line-height:1;padding:0 4px}
a.item.card{border-top:0;border-radius:14px;padding:14px 18px}
a.item.first{border-left:5px solid var(--bad)}
.list{margin-top:10px}
.groups{grid-template-columns:repeat(auto-fit,minmax(230px,1fr))}
.groups a.item{margin:0;font-weight:600}
#tools>p{margin-top:16px}
/* The drawer itself. The shade behind it is a link that closes it. */
.drawer{display:none}
.drawer:target{display:block;position:fixed;inset:0;z-index:8}
.drawer .shade{position:absolute;inset:0;background:var(--shade,rgba(0,0,0,.62));cursor:default}
.drawer .sheet{position:absolute;top:0;right:0;bottom:0;width:min(600px,100%);overflow:auto;background:var(--card);padding:0 24px 48px;box-shadow:-10px 0 34px var(--sheet-shadow,rgba(0,0,0,.5));animation:slide .2s ease-out}
/* A long sheet scrolls inside itself; its name and Close stay in sight. On a very low window they scroll away with the rest. */
.sheet-head{position:sticky;top:0;z-index:1;background:var(--card);margin:0 -24px 14px;padding:14px 24px 10px;border-bottom:1px solid var(--line)}
.sheet-head::after{content:"";display:block;clear:both}
.sheet-head p{margin:0 0 4px}
@media (max-height:520px){.sheet-head{position:static}}
.drawer .sheet{overscroll-behavior:contain}.drawer .sheet:focus{outline:none}
@keyframes slide{from{transform:translateX(48px);opacity:0}to{transform:none;opacity:1}}
@media (prefers-reduced-motion:reduce){.drawer .sheet{animation:none}}
.sheet .x{float:right;margin:0 0 6px 14px}
.sheet h2{margin:0;font-size:1.25rem;line-height:1.25;overflow-wrap:anywhere}
.sheet h3{margin:22px 0 8px;padding-top:14px;border-top:1px solid var(--line);font-size:1rem}
.sheet-head+h3{margin-top:0;padding-top:0;border-top:0}
.sheet .grid{margin-top:8px}
.sheet .grid{grid-template-columns:1fr}
ul,ol{margin:0;padding-left:20px}
li{overflow-wrap:anywhere}
a{color:var(--note)}
details{border-top:1px solid var(--line);padding:8px 0}
summary{cursor:pointer;overflow-wrap:anywhere}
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
button.main,.btn.main{background:var(--note);color:var(--side);padding:9px 24px;font-size:.98rem}
button.main:hover,button.main:focus-visible,.btn.main:hover,.btn.main:focus-visible{background:transparent;color:var(--note)}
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
.takes{list-style:none;padding:0}.takes li{border-top:1px solid var(--line);padding:12px 2px}
.takes li{overflow:hidden}.log li{clear:right}.undo{float:right;margin:0 0 6px 14px}.undo button{padding:5px 16px}
.fixit{margin:10px 0 2px;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.fixit input{font:inherit;padding:6px 12px;min-width:200px;border-radius:99px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
.brief{margin-top:14px;border-left:5px solid var(--note)}
.brief h3{margin:14px 0 2px;font-size:.98rem}
.brief li{margin:8px 0}
.ask{margin-top:12px;border-left:5px solid var(--warn)}
.ask h3{margin:6px 0 4px;font-size:1.05rem}
.alone{margin-top:12px;border-left:5px solid var(--good)}
.alone.quiet-run{border-left-color:var(--warn)}
.alone li{margin:6px 0}
body.simple .log li:nth-child(n+9){display:none}
.notice{margin-top:14px;border:2px solid var(--bad);color:var(--bad);font-weight:600}
.notice form{margin:10px 0 0}.notice button{border-color:var(--bad);color:var(--bad)}
.notice button:hover,.notice button:focus-visible{background:var(--bad);color:var(--side)}
.checked{margin-top:14px;border-left:5px solid var(--c)}.checked p{font-weight:600}.checked li{margin:4px 0}
.fixing{margin-top:14px;border-left:5px solid var(--c)}.fixing h2{margin:0 0 2px}
.fixing progress{width:100%;height:14px;margin:10px 0 8px;accent-color:var(--c)}
.fixing .act{color:var(--warn);font-weight:700;font-size:1.05rem}.fixing form{margin-top:8px}
.signs{margin-top:14px;border-left:5px solid var(--warn)}
.alert{margin-top:14px;border:3px solid var(--bad)}
.alert h2{margin:0 0 8px;color:var(--bad);font-size:1.3rem}
pre{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.45 ui-monospace,Consolas,monospace;max-height:420px;overflow:auto}
` + SideStyle + `@media (max-width:820px){main{padding:16px 14px 40px}.hero{grid-template-columns:1fr}.row{flex-wrap:wrap}}
@media print{body{display:block}.page{display:block!important}
.drawer{display:block;position:static}.drawer .shade,.drawer .x{display:none}.drawer .sheet{position:static;width:auto;animation:none;box-shadow:none;padding:0 0 12px}.sheet-head{position:static;margin:0 0 8px;padding:0;border:0}}
</style>
</head>
<body class="{{if .Live}}{{if .Live.Dev}}dev{{else}}simple{{end}}{{else}}static{{end}}">
{{side .Live}}
<main id="top">
<div class="head"><h1>Tenkai Security Overview</h1>{{if .Version}}<span class="ver" title="The version of whitehat that wrote this page">whitehat v{{.Version}}{{with .Live}}{{if .Update}} · <a class="upd" href="{{.UpdateURL}}" target="_blank" rel="noopener noreferrer" title="Opens the page of that release, which says what is new">Update available: v{{.Update}}</a>{{end}}{{end}}</span>{{with .Live}}{{if .CanUpdate}}<form class="updnow" method="post" action="/run/update-now"><button>Update now</button></form>{{end}}{{end}}{{end}}</div>
<p class="muted">{{if .Checked}}Last assessment {{.Checked}}{{if .AgeDays}} ({{.AgeDays}} {{if eq .AgeDays 1}}day{{else}}days{{end}} ago){{end}}. {{end}}<span class="tech">Page written {{.Written}}.</span></p>
{{if .Likely}}<div class="card alert"><h2>Likely compromise</h2>
<p>The last assessment found two or more different signs of an intrusion on the same host, or contact with a botnet's command server. This is a rule, not a certainty, and it reflects the last collection, not this minute.</p>
{{range .Likely}}<p><b>{{.Host}}</b></p><ul>{{range .Signs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p><b>If you cannot explain every sign above:</b></p>
<ul><li>Take that computer off the network: pull the cable or switch Wi-Fi off{{if .Live}}, or use Emergency stop if it is this computer{{end}}.</li>
<li>Do not sign in to bank, mail or password-manager accounts from it.</li>
<li>From another device, change the passwords you used on it.</li>
<li>Leave it switched on<span class="tech"> and follow the incident-response skill</span>; the findings say where to look.</li></ul></div>{{end}}
{{with .Live}}{{with .Progress}}{{template "fixing" .}}{{end}}{{end}}
{{if .Warning}}<div class="card signs"><b>Warning signs</b> (one each, so not treated as a compromise; check that you can explain them)
<ul>{{range .Warning}}<li>{{.Host}}: {{range .Signs}}{{.}}{{end}}</li>{{end}}</ul></div>{{end}}
{{with .Live}}{{if .Notice}}<div class="card notice">{{cmds .Notice}}{{with .NoticeAct}}<form method="post" action="/run/{{.ID}}"><button>{{.Label}}</button></form>{{end}}</div>{{end}}
{{if .Self}}<div class="card signs"><p class="easy"><b>whitehat's background tasks need to be set up again on this computer.</b> Until then, its checks may not run by themselves.</p>
<div class="tech">{{if .SelfWeak}}<b>whitehat's own scheduled tasks on this computer should be registered again.</b> {{if .SelfRisk}}They run; until they are registered again, a program running as your account could use them to gain administrator rights.{{else}}They run, but not always: each line says when they do not.{{end}}{{else}}<b>whitehat's own scheduled tasks are not working on this computer.</b> What should run by itself here may not have run, so this page can be older than it looks.{{end}}
<ul>{{range .Self}}<li>{{.}}</li>{{end}}</ul></div>
<form method="post" action="/run/start-with"><p><button>Start with this computer</button></p></form>
<p class="muted tech">To put it right: {{.SelfFix}}. The button &ldquo;Run doctor&rdquo; under Tools shows the same list.</p></div>{{end}}
{{if .Checked}}<div class="card checked {{or .CheckedTone "note"}}"><p>{{cmds .Checked}}</p>{{with .CheckedLines}}<ul>{{range .}}<li>{{cmds .}}</li>{{end}}</ul>{{end}}</div>{{end}}
{{with .Result}}<div class="card result {{if .Refused}}warn{{else if .Failed}}bad{{else}}good{{end}}"><h2>{{.Title}}{{if .Refused}}: not possible yet, nothing was changed{{else if .Failed}}: did not finish cleanly{{end}}</h2><pre>{{cmds .Output}}</pre>
{{with .Confirm}}<form method="post" action="/run/{{.ID}}"><p><button class="danger">{{.Label}}</button></p><p class="muted">{{cmds .Hint}}</p></form>{{end}}</div>{{end}}{{end}}
{{if .Stale}}<div class="card stale">This picture is {{.AgeDays}} days old. <span class="easy">{{if .Live}}Under Tools, press &ldquo;Check this computer again&rdquo; to bring it up to date.{{else}}Check the computers again to bring it up to date.{{end}}</span><span class="tech">Collect from the hosts and run <code>whitehat assess</code> to bring it up to date.</span></div>{{end}}

<section class="page home">
<div class="card hero {{if .HasScore}}{{.ScoreClass}}{{else}}{{.Class}} bare{{end}}">
{{if .HasScore}}<div class="gauge"><svg viewBox="0 0 200 172" role="img" aria-label="Security score {{.Score}} out of 100: {{.ScoreLabel}}">
<circle class="gauge-track" cx="100" cy="100" r="80" fill="none" stroke-width="15" stroke-linecap="round" stroke-dasharray="377 503" transform="rotate(135 100 100)"/>
{{if .ScoreDash}}<circle class="gauge-value" cx="100" cy="100" r="80" fill="none" stroke-width="15" stroke-linecap="round" stroke-dasharray="{{.ScoreDash}} 503" transform="rotate(135 100 100)"/>{{end}}
<text class="gauge-s" x="100" y="72" text-anchor="middle">out of 100</text>
<text class="gauge-n" x="100" y="114" text-anchor="middle">{{.Score}}</text>
<text class="gauge-l" x="100" y="138" text-anchor="middle">{{.ScoreLabel}}</text></svg>
<p class="muted">Security score</p></div>{{end}}
<div class="say"><h2 class="{{.Class}}">{{.Headline}}</h2>
<p class="sub">{{cmds .Subline}}</p>
<div class="acts">{{if and .Live .FixAll}}<form method="post" action="/run/fix-all/go#findings"><button class="main">Fix all {{.FixAll.N}} now</button></form>
{{end}}{{if .HasScore}}<a class="btn{{if not (and .Live .FixAll)}} main{{end}}" href="#findings">See the findings</a>{{else if and .Live .FirstRead}}<form method="post" action="/run/{{.FirstRead}}"><button class="main">Check this computer</button></form>{{end}}</div>
{{if and .Live .FixAll}}<p class="muted">whitehat can fix {{.FixAll.N}} of the open problems by itself.{{if .FixAll.Prompt}} Windows asks you to approve once.{{end}}</p>{{end}}
{{if .HasScore}}<p class="muted easy">A higher score is better. Every open problem lowers it.</p>
<p class="muted tech">The score starts at 100 and each open finding takes points off: critical 25, high 15, medium 5, low 1. It shows how much is open, as of the last assessment. It does not measure how safe you are.</p>
{{else}}{{if and .Live .FirstRead}}<p class="muted">Reads this computer and changes nothing on it. Windows asks for administrator approval; it takes a few minutes.</p>{{end}}<p class="muted">There is no score until a computer has been read and assessed.</p>{{end}}
</div>
</div>

<div class="grid tiles">
{{range .Tiles}}<a class="card tile {{.Class}}" href="{{.Href}}"><b>{{.N}}</b>{{.Label}}</a>
{{end}}</div>

{{if .Questions}}<h2>Questions for you</h2>
<p class="muted easy">Only you know the answer to these. whitehat remembers what you say.</p>
<p class="muted tech">The models could not settle these between them, and the answer is something only you know. Your answer is remembered as your decision and shown to the model next time. A yes given at this computer, once you confirmed it (Confirm my answers), also takes the finding out of the open ones and out of the score, for as long as it stays about the same things. The questions are whitehat's own words, not a model's.</p>
{{range .Questions}}<div class="card ask"><span class="pill {{.Class}}">{{.Severity}}</span> <span class="muted">{{.Host}}: {{.Title}}</span>
<h3>{{cmds .Ask}}</h3>
<p class="muted tech">{{.Why}}</p>{{if .Peers}}
<p class="muted tech">{{.Peers}}</p>{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/decide/expected/{{.Key}}"><input class="tech" type="text" name="note" maxlength="200" autocomplete="off" placeholder="Why (optional)" aria-label="Why"> <button>Yes, I expect this</button> <button formaction="/run/decide/unexpected/{{.Key}}">No, I do not expect this</button></form>
{{else if .Token}}<form class="fixit" method="post" action="answer"><input type="hidden" name="q" value="{{.Token}}"> <button name="a" value="yes">Yes, I expect this</button> <button name="a" value="no">No, I do not expect this</button></form>
<p class="muted tech">Your answer is kept with your other decisions, marked as given on this page. It closes no finding and changes nothing on any computer. To take one back: <code>whitehat decisions -forget</code> on the computer.</p>
{{else}}<p class="muted"><span class="easy">To answer, open whitehat&rsquo;s page on the computer it runs on.</span><span class="tech">Answer on the live page (<code>whitehat ui</code>), or with <code>whitehat decisions -key {{.Key}} -verdict expected|unexpected</code>.</span></p>{{end}}</div>
{{end}}{{if .MoreQuestions}}<p class="muted">{{.MoreQuestions}} more {{if eq .MoreQuestions 1}}question waits{{else}}questions wait{{end}} behind these.</p>{{end}}
{{end}}{{if .First}}<h2>What to do first</h2>
{{range .First}}<a class="card item first" href="#{{ref .Key}}"><span class="t"><b>{{.Title}}</b>
<span class="muted">{{.Host}} · {{.Severity}} · open since {{.Since}}{{if .ReadAgo}} · as {{.Host}} stood {{.ReadAgo}}{{end}}{{if .Exploited}} · being exploited in the wild{{end}}{{if .Waiting}} · nothing newer to install yet{{end}}</span></span></a>
{{end}}{{if .MoreUrgent}}<p class="muted">{{.MoreUrgent}} more critical or high {{if eq .MoreUrgent 1}}finding is{{else}}findings are{{end}} listed under <a href="#findings">Findings</a>.</p>{{end}}{{end}}
{{if .Cases}}<h2 id="cases">Open cases</h2>
<p class="muted easy">whitehat saw signs of an attack. Work through the steps, and mark each one when it is done.</p>
<p class="muted tech">A case is opened when a computer shows two or more signs of an attack, or was in contact with a botnet's command server. The steps and their words are a fixed list of whitehat's. It marks a step only when this folder shows it was done; the others are yours to mark. Marking a step or closing a case writes the case file and nothing else: no computer is reached or changed.</p>
{{range .Cases}}{{$id := .ID}}<div class="card case"><p><b>{{.Host}}</b> <span class="pill bad">case open</span> <span class="muted">since {{.Opened}}{{if .From}}: {{.From}}{{end}}. {{.Done}} of {{.Total}} steps are marked.<span class="tech"> Case {{.ID}}.</span></span></p>
{{if .Signs}}<p>The signs:</p><ul>{{range .Signs}}<li>{{.}}</li>{{end}}</ul>{{end}}
<ol>{{range .Steps}}<li>{{if .Done}}<span class="pill good">done</span> {{end}}{{cmds .Text}}
{{if .Done}}<br><span class="muted">Marked by {{.By}}, {{.At}}{{if .Note}}: {{.Note}}{{end}}</span>
{{else}}{{if .How}}<br><span class="muted">{{cmds .How}}</span>{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/case/done/{{$id}}/{{.ID}}#cases"><input type="text" name="note" maxlength="200" autocomplete="off" placeholder="What you did (optional)" aria-label="What you did"> <button>I did this</button></form>{{end}}{{end}}</li>
{{end}}</ol>
{{if .Evidence}}<div class="tech"><p>The evidence, as it was when the case was opened{{if .Tampered}}. <b>A file is no longer as it was. Something changed or removed it after the case was opened.</b>{{end}}</p>
<ul>{{range .Evidence}}<li>{{if .Bad}}<span class="pill bad">{{.State}}</span>{{else}}<span class="pill good">{{.State}}</span>{{end}} <code>{{.Path}}</code> <span class="muted">sha256 {{.SHA}}</span></li>{{end}}</ul></div>{{if .Tampered}}<p class="easy"><b>A file kept as evidence is no longer as it was. Something changed or removed it after the case was opened.</b></p>{{end}}{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/case/close/{{.ID}}#cases"><input type="text" name="note" maxlength="200" autocomplete="off" required placeholder="How it ended, in your words" aria-label="How it ended"> <button>Close this case</button> <span class="muted">A closed case is kept. The same signs do not open it again.</span></form>
{{else}}<p class="muted"><span class="easy">To mark a step or close the case, open whitehat&rsquo;s page on the computer it runs on.</span><span class="tech">Mark a step or close the case on the live page (<code>whitehat ui</code>), or with <code>whitehat case</code>.</span></p>{{end}}</div>
{{end}}{{end}}{{if .ClosedCases}}<p class="muted tech">{{.ClosedCases}} closed {{if eq .ClosedCases 1}}case is{{else}}cases are{{end}} kept: <code>whitehat case -env &lt;this folder&gt; -list</code></p>
{{end}}
<div class="rows tech">
<div class="card row"><div class="badge"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="7"/><circle cx="12" cy="12" r="2"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/></svg></div>
<div class="what"><b>Assessment</b><span class="quiet">{{if .Checked}}Last run {{.Checked}}{{else}}Not run yet{{end}}{{with .Live}}{{if .Auto}}. {{.Auto}}{{end}}{{end}}</span></div>
{{if .Live}}<form method="post" action="/run/assess"><button>Re-assess</button></form>{{end}}</div>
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
</section>

<section class="page" id="findings">
<h2 class="sec">Findings</h2>
{{if and $.Live .FixAll}}{{with .FixAll}}<div class="card"><form class="fixit" method="post" action="/run/fix-all/go#findings"><button class="main">Fix all {{.N}} now</button> <span class="muted">whitehat can fix {{.N}} of the open problems on {{.Where}} by itself.{{if .Prompt}} Windows asks you to approve once.{{end}}<span class="tech"> It does them one after the other, reads each computer again and says what is left. Nothing else is asked.</span></span></form>
<a class="item" href="#fixall-list"><span class="t">What it will fix</span></a>
<div class="drawer" id="fixall-list"><a class="shade" href="#findings" tabindex="-1" aria-label="Close"></a><div class="sheet" role="dialog" aria-label="What Fix all will fix"><div class="sheet-head"><a class="btn x" href="#findings">Close</a>
<h2>What Fix all will fix</h2></div><ul>{{range .Lines}}<li>{{cmds .}}</li>{{end}}</ul><p class="muted">Each is the same fix as the Fix this button on that finding. A finding that needs a look from you first keeps its own button and is left alone here.</p></div></div></div>
{{end}}{{end}}<div class="grid hosts">
{{range .Hosts}}<div class="card host {{.Class}}"><h3>{{.Name}}</h3>
<p><span class="pill {{.Class}}">{{.Status}}</span></p>
<p class="muted">{{.Urgent}} urgent · {{.Plan}} to plan · {{.Minor}} minor<span class="tech"><br>Checks: {{.Passed}} passed, {{.Failed}} failed, {{.Skips}} not possible</span></p>
{{if .AsOf}}<p class="muted"><b>Not read today.</b> {{cmds .AsOf}}</p>{{if and $.Live .Again}}<form class="fixit" method="post" action="/run/{{.Again}}#findings"><button>Read {{.Name}} again now</button> <span class="muted">Read-only; takes a few minutes. The findings then show how it stands now.</span></form>{{end}}{{end}}
<div class="list">{{range .Findings}}<a class="item" id="i-{{ref .Key}}" href="#{{ref .Key}}"><span class="pill {{.Class}}">{{.Severity}}</span><span class="t">{{.Title}}</span></a>
<div class="drawer" id="{{ref .Key}}"><a class="shade" href="#i-{{ref .Key}}" tabindex="-1" aria-label="Close"></a><div class="sheet" role="dialog" aria-label="{{.Title}}"><div class="sheet-head"><a class="btn x" href="#i-{{ref .Key}}">Close</a>
<p><span class="pill {{.Class}}">{{.Severity}}</span> <span class="muted">{{.Host}}</span></p>
<h2>{{.Title}}</h2></div>
{{if .AsOf}}<p class="muted">{{cmds .AsOf}}</p>
{{end}}{{if gt (len .Detail) 420}}<input class="more" type="checkbox" id="m{{ref .Key}}" aria-label="Show all of the description"><p class="text clamp">{{cmds .Detail}}</p><label class="morel easy" for="m{{ref .Key}}">Show all</label>{{else}}<p class="text">{{cmds .Detail}}</p>{{end}}
<h3>What to do</h3>
{{if $.Live}}{{if and .Fixable $.Live.CanFix (not .Waiting)}}<form class="fixit" method="post" action="/run/fix/{{.Key}}#findings"><button class="main">Fix this</button> <span class="muted">Starts at once.<span class="tech"> It does what is said above.</span> On this computer Windows asks for administrator approval first; nothing else is asked.</span></form>
{{else if and $.Live.CanDraft .Draft (not .Waiting)}}<form class="fixit" method="post" action="/run/propose/{{.Key}}#findings"><button>Suggest a fix</button> <span class="muted">Nothing is set up for this finding yet. The local model picks one of whitehat's built-in fixes; you approve it before anything runs.</span></form>
{{else if and .Read (not .Waiting)}}<form class="fixit" method="post" action="/run/{{.Read}}#findings"><button class="main">{{if eq .Read "recheck"}}Check this computer{{else}}Read {{.Host}} now{{end}}</button> <span class="muted">Reads it and changes nothing on it; takes a few minutes.{{if eq .Read "recheck"}} Windows asks for administrator approval.{{end}}</span></form>
{{else if and (not .Fixable) (not .Waiting)}}<p class="muted">whitehat has no button that settles this one: it is a question for you. If it is as you expect, say so below; otherwise follow these steps.</p>{{end}}{{end}}
{{if .Waiting}}<p class="text"><b>Nothing newer to install yet.</b> {{cmds .Waiting}}</p>
<div class="tech"><p class="muted"><b>Once a fixed version is out</b></p><p class="text">{{.Todo}}</p></div>
{{else if gt (len .Todo) 420}}<input class="more" type="checkbox" id="n{{ref .Key}}" aria-label="Show all of the steps"><p class="text clamp">{{cmds .Todo}}</p><label class="morel easy" for="n{{ref .Key}}">Show all</label>
{{else}}<p class="text">{{cmds .Todo}}</p>
{{end}}{{if .TookBack}}<p class="text"><b>Taken back.</b> {{cmds .TookBack}}</p>
{{end}}{{if .Tried}}<p class="muted"><b>Fixing it by itself.</b> {{cmds .Tried}}</p>
{{end}}{{if $.Live}}<h3>Is this how you set it up?</h3>
{{if .Decided}}<p class="muted">You marked this <b>{{if eq .Decided "expected"}}expected{{else}}not expected{{end}}</b> on {{.DecidedAt}}{{if .DecisionNote}}: &ldquo;{{.DecisionNote}}&rdquo;{{end}}. {{if .StillOpen}}It is open all the same: {{cmds .StillOpen}}{{else}}It stays open.{{end}}</p>
{{if .Always}}<form class="fixit" method="post" action="/run/decide/always/{{.Key}}#findings"><button>Always expect this here</button> <span class="muted">You have answered &ldquo;I expect this&rdquo; about this {{.Always}} times.<span class="tech"> With this, whitehat stops asking when it lists something more, unless it gets more severe. What it lists stays on this page.</span></span></form>{{end}}
{{end}}<form class="fixit" method="post" action="/run/decide/expected/{{.Key}}#findings"><input class="tech" type="text" name="note" maxlength="200" autocomplete="off" placeholder="Why (optional)" aria-label="Why"> <button>I expect this</button> <button formaction="/run/decide/unexpected/{{.Key}}#findings">I do not expect this</button></form>
<p class="muted easy">&ldquo;I expect this&rdquo; takes it off the list and out of the score. Nothing on any computer changes.</p>
<p class="muted tech">whitehat remembers your answer and shows it to the model. &ldquo;I expect this&rdquo; also takes the finding out of the open ones and out of the score while it stays about the same things. Nothing on any computer changes.</p>
{{if $.Live.CanInvestigate}}<form class="fixit tech" method="post" action="/run/investigate/{{.Key}}#findings"><button>Investigate</button> <span class="muted">The local model looks this up in the inventory already collected and gives an opinion. Changes nothing; can take a few minutes.</span></form>
{{end}}{{else}}{{if .Decided}}<p class="muted">You marked this <b>{{if eq .Decided "expected"}}expected{{else}}not expected{{end}}</b> on {{.DecidedAt}}{{if .DecisionNote}}: &ldquo;{{.DecisionNote}}&rdquo;{{end}}. {{if .StillOpen}}It is open all the same: {{cmds .StillOpen}}{{else}}It stays open.{{end}}</p>
{{if .Always}}<p class="muted tech">You have answered &ldquo;I expect this&rdquo; about this {{.Always}} times. To stop being asked when it lists something more: <code>whitehat decisions -key {{.Key}} -always</code></p>{{end}}
{{end}}{{if .PhoneFix}}<form class="fixit" method="post" action="answer"><input type="hidden" name="q" value="{{.PhoneFix}}"> <button class="main" name="a" value="fix">Fix this</button> <span class="muted">Starts at once on {{.Host}}; whitehat then reads {{.Host}} again. Nothing else is asked. This page shows the finding as fixed when it is done; load it again in a few minutes.</span></form>{{end}}{{end}}
{{if .Peers}}<p class="muted tech">{{.Peers}}</p>
{{end}}<p class="muted tech">Open since {{.Since}} ({{.Days}} {{if eq .Days 1}}day{{else}}days{{end}}). Evidence: {{.Evidence}}</p>
</div></div>
{{end}}</div></div>
{{end}}</div>
{{if .Settled}}<h2>Fixed by whitehat, to be confirmed</h2>
<div class="card"><p class="muted easy">whitehat fixed these. The next check confirms it.</p>
<p class="muted tech">whitehat applied the fix for these and its own check afterwards found the problem gone. They no longer count in the score or the lists above. The next collection of the host confirms it, or opens the finding again.</p>
<ul>{{range .Settled}}<li><span class="pill good">fixed {{.FixedAt}}</span> {{.Host}}: {{.Title}}</li>{{end}}</ul></div>{{end}}
{{if .Waiting}}<h2>Waiting on the maker</h2>
<div class="card"><p class="muted easy">No update exists for these yet. whitehat keeps looking, and they do not count in the score.</p>
<p class="muted tech">There is nothing to install for these yet, so they do not count in the score or the lists above. whitehat compares again at each assessment; one comes back as open when a fixed version is out.</p>
<div class="list">{{range .Waiting}}<a class="item" id="i-{{ref .Key}}" href="#{{ref .Key}}"><span class="pill note">waiting</span><span class="t">{{.Host}}: {{.Title}} <span class="muted">{{.Severity}}</span></span></a>
<div class="drawer" id="{{ref .Key}}"><a class="shade" href="#i-{{ref .Key}}" tabindex="-1" aria-label="Close"></a><div class="sheet" role="dialog" aria-label="{{.Title}}"><div class="sheet-head"><a class="btn x" href="#i-{{ref .Key}}">Close</a>
<p><span class="pill note">waiting</span> <span class="muted">{{.Host}} · {{.Severity}}</span></p>
<h2>{{.Title}}</h2></div>
<p class="text"><b>Nothing newer to install yet.</b> {{cmds .Waiting}}</p>{{if gt (len .Detail) 420}}<input class="more" type="checkbox" id="m{{ref .Key}}" aria-label="Show all of the description"><p class="text clamp">{{cmds .Detail}}</p><label class="morel easy" for="m{{ref .Key}}">Show all</label>{{else}}<p class="text">{{cmds .Detail}}</p>{{end}}
{{if .Todo}}<div class="tech"><p class="muted"><b>Once a fixed version is out</b></p><p class="text">{{.Todo}}</p></div>
{{end}}
{{if and $.Live .Fixable $.Live.CanFix}}<form class="fixit" method="post" action="/run/fix/{{.Key}}#findings"><button>Look for updates again now</button> <span class="muted">Has whitehat's updaters look again, then reads the computer again.</span></form>{{end}}</div></div>
{{end}}</div></div>{{end}}
{{if .Expected}}<h2>You said you expect these</h2>
<div class="card"><p class="muted easy">You said these are as you set them up. They do not count in the score.</p>
<p class="muted tech">You answered &ldquo;I expect this&rdquo; about each of these at this computer. They no longer count in the score, the lists above or the warning signs. One comes back as open when it is about something more than when you answered, or becomes more severe.</p>
<div class="list">{{range .Expected}}<a class="item" id="i-{{ref .Key}}" href="#{{ref .Key}}"><span class="pill note">{{if .Standing}}always expected{{else}}expected{{end}}</span><span class="t">{{.Host}}: {{.Title}} <span class="muted">{{.Severity}} · {{if .Standing}}since {{end}}{{.DecidedAt}}</span></span></a>
<div class="drawer" id="{{ref .Key}}"><a class="shade" href="#i-{{ref .Key}}" tabindex="-1" aria-label="Close"></a><div class="sheet" role="dialog" aria-label="{{.Title}}"><div class="sheet-head"><a class="btn x" href="#i-{{ref .Key}}">Close</a>
<p><span class="pill note">{{if .Standing}}always expected, since{{else}}expected{{end}} {{.DecidedAt}}</span> <span class="muted">{{.Host}} · {{.Severity}}</span></p>
<h2>{{.Title}}</h2></div>
{{if .DecisionNote}}<p class="muted">Your words: &ldquo;{{.DecisionNote}}&rdquo;</p>{{end}}{{if gt (len .Detail) 420}}<input class="more" type="checkbox" id="m{{ref .Key}}" aria-label="Show all of the description"><p class="text clamp">{{cmds .Detail}}</p><label class="morel easy" for="m{{ref .Key}}">Show all</label>{{else}}<p class="text">{{cmds .Detail}}</p>{{end}}
{{if $.Live}}<form class="fixit" method="post" action="/run/decide/unexpected/{{.Key}}#findings"><button>I do not expect this after all</button> <span class="muted">Opens the finding again.</span></form>
{{else}}<p class="muted"><span class="easy">To open it again, open whitehat&rsquo;s page on the computer it runs on and press &ldquo;I do not expect this after all&rdquo;.</span><span class="tech">To open it again: <code>whitehat decisions -key {{.Key}} -verdict unexpected</code>, or forget the answer with <code>whitehat decisions -forget</code>.</span></p>{{end}}</div></div>
{{end}}</div></div>{{end}}
</section>

<section class="page" id="activity">
<h2 class="sec">Activity</h2>
{{if .Compared}}<h2 id="changes">Since the last check</h2>
<div class="card"><p class="muted">Compared with the assessment of {{.Compared}}.</p>
{{if .New}}<p><b>New</b></p><ul>{{range .New}}<li><span class="pill {{.Class}}">{{.Severity}}</span> {{.Host}}: {{.Title}}</li>{{end}}</ul>{{end}}
{{if .Resolved}}<p><b>Resolved</b></p><ul>{{range .Resolved}}<li>{{.Host}}: {{.Title}}</li>{{end}}</ul>{{end}}
{{if not .New}}{{if not .Resolved}}<p>Nothing changed.</p>{{end}}{{end}}</div>{{else}}<div class="card"><p>Nothing to compare yet: there has been only one check so far.</p></div>{{end}}
{{with .Alone}}<h2>What whitehat did by itself</h2>
<div class="card alone{{if .Quiet}} quiet-run{{end}}">
{{if .On}}<p class="easy">whitehat puts the safe things right by itself{{if .Away}}, on this computer and on your other computers{{else}} on this computer{{end}}. You can change that under Settings.</p>
<div class="tech"><p>The charter says <code>auto_actions: safe</code>, so whitehat puts these right without asking, {{if .Away}}on the computer it runs on and, because the charter also says <code>remote_fixes: alone</code>, on its other Windows computers over your SSH access (never the updaters of your own folder there){{else}}on the computer it runs on and nowhere else{{end}}:</p>
<ul>{{range .May}}<li>{{.}}</li>{{end}}</ul>
<p class="muted">That list is compiled into whitehat: the protections it switches back on, and what you ticked under Settings, such as updates. No model, finding or inventory adds to it or starts a run{{if not .Away}}, and it reaches no other host{{end}}. Updaters run in the background, within the hour the task gives each run; most at most once a day. A protection you answered &ldquo;I expect this&rdquo; about is left as it is. To stop all of it, set the rule back to <code>auto_actions | approve</code> in CHARTER.md{{if .Away}}; to stop only what it does on the other computers, <code>remote_fixes | ssh</code>{{end}}.</p></div>
<p>{{if .Silent}}<b>{{cmds .Last}}</b>{{else}}{{cmds .Last}}{{end}}</p>
{{else if .Was}}<p class="easy">whitehat changes nothing by itself now. This is what it did while it was allowed to:</p>
<p class="tech">The charter no longer says <code>auto_actions: safe</code>, so whitehat changes nothing by itself now. This is what it did while it was allowed to:</p>
{{else}}<p class="easy">whitehat changes nothing by itself on this computer. You can allow it under Settings.</p>
<p class="tech">On this computer whitehat changes nothing by itself: the charter here does not say <code>auto_actions: safe</code>.</p>{{end}}
{{if .Hosts}}<p class="easy">Your other computers:</p><p class="tech">Other computers. Each has its own whitehat, which acts only on that computer and under the copy of the charter kept there. This is its own record, read from the inventory it sent:</p>
<ul>{{range .Hosts}}<li><b>{{.Host}}</b>: {{if .Silent}}<b>{{cmds .Last}}</b>{{else}}{{cmds .Last}}{{end}}</li>{{end}}</ul>{{end}}
{{if .Acts}}<ul class="log">{{range .Acts}}<li>{{if and .UndoID $.Live}}<form class="undo" method="post" action="/run/undo/{{.UndoID}}#activity"><button aria-label="Undo: {{.Title}}">Undo</button></form>{{end}}<span class="muted">{{.At}}{{if .Host}} · {{.Host}}{{end}}{{if .Over}}<span class="tech"> · from this computer, over SSH</span>{{end}}</span> <b>{{.Title}}</b>: {{if .Failed}}<span class="pill bad">not fixed</span>{{else if .Update}}<span class="pill good">updated</span>{{else if .Fix}}<span class="pill good">fixed</span>{{else}}<span class="pill good">switched back on</span>{{end}}{{if .Again}} <span class="pill warn">again within a day</span>{{end}}{{if .Taken}} <span class="pill note">taken back {{.Taken}}</span>{{end}}
<br><span class="muted">{{cmds .Detail}}</span>
{{if .Again}}<br>Something keeps switching this off. If it is not you, treat it as a sign of an attack and look at the findings for this computer.{{end}}
<span class="tech">{{if .Taken}}{{else if and .Fix .Undo}}<br><span class="muted">To put it back as it was, {{if .Over}}on this computer{{else}}from a window opened as administrator{{end}}: <code>{{.Undo}}</code></span>{{else if .Undo}}<br><span class="muted">To put it back as it was, {{if .Remote}}on {{.Host}}, {{end}}from a window opened as administrator: <code>{{.Undo}}</code></span>{{else if .Keep}}<br><span class="muted">{{.Keep}}</span>{{else if .Fix}}{{else if .Update}}{{if not .Failed}}<br><span class="muted">whitehat takes no update out again; the program's own uninstaller or Windows' update history does.</span>{{end}}{{else if not .Failed}}<br><span class="muted">whitehat will not switch this off again. If you meant it off, switch it off in Windows Security and answer &ldquo;I expect this&rdquo; on its finding; then whitehat leaves it.</span>{{end}}</span></li>
{{end}}</ul>
<p class="muted"><span class="easy">The newest changes of the last 30 days. Developer mode lists them all.</span><span class="tech">The last 30 days, newest first. Every change is also in whitehat's log of changes on the computer it was made on.</span></p>
{{else}}<p class="muted">It has changed nothing by itself in the last 30 days.</p>{{end}}</div>
{{end}}{{if or .Take .TakeAway}}<h2>Take a fix back</h2>
<div class="card" id="takeback"><p>Has something stopped working since whitehat changed it? Undo puts it back as it was, and whitehat leaves it that way until you ask for the fix again.</p>
<a class="item" href="#takeback-list"><span class="t">{{if .Take}}{{len .Take}} {{if eq (len .Take) 1}}change{{else}}changes{{end}} you can undo{{else}}Changes made on your other computers{{end}}</span></a>
<div class="drawer" id="takeback-list"><a class="shade" href="#takeback" tabindex="-1" aria-label="Close"></a><div class="sheet" role="dialog" aria-label="Take a fix back"><div class="sheet-head"><a class="btn x" href="#takeback">Close</a>
<h2>Take a fix back</h2></div>
<p class="muted">Most of these protect your computer, so undo only what gets in your way. {{if .Live}}On this computer Windows asks for administrator approval first.{{else}}To undo one, open whitehat&rsquo;s page on the computer it runs on.{{end}}</p>
<ul class="takes">{{range .Take}}<li>{{if $.Live}}<form class="undo" method="post" action="/run/undo/{{.ID}}#activity"><button aria-label="Undo: {{.Title}}">Undo</button></form>{{end}}<b>{{.Title}}</b><br><span class="muted">{{.Host}} · {{.At}} · {{if .Alone}}whitehat did this by itself{{else}}you asked for this{{end}}{{if .Ends}} · ends by itself on {{.Ends}}{{end}}</span></li>
{{end}}</ul>{{if .TakeAway}}<h3>Not from here</h3>
<ul class="takes">{{range .TakeAway}}<li><b>{{.Title}}</b><br><span class="muted">{{.Host}} · {{.At}}</span><br><span class="muted">{{cmds .Why}}</span></li>
{{end}}</ul>{{end}}</div></div></div>
{{end}}{{if .Follow}}<div class="tech"><h2>Did the fixes hold?</h2>
<div class="card"><p class="muted">Every fix whitehat made in the last 30 days that has not been undone. A fix checks itself when it is made; whether it held is said by the next inventory of that host. whitehat does not fix anything again because of this list.</p>
<ul>{{range .Follow}}<li><span class="pill {{.Class}}">{{.Word}}</span> <b>{{.Host}}: {{.Title}}</b> <span class="muted">fixed {{.At}}{{if .Alone}}, by whitehat alone{{end}}</span><br>{{.Text}}</li>
{{end}}</ul></div></div>{{end}}{{with .Agent}}<div class="tech"><h2>The agent's list</h2>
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
{{else}}<p>It needs nothing from you right now.</p>{{end}}</div></div>
{{end}}{{with .Brief}}<div class="tech"><h2>Briefing</h2>
<div class="card brief"><p>{{.Summary}}</p>
<p class="muted">Written by whitehat on {{.At}}. {{if .Older}}<b>An assessment has run since</b>, so some of this may be out of date. {{end}}Nothing on any host was touched and nothing was changed: every finding stays open and the score is as it was. The opinions are a model's; whitehat checked only that the names and numbers in them occur in what the model looked up.</p>
{{range .Groups}}<h3>{{.Title}}</h3><p class="muted">{{.Lead}}</p>
<ul>{{range .Items}}<li><span class="pill {{.Class}}">{{.Severity}}</span> {{if .New}}<span class="pill note">new</span> {{end}}<b>{{.Host}}: {{.Title}}</b>
{{range .Opinions}}<br><span class="muted">{{.Model}}:</span> {{.Says}}{{if .Why}}. {{.Why}}{{end}}
{{end}}{{with .Note}}<br><span class="muted">{{.}}</span>{{end}}</li>
{{end}}</ul>
{{end}}<p class="muted">Open a finding under <a href="#findings">Findings</a> to see it in full, to answer it yourself{{if $.Live}} with &ldquo;I expect this&rdquo; or &ldquo;I do not expect this&rdquo;{{end}}, or to fix it.</p></div></div>
{{end}}{{if .Bars}}<div class="tech"><h2>Trend</h2>
<div class="card trend"><p class="muted">Open findings at each assessment; the red part is critical or high.</p>
<svg viewBox="0 0 {{.ChartW}} 104" width="{{.ChartW}}" role="img" aria-label="Open findings per assessment">
{{range .Bars}}<g><title>{{.Tip}}</title><rect class="bar" x="{{.X}}" y="{{.Y}}" width="26" height="{{.H}}"/><rect class="barbad" x="{{.X}}" y="{{.UY}}" width="26" height="{{.UH}}"/><text x="{{.X}}" y="102">{{.Label}}</text></g>
{{end}}</svg></div></div>{{end}}
</section>

{{with .Live}}<section class="page" id="tools">
<h2 class="sec">Tools</h2>
<form class="card find" method="post" action="/find#tools"><label for="q">What do you want to do?</label>
<div><input id="q" name="q" type="search" maxlength="200" autocomplete="off" placeholder="for example: is my firewall on, clean up old files, I think I was hacked" value="{{with .Search}}{{.Query}}{{end}}"><button>Find</button></div>
{{with .Search}}{{if .Matches}}<p class="muted">{{.By}}</p><div class="grid actions">
{{range .Matches}}<div class="match"><button formaction="/run/{{.ID}}#tools"{{if eq .ID "emergency"}} class="danger"{{end}}>{{.Label}}</button><span class="muted">{{cmds .Hint}}</span></div>
{{end}}</div>{{else if .Query}}<p class="muted">{{.By}}No button matches that. Try other words, or pick from the groups below.</p>{{end}}{{end}}</form>
<div class="grid groups">
{{range $i, $g := .Groups}}{{if ne $g.Name "Emergency"}}<a class="card item" href="#g{{$i}}"><span class="t">{{$g.Name}} <span class="muted">{{len $g.Actions}} {{if eq (len $g.Actions) 1}}button{{else}}buttons{{end}}</span></span></a>
<div class="drawer" id="g{{$i}}"><a class="shade" href="#tools" tabindex="-1" aria-label="Close"></a><div class="sheet" role="dialog" aria-label="{{$g.Name}}"><div class="sheet-head"><a class="btn x" href="#tools">Close</a>
<h2>{{$g.Name}}</h2></div>
{{range $g.Parts}}{{if .Name}}<h3>{{.Name}}</h3>
{{end}}<div class="grid actions">
{{range .Actions}}<form class="card" method="post" action="/run/{{.ID}}#tools"><button{{if eq .ID "stop"}} class="stop"{{end}}>{{.Label}}</button><span class="muted">{{cmds .Hint}}</span></form>
{{end}}</div>
{{end}}</div></div>
{{end}}{{end}}</div>
{{range $g := .Groups}}{{if eq $g.Name "Emergency"}}<h2>Emergency</h2>
<div class="grid actions">
{{range $g.Actions}}<form class="card" method="post" action="/run/{{.ID}}#tools"><button{{if eq .ID "emergency"}} class="danger"{{end}}>{{.Label}}</button><span class="muted">{{cmds .Hint}}</span></form>
{{end}}</div>
{{end}}{{end}}{{with .Feeds}}<form class="card feeds tech" id="feeds" method="post"><strong>Threat data is updated every {{.Every}}</strong> while this page is running.{{if .Last}} {{.Last}}{{end}}
<div class="every">Update every: {{range .Choices}}<button formaction="/feeds-every/{{.Minutes}}#feeds"{{if .Current}} disabled{{end}}>{{.Label}}</button> {{end}}</div>
<span class="muted">It downloads CISA KEV, EPSS, OSV, Ubuntu and Microsoft release data, and only what has changed since the last check. It uses the internet and sends nothing about your hosts.</span></form>{{end}}
<p class="muted easy">The buttons run whitehat on this computer. Windows asks you before anything is changed.</p>
<p class="muted tech">The buttons run whitehat on this computer, as you. Fix protections, Emergency stop and Reconnect change this computer only if the charter allows it; Start with this computer, Update now and Self-repair change whitehat itself here. Windows asks you before each of them. Trim logs removes old dated files from the environment folder. Check this computer again reads this computer and changes nothing on it; no button reads another computer unless the charter lets whitehat reach it. The page is served only to this computer.</p></section>{{end}}

<section class="page" id="about">
<h2 class="sec">Not checked</h2>
<p class="muted">What this page does not tell you.</p>
<div class="card">
{{if .Coverage}}<p><b>{{len .Coverage}} things were not checked</b></p><ul>{{range .Coverage}}<li>{{cmds .}}</li>{{end}}</ul>{{else}}<p>The last assessment listed nothing as unchecked.</p>{{end}}
{{if .Unread}}<p class="muted">Earlier assessments that could not be read: {{range $i, $u := .Unread}}{{if $i}}, {{end}}{{$u}}{{end}}.</p>{{end}}
<p>{{if .Report}}The evidence for every finding is in the <a href="{{.Report}}">full report</a>{{if .PDF}} (<a href="{{.PDF}}">PDF</a>){{end}}.{{else}}The evidence for every finding is in the full report in this folder.{{end}}</p>
<p class="muted">Looking at this page changes nothing: a change is made only when you press a button, or by what your charter lets whitehat do by itself. {{if .Live}}This page runs one small script of whitehat's own, which keeps it up to date, and loads nothing from the network.{{else}}This page runs no script and loads nothing from the network.{{end}} <span id="times"></span></p>
</div>
</section>
</main>
{{with .Live}}<script src="/live.js" data-stamp="{{.Stamp}}"{{if .Quiet}} data-quiet="1"{{end}}></script>
{{end}}</body>
</html>
{{define "fixing"}}<div id="fixing" class="card fixing {{.Class}}" role="status"{{if .Running}} data-running="1"{{end}}><h2>{{.Head}}</h2><p class="muted">{{.Title}}</p>
<progress max="100" value="{{.Percent}}">{{.Percent}}%</progress>
{{if .Line}}<p><b>{{.Line}}</b> {{cmds .Doing}}</p>{{end}}{{if .Act}}<p class="act">Your turn: {{cmds .Act}}</p>{{end}}{{if .Result}}<p>{{cmds .Result}}</p>{{end}}{{if .Since}}<p class="muted">{{.Since}}</p>{{end}}
{{if .Log}}<details class="tech"><summary>Details</summary><pre>{{.Log}}</pre></details>{{end}}
{{if .CanClose}}<form method="post" action="/run/progress-close"><button>Close</button></form>{{end}}</div>{{end}}`
