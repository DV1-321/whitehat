package ui

import (
	"html/template"

	"whitehat/internal/report"
	"whitehat/internal/wording"
)

// The welcome, sign-in and Settings pages. They are served by this program
// only; the saved overview file has none of them.
//
// These three pages carry the one script whitehat has (authScript below). It
// does two things. It asks the browser for a passkey and puts the answer into
// the form. And it draws the same eight dots in a passphrase field whatever
// was typed, so the dots on screen say nothing about the length; the field
// itself is untouched and is sent as typed. It reads nothing else, sends nothing
// itself, and the overview page does not load it.

const pageStyle = `:root{color-scheme:dark;--bg:#14171d;--side:#0e1116;--card:#1d222b;--raise:#262c37;--text:#e8ebf0;--muted:#9aa3b2;--line:#2c3340;
--bad:#ff7b6b;--warn:#f2b84b;--note:#8fb4ff;--good:#5fd08f}
` + report.LightStyle + `*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:860px;margin:0 auto;padding:28px 22px 60px}
main.narrow{max-width:560px}
/* Settings has the overview's side bar; its sections keep a width that reads well. */
body.shell{display:flex;min-height:100vh}
body.shell main{flex:1;min-width:0;width:100%;max-width:1180px;padding:24px 28px 56px}
body.shell main>*{max-width:860px}
@media (max-width:820px){body.shell main{padding:16px 14px 40px}}
h1{font-size:1.35rem;margin:0 0 6px}
h2{font-size:1.1rem;margin:34px 0 10px;scroll-margin-top:14px}
h3{font-size:1rem;margin:0 0 6px}
p{margin:0 0 8px}
a{color:var(--note)}
.muted{color:var(--muted);font-size:.88rem}
.brand{font-weight:700;letter-spacing:.02em;margin-bottom:18px}.brand span{color:var(--muted);font-weight:500;margin-left:6px}
.card{background:var(--card);border-radius:14px;padding:16px 18px;box-shadow:0 4px 14px var(--shadow,rgba(0,0,0,.28));margin-top:12px}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0 0}
.tabs a,.btn{display:inline-block;padding:6px 16px;border-radius:99px;border:1px solid var(--line);color:var(--text);text-decoration:none;font-size:.9rem}
.tabs a:hover,.tabs a:focus-visible{background:var(--raise)}
/* Settings shows one section at a time, picked with the row of links above: :target, no script. Without :has() all of them show, one below the other. */
@supports selector(:has(a)){
.tab{display:none}
main:not(.dev) .tech{display:none!important}main.dev .easy{display:none!important}
.tab:target,.tab:has(:target),main:not(:has(.tab:target,.tab :target)) #alone{display:block}
main:has(#sharing:target,#sharing :target) .tabs a[href="#sharing"],main:has(#messages:target,#messages :target) .tabs a[href="#messages"],main:has(#updates:target,#updates :target) .tabs a[href="#updates"],main:has(#alone:target,#alone :target) .tabs a[href="#alone"],main:has(#phone:target,#phone :target) .tabs a[href="#phone"],main:has(#signin:target,#signin :target) .tabs a[href="#signin"],main:has(#feeds:target,#feeds :target) .tabs a[href="#feeds"],main:has(#about:target,#about :target) .tabs a[href="#about"],main:not(:has(.tab:target,.tab :target)) .tabs a:first-child{background:var(--raise);border-color:var(--note)}
}
.tab{scroll-margin-top:9999px}
.tab>h2:first-child{margin-top:22px}
form{margin:10px 0 0;display:flex;gap:10px;flex-wrap:wrap;align-items:center}
form.col{flex-direction:column;align-items:flex-start}
label{font-weight:600}
label.check{font-weight:400;display:flex;gap:8px;align-items:center}label.check input{flex:none}
input[type=text],input[type=password]{font:inherit;padding:7px 12px;min-width:min(100%,340px);box-sizing:border-box;border-radius:10px;border:1px solid var(--line);background:var(--bg);color:var(--text)}
.pw{position:relative;display:inline-block;max-width:100%}.pw input{min-width:min(340px,78vw)}
input.masked,input.masked:-webkit-autofill,input.masked:autofill{color:transparent;-webkit-text-fill-color:transparent;caret-color:transparent}input.masked::selection{color:transparent;-webkit-text-fill-color:transparent;background:transparent}input.masked::placeholder{color:var(--muted);-webkit-text-fill-color:var(--muted)}
.dots{position:absolute;left:13px;right:13px;top:0;bottom:0;display:flex;align-items:center;overflow:hidden;white-space:nowrap;pointer-events:none;letter-spacing:1px}
.pw:focus-within .dots::after{content:"";flex:none;width:1px;height:1.15em;margin-left:1px;background:var(--text)}
input[type=checkbox]{width:18px;height:18px;accent-color:var(--note)}
button{font:inherit;font-weight:600;font-size:.9rem;padding:7px 20px;border-radius:99px;border:1px solid var(--note);background:transparent;color:var(--note);cursor:pointer;white-space:nowrap}
button:hover,button:focus-visible{background:var(--note);color:var(--side)}
button:disabled{opacity:.5;cursor:default}
/* A pressed button says so until the answer comes: some take minutes, and the page runs no script that could. */
form:not(:invalid) button:focus:not(:focus-visible){cursor:progress;opacity:.8}
form:not(:invalid) button:focus:not(:focus-visible)::after{content:" \00b7  working\2026";font-weight:400}
button.quiet{border-color:var(--line);color:var(--muted)}
button.quiet:hover,button.quiet:focus-visible{background:var(--raise);color:var(--text)}
button.small{padding:3px 12px;font-size:.82rem}
.msg{border-left:5px solid var(--good)}.msg.failed{border-left-color:var(--bad)}
.on{color:var(--good);font-weight:600}.off{color:var(--muted);font-weight:600}
.code{font:600 1.05rem ui-monospace,Consolas,monospace;letter-spacing:.04em;user-select:all}
pre{margin:8px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.45 ui-monospace,Consolas,monospace;max-height:360px;overflow:auto}
table{border-collapse:collapse;width:100%;margin-top:8px;font-size:.9rem}
td,th{text-align:left;padding:5px 10px 5px 0;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600;border-top:0}
td form{margin:0}
ul{margin:0;padding-left:20px}li{margin:4px 0}
.pkmsg{color:var(--warn);font-size:.88rem}
.steps{margin:0 0 14px}.steps ol{margin:6px 0;padding-left:22px}.steps li{margin:4px 0}
.qrs{display:flex;flex-wrap:wrap;gap:28px;margin:12px 0}.qrs figure{margin:0;max-width:200px}.qrs svg{display:block;border-radius:6px}.qrs figcaption{font-size:.88rem;margin-top:6px}
`

const pageHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="referrer" content="same-origin">
<meta name="viewport" content="width=device-width, initial-scale=1">
` + report.ColorSchemeMeta + `<title>{{.Title}} · Tenkai Security</title>
<style>` + pageStyle + `</style>
</head>
<body>
`

// shellHead starts a page that has the overview's side bar: Settings.
const shellHead = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="referrer" content="same-origin">
<meta name="viewport" content="width=device-width, initial-scale=1">
` + report.ColorSchemeMeta + `<title>{{.Title}} · Tenkai Security</title>
<style>` + pageStyle + report.SideStyle + `</style>
</head>
<body class="shell">
`

const pageFoot = `<script src="/auth.js"></script>
</body>
</html>
`

// passkeyFields are the hidden inputs the script fills.
const passkeyFields = `<input type="hidden" name="challenge" value="{{.Challenge}}"><input type="hidden" name="pk_id"><input type="hidden" name="pk_client"><input type="hidden" name="pk_auth"><input type="hidden" name="pk_key"><input type="hidden" name="pk_sig">`

const addPasskeyForm = `<form class="col" method="post" action="{{.AddAction}}" data-passkey="create" data-challenge="{{.Challenge}}" data-rp="{{.RP}}" data-user="{{.User}}" data-ids="{{.IDs}}">` + passkeyFields + `
<input type="text" name="name" maxlength="40" autocomplete="off" placeholder="A name for it, e.g. Laptop fingerprint" aria-label="A name for this passkey">
<button>Add a passkey</button><span class="pkmsg" role="status"></span></form>`

const passphraseForm = `<form class="col" method="post" action="{{.PassAction}}">
<input type="text" name="username" value="whitehat" autocomplete="username" hidden><input type="password" name="new" minlength="8" maxlength="256" required autocomplete="new-password" placeholder="Passphrase, 8 characters or more" aria-label="New passphrase">
<input type="password" name="again" minlength="8" maxlength="256" required autocomplete="new-password" placeholder="The same again" aria-label="The same passphrase again">
<button>{{if .HasPass}}Change the passphrase{{else}}Set a passphrase{{end}}</button></form>`

var welcomeTmpl = template.Must(template.New("welcome").Parse(pageHead + `<main class="narrow">
<div class="brand">Tenkai<span>Security</span></div>
<h1>Welcome</h1>
<p>This page shows what whitehat found on your computers and lets you act on it. It answers this computer only.</p>
<p class="muted">Before you start: do you want the page to ask who you are each time it opens? That keeps someone else at this keyboard out of it. It does not lock the files in the environment folder; whoever can change those does not need this page.</p>
{{if .Msg}}<div class="card msg failed">{{.Msg}}</div>{{end}}
<div class="card"><h3>Use a passkey</h3>
<p class="muted">Windows Hello (PIN, fingerprint or face), Touch ID, or a USB security key. Nothing secret is kept by whitehat, and it works without the internet.</p>
` + addPasskeyForm + `</div>
<div class="card"><h3>Use a passphrase</h3>
<p class="muted">whitehat keeps only a scrambled form of it that cannot be turned back into the passphrase. You can add a passkey later under Settings.</p>
` + passphraseForm + `</div>
<div class="card"><h3>No sign-in</h3>
<p class="muted">The page opens for whoever starts whitehat on this computer, without asking. You can add a sign-in later under Settings.</p>
<form method="post" action="/welcome/skip"><button class="quiet">Continue without sign-in</button></form></div>
</main>
` + pageFoot))

var signinTmpl = template.Must(template.New("signin").Parse(pageHead + `<main class="narrow">
<div class="brand">Tenkai<span>Security</span></div>
<h1>Sign in</h1>
{{if .Msg}}<div class="card msg failed">{{.Msg}}</div>{{end}}
{{if .Before}}<div class="card msg"><b>This page has a new address: {{.Here}}</b><p>Another program is using the old one, {{.Before}}. If a tab or a bookmark still opens {{.Before}}, close it, and never type your passphrase there.</p></div>{{end}}
{{if .IDs}}<div class="card"><h3>With your passkey</h3>
<form method="post" action="/signin/passkey" data-passkey="get" data-challenge="{{.Challenge}}" data-rp="{{.RP}}" data-ids="{{.IDs}}">` + passkeyFields + `
<button>Use a passkey</button><span class="pkmsg" role="status"></span></form></div>{{end}}
{{if .HasPass}}<div class="card"><h3>With your passphrase</h3>
<form method="post" action="/signin/passphrase"><input type="text" name="username" value="whitehat" autocomplete="username" hidden><input type="password" name="pass" maxlength="256" required autofocus autocomplete="current-password" aria-label="Passphrase"> <button>Sign in</button></form></div>{{end}}
<p class="muted" style="margin-top:18px">Locked out? In a terminal on this computer: <code>whitehat signin -reset -env &lt;folder&gt;</code> removes the sign-in. That needs access to the environment folder, which is what this page protects least.</p>
</main>
` + pageFoot))

var settingsTmpl = template.Must(template.New("settings").Funcs(template.FuncMap{"cmds": report.Commands, "side": func(dev bool) template.HTML { return report.SideNav("settings", dev) }}).Parse(wording.In(shellHead + `{{side .Dev}}
<main{{if .Dev}} class="dev"{{end}}>
<h1>Settings</h1>
<p class="muted">whitehat v{{.Version}}</p>
<nav class="tabs" aria-label="Settings sections"><a href="#alone">Acting alone</a><a href="#updates">Updates</a><a href="#messages">Messages</a><a href="#phone">Phone view</a><a href="#signin">Sign-in</a><a href="#sharing">Sharing</a><a href="#feeds">Threat data</a><a href="#about">About</a></nav>
{{if .Msg}}<div class="card msg{{if .Failed}} failed{{end}}" role="status"><b>{{cmds .Msg}}</b>{{if .Output}}<pre>{{cmds .Output}}</pre>{{end}}</div>{{end}}

{{with .Confirm}}<div class="card msg"><h3>This is what the others would read from you</h3>
<p class="muted">{{len .Decisions}} decisions in general form, the whitehat version ({{.Whitehat}}) and the operating system ({{.OS}}). No host, account, address, folder, note or inventory row. Read the titles: a name whitehat does not know would still be there.</p>
{{if .Decisions}}<table><tr><th>Your answer</th><th>Kind</th><th>Title, names taken out</th></tr>
{{range .Decisions}}<tr><td>{{.Verdict}}</td><td>{{.Kind}}</td><td>{{.Title}}</td></tr>{{end}}</table>{{end}}
<form method="post" action="/settings/share/on#sharing"><input type="hidden" name="confirm" value="yes"><button>Yes, share this</button> <a class="btn" href="/settings#sharing">Not now</a></form>
<p class="muted tech">This writes one row of your CHARTER.md, share_decisions, and nothing else in it.</p></div>{{end}}

<section class="tab" id="sharing">
<h2>Sharing</h2>
<div class="card">
<p>Learn from people you trust, without showing each other your networks. Each of you shares only your answers about <i>kinds</i> of findings ("I expect this", "I do not expect this"), with names taken out. Their answers show as counts next to your findings. They decide nothing here.</p>
{{with .Share}}{{if not .Joined}}
<p class="muted">To join a group you need git installed and access to the group's private repository. Nothing is shared by connecting; the switch comes after.</p>
{{if .NoGit}}<p class="pkmsg">git was not found on this computer. Install it, then reload this page.</p>{{end}}
<form class="col" method="post" action="/settings/share/join#sharing">
<label for="sn">Your name in the group</label><input id="sn" type="text" name="name" maxlength="32" required pattern="[a-z0-9][a-z0-9-]*" autocomplete="off" placeholder="lowercase letters, digits, dashes">
<label for="su">The group's repository</label><input id="su" type="text" name="url" maxlength="300" required autocomplete="off" placeholder="https://host/group/pool.git" style="min-width:min(100%,420px)">
<button>Connect</button></form>
{{else}}
<p>You are <b>{{.Name}}</b>. Sharing is {{if .On}}<span class="on">on</span>{{else}}<span class="off">off</span>{{end}}.</p>
<form method="post" action="/settings/share/set#sharing"><label class="check"><input type="checkbox" name="on" value="yes"{{if .On}} checked{{end}}> Share my decisions, in general form, with the people I trust</label> <button>Save</button></form>
<p class="muted">Switching it on first shows you exactly what would be shared.{{if .On}} While this page runs it shares once a day; <b>Share now</b> does it at once.{{end}}</p>
{{if .On}}<form method="post" action="/settings/share/sync#sharing"><button>Share now</button>{{if .Last}} <span class="muted">{{.Last}}</span>{{end}}</form>{{end}}
</div>
<div class="card"><h3>Your code</h3>
<p class="code">{{.Code}}</p>
<p class="muted">Tell it to the others yourself, in a call or a message they know is yours. It lets them check that a key in the repository is really yours.</p></div>
<div class="card"><h3>Whom you believe</h3>
{{if .Trusted}}<table><tr><th>Member</th><th>What you have from them</th><th></th></tr>
{{range .Trusted}}<tr><td>{{.Name}}</td><td>{{.Info}}</td><td><form method="post" action="/settings/share/forget#sharing"><input type="hidden" name="name" value="{{.Name}}"><button class="quiet small">Forget</button></form></td></tr>{{end}}</table>
{{else}}<p class="muted">Nobody yet. A member's answers count only after you entered their code.</p>{{end}}
{{range .Offers}}<form method="post" action="/settings/share/trust#sharing"><span><b>{{.}}</b> is in the group. Ask them for their code:</span><input type="hidden" name="name" value="{{.}}"><input type="text" name="code" maxlength="40" required autocomplete="off" placeholder="xxxx-xxxx-xxxx-xxxx-xxxx" aria-label="The code {{.}} told you"><button>Trust</button></form>{{end}}
<p class="muted">whitehat never shows another member's code, so it has to be asked for.</p></div>
<div class="card"><h3>What you share{{if not .On}} if you switch it on{{end}}</h3>
{{if .Problem}}<p class="pkmsg">{{.Problem}}</p>{{end}}
{{if .Decisions}}<table><tr><th>Your answer</th><th>Kind</th><th>Title, names taken out</th><th></th></tr>
{{range .Decisions}}<tr><td>{{.Verdict}}</td><td>{{.Kind}}</td><td>{{.Title}}</td><td><form method="post" action="/settings/share/hold#sharing"><input type="hidden" name="kind" value="{{.Kind}}"><button class="quiet small">Keep back</button></form></td></tr>{{end}}</table>
{{else}}<p class="muted">No decisions to share yet. Answer a question on the overview first.</p>{{end}}
{{if .Kept}}<h3 style="margin-top:14px">Stays here</h3><table>
{{range .Kept}}<tr><td>{{.Kind}}</td><td>{{.Why}}</td><td>{{if .Held}}<form method="post" action="/settings/share/hold#sharing"><input type="hidden" name="kind" value="{{.Kind}}"><input type="hidden" name="release" value="yes"><button class="quiet small">Share again</button></form>{{end}}</td></tr>{{end}}</table>{{end}}
<p class="muted">A name whitehat does not know would stay in a title. Keep back what you do not want read.</p>
{{end}}{{end}}</div>
</section>

<section class="tab" id="messages">
<h2>Messages to your phone</h2>
<div class="card">{{with .Notify}}
<p>One short message when whitehat needs you urgently and you are not at this computer. Messages are {{if .On}}<span class="on">on</span>{{else}}<span class="off">off</span>{{end}}.</p>
<p class="muted">A message holds fixed words, a count and a name you choose for this computer. No host name, user, address, finding or word of a model is in it. It goes through an ntfy server to the free ntfy app on your phone. Whoever runs that server learns that a whitehat exists at your network's address, when it called, and those words.</p>
{{if .Problem}}<p class="pkmsg">{{.Problem}}</p>{{end}}
{{if not .Set}}
<form class="col" method="post" action="/settings/notify/setup#messages">
<label for="nl">A name for this computer in the messages (optional)</label><input id="nl" type="text" name="label" maxlength="31" pattern="[a-z0-9][a-z0-9._-]*" autocomplete="off" placeholder="desk">
<label for="ns">Your own ntfy server (optional; without it the public ntfy.sh)</label><input id="ns" type="text" name="server" maxlength="300" autocomplete="off" placeholder="https://ntfy.example" style="min-width:min(100%,420px)">
<button>Make an address for my phone</button></form>
<p class="muted">This makes an address nobody can guess and keeps it in the environment folder. Nothing is sent yet.</p>
{{else}}
<h3>On your phone</h3>
{{if .TopicQR}}<p>Point the phone's camera at each code in turn.</p>
<div class="qrs"><figure>{{.AppQR}}<figcaption><b>1. Get the app.</b> ntfy in Google Play. On an iPhone, look for "ntfy" in the App Store.</figcaption></figure>
<figure>{{.TopicQR}}<figcaption><b>2. Subscribe.</b> Opens the ntfy app on your topic (Android). This code is the topic: do not let anyone photograph it.</figcaption></figure></div>
<p class="muted">Or by hand, and on an iPhone:</p>{{end}}
{{if .Split}}<ol><li>Install the app <b>ntfy</b> (Google Play, F-Droid or the App Store).</li>
<li>In it, press <b>+</b> (Subscribe to topic) and type this topic:<p class="code">{{.Topic}}</p>{{if .OtherServer}}Tick "Use another server" and type <b>{{.Server}}</b>.{{end}}</li>
<li>{{if .On}}Press <b>Send a test</b> below.{{else}}Come back here and switch messages on. A test is sent at once.{{end}}</li></ol>
{{else}}<p>Subscribe to this address in the app of the service:</p><p class="code">{{.Address}}</p>{{end}}
<p class="muted">Treat the topic like a password: anyone who knows it can read and send on it.{{if .Label}} Messages call this computer "{{.Label}}".{{else}} Messages call this computer "a computer".{{end}}</p>
{{if .On}}<form method="post"><button formaction="/settings/notify/test#messages">Send a test</button> <button class="quiet" formaction="/settings/notify/off#messages">Switch messages off</button> <button class="quiet" formaction="/settings/notify/forget#messages">Forget the address</button></form>
{{else}}<form method="post"><button formaction="/settings/notify/on#messages">Switch messages on and send a test</button> <button class="quiet" formaction="/settings/notify/forget#messages">Forget the address</button></form>
<p class="muted tech">Switching on or off writes one row of your CHARTER.md, notifications, and nothing else in it.</p>{{end}}
{{if .Last}}<p class="muted">{{.Last}}</p>{{end}}
{{end}}{{end}}</div>
</section>

<section class="tab" id="updates">
<h2>Updates</h2>
<div class="card">{{with .Updates}}{{with .Itself}}
<h3>whitehat itself</h3>
<p>whitehat keeping itself up to date is <span class="{{if .On}}on">on{{else}}off">off{{end}}</span>. {{if .On}}When a newer release is published, whitehat installs it by itself within some hours{{if .Follow}}, once another computer of your charter has run it for two hours without trouble{{end}}.{{else}}Switch it on and whitehat installs its own newer releases by itself.{{end}} It installs only a release its owner signed, tries it out, and goes back to the version before if it does not work here.</p>
{{if .Nobody}}<p class="pkmsg">whitehat here is set to wait until another of your computers has tried a release first<span class="tech"> (<code>self_update: follow</code>)</span>, and there is no other computer that could, so it would wait for good. The button below makes it update by itself.</p>{{end}}
{{if .Cannot}}<p class="pkmsg">For now whitehat cannot do this here: {{.Cannot}}.</p>{{else if and .On .NoTask}}<p class="pkmsg">It does this once an hour where it starts with the computer, and here it does not yet. Press <b>Start with this computer</b> on the <a href="/">overview</a>.</p>{{end}}
{{if .Broken}}<p class="pkmsg">The seal on your charter is broken ({{.Broken}}), so this cannot be changed here. If the change was yours, seal the charter again first<span class="easy">; Developer mode shows the command</span><span class="tech">: <code>whitehat seal -env {{$.Env}}</code></span></p>{{else}}
<form class="col" method="post">{{if .Sealed}}<label for="its">Passphrase of the seal</label><input id="its" type="password" name="seal" maxlength="1024" autocomplete="off" required>{{end}}
{{if or (not .On) .Nobody}}<button formaction="/settings/itself/on#updates">Keep whitehat up to date by itself</button>{{end}}{{if .On}} <button class="quiet" formaction="/settings/itself/off#updates">Switch this off</button>{{end}}</form>{{end}}
<p class="muted tech">This writes one row of your CHARTER.md, self_update, and nothing else in it. The command <code>whitehat update -auto yes</code> does the same.</p>
<h3>The other programs</h3>{{end}}
{{if .None}}<p>whitehat does not install updates on this system yet. A Mac does it by itself: System Settings, General, Software Update, Automatic Updates.</p>{{else}}<p>These are the package managers and updaters whitehat found on this computer. Tick the ones whitehat may run by itself to install updates, or tick <b>Manage all updates</b>. Untick to take it back. Nothing here is ticked until you tick it.</p>{{end}}
{{if .Problem}}<p class="pkmsg">{{.Problem}}</p>{{else}}
{{if not .None}}{{if .Missed}}<p class="pkmsg">whitehat could not look for them on this computer: {{.Missed}}</p>{{else if not .Looked}}<p class="muted">This page does not look for them; the boxes still work.</p>{{end}}
{{if .Broken}}<p class="pkmsg">The seal on your charter is broken ({{.Broken}}), so nothing can be saved here. If the change was yours, seal it again first<span class="easy">; Developer mode shows the command</span><span class="tech">: <code>whitehat seal -env {{.Env}}</code></span></p>{{end}}
{{if not .Safe}}<p class="pkmsg">whitehat does not act by itself on this computer yet <span class="tech">(your charter says <code>auto_actions: {{.Auto}}</code>)</span>, so a tick here cannot be saved. Choose "Also act by itself" under <a href="#alone">What whitehat does alone</a> and press Save there first.</p>{{end}}
<form class="col" method="post" action="/settings/alone/set#updates"><input type="hidden" name="part" value="updates">
<label class="check"><input type="checkbox" name="all" value="yes"{{if .All}} checked{{end}}> <b>Manage all updates</b> <span class="muted">(every updater below)</span></label>
{{if .All}}<p class="muted">To choose one by one, untick <b>Manage all updates</b> and press Save; then tick the ones you want and Save again.</p>{{end}}
{{range .Items}}<label class="check"><input type="checkbox" name="also" value="{{.ID}}"{{if .On}} checked{{end}}{{if $.Updates.All}} disabled{{end}}> {{.What}} <span class="muted tech">({{.ID}})</span></label>
{{if .Found}}<p class="muted">Found: {{range $i, $f := .Found}}{{if $i}}; {{end}}{{$f}}{{end}}</p>{{else if $.Updates.Looked}}<p class="muted">Not found on this computer. Ticked, whitehat uses it once it is installed.</p>{{end}}
{{range .Problems}}<p class="pkmsg">{{.}}</p>{{end}}
{{end}}{{if .Sealed}}<label for="ups">Passphrase of the seal</label><input id="ups" type="password" name="seal" maxlength="1024" autocomplete="off" required>{{end}}
<button>Save</button></form>
{{if .Task}}<p class="{{if .TaskOK}}muted{{else}}pkmsg{{end}}">{{.Task}}</p>{{end}}
<p class="muted easy">Updates are installed in the background: Windows Update whenever it has security updates, the others at most once a day. whitehat does not take an installed update out again. Each computer has its own settings, so tick on each one.</p>
<p class="muted tech">Saving writes one row of your CHARTER.md, auto_actions_also, and nothing else in it. The updaters run in the background: Windows Update whenever it has security updates, the others at most once a day. An installed update is not taken out again by whitehat. The two that say "as you" (scoop and npm) live in your own folder, which any program running as you can change, so whitehat never runs them with administrator rights: the task "whitehat updates as you" runs them as you, and Save makes it when one of them is ticked. <b>Manage all updates</b> ticks every updater this whitehat can run on this computer's system; a later whitehat that learns a new one asks you again here. Each computer has its own copy of the charter, so tick on each one. The command <code>whitehat alone -env &lt;folder&gt; -allow updates</code> ticks the same ones.</p>{{end}}
{{if .Others}}<h3>Found here, and not run by whitehat</h3><table><tr><th>Updater</th><th>Where</th><th>Why not</th></tr>
{{range .Others}}<tr><td>{{.Name}}</td><td>{{.Where}}</td><td>{{if .Problem}}{{.Problem}}{{else}}{{.Note}}{{end}}</td></tr>{{end}}</table>{{end}}
{{if .Elsewhere}}<p class="muted tech">For other systems, and doing nothing on this {{.System}} computer: {{range $i, $e := .Elsewhere}}{{if $i}}, {{end}}{{$e.ID}}{{if $e.On}} (ticked){{end}}{{end}}.</p>{{end}}
{{range .Hosts}}<h3>{{.Host}}</h3><p class="muted">What it found, {{.AsOf}}. Tick its boxes on its own Settings page.</p>
<table><tr><th>Updater</th><th>Where</th><th>whitehat there</th></tr>{{range .Found}}<tr><td>{{.Name}}</td><td>{{.Where}}</td><td>{{if .Problem}}{{.Problem}}{{else if .Control}}can run it once {{.Control}} is ticked there{{else}}{{.Note}}{{end}}</td></tr>{{end}}</table>{{end}}
{{range .Phones}}<h3>{{.Host}} (a phone)</h3><p class="muted">whitehat only reads a phone, so it updates nothing there. Each app is updated by the store that installed it; {{.AsOf}}:</p>
<table><tr><th>Installed by</th><th>Apps</th><th>To keep them updated</th></tr>{{range .Stores}}<tr><td>{{.Name}}</td><td>{{.Apps}}</td><td>{{.How}}</td></tr>{{end}}</table>{{end}}
<p class="muted">On an iPhone, which whitehat cannot read: Settings, App Store, App Updates; and Settings, General, Software Update, Automatic Updates.</p>
{{end}}{{end}}</div>
</section>

<section class="tab" id="alone">
<h2>What whitehat does alone</h2>
<div class="card">{{with .Alone}}
{{if .Problem}}<p class="pkmsg">{{.Problem}}</p>{{else}}
{{if .Broken}}<p class="pkmsg">The seal on your charter is broken ({{.Broken}}), so nothing can be saved here. If the change was yours, seal it again first<span class="easy">; Developer mode shows the command</span><span class="tech">: <code>whitehat seal -env {{.Env}}</code></span></p>{{end}}
{{with .Own}}<h3>How much whitehat does on this computer</h3>
<form class="col" method="post" action="/settings/own/set#alone">
<label class="check"><input type="radio" name="acts" value="none"{{if eq .Acts "none"}} checked{{end}}> <span><b>Only report.</b> Fix this does nothing.</span></label>
<label class="check"><input type="radio" name="acts" value="approve"{{if eq .Acts "approve"}} checked{{end}}> <span><b>Fix what I press Fix this on</b>, and nothing by itself.</span></label>
<label class="check"><input type="radio" name="acts" value="safe"{{if eq .Acts "safe"}} checked{{end}}> <span><b>Also act by itself:</b> {{.ActsWhat}}.</span></label>
<p>And, whichever you chose above, whitehat may by itself:</p>
{{range .Items}}<label class="check"><input type="checkbox" name="rule" value="{{.Key}}"{{if .On}} checked{{end}}> <span>{{.What}}.{{if .NeedsSafe}} <span class="muted">Needs "Also act by itself".</span>{{end}}</span> <span class="muted tech">({{.Key}})</span></label>
{{end}}{{if $.Alone.Sealed}}<label for="owns">Passphrase of the seal</label><input id="owns" type="password" name="seal" maxlength="1024" autocomplete="off" required>{{end}}
<div><button>Save</button>{{if not .Recommended}} <button class="quiet" formaction="/settings/own/recommended#alone">Take care of the safe things</button>{{end}}</div></form>
{{if and .NoTask (eq .Acts "safe")}}<p class="pkmsg">whitehat does this once an hour where it starts with the computer, and here it does not yet. Press <b>Start with this computer</b> on the <a href="/">overview</a>.</p>{{end}}
<p class="muted easy"><b>Take care of the safe things</b> chooses "Also act by itself", ticks every box above but the last, and saves. Each computer has its own settings, so choose on each one.</p>
<p class="muted tech"><b>Take care of the safe things</b> chooses "Also act by itself" and ticks every box above but the last, and saves: what the setup program offers. Save writes only the rows of your CHARTER.md that you changed here, and nothing else in it. Choosing less than "Also act by itself" also unticks the last box and the ones below. Each computer has its own copy of the charter, so choose on each one. The command <code>whitehat alone -env &lt;folder&gt; -recommended yes</code> does the same as that button.</p>
<h3>More it may switch back on by itself</h3>{{end}}
<p>Tick the protections whitehat may switch back on by itself on this computer, without asking you first. Untick to take it back. Nothing here is ticked until you tick it. The updaters are under <a href="#updates">Updates</a>.</p>
{{if not .Sealed}}<div class="steps tech"><b>Do it in this order.</b><ol><li>Make your selections: tick the boxes below and under <a href="#updates">Updates</a>, and press Save under each. Set the switches for sharing and phone messages above too, if you want them.</li><li>Then seal the charter, so that nobody can change what you chose without your passphrase. In a terminal opened as administrator:<br><code>whitehat seal -env {{.Env}}</code><br>It asks you for a new passphrase of 12 characters or more, twice.</li><li>From then on, Save here asks for that passphrase.</li></ol><p class="muted">Sealing is optional, and you can seal first and tick later: each later change then needs the passphrase.</p></div>{{end}}
{{if not .Safe}}<p class="pkmsg">whitehat does not act by itself on this computer yet <span class="tech">(your charter says <code>auto_actions: {{.Auto}}</code>)</span>, so a tick here cannot be saved. Choose "Also act by itself" above and press Save first.</p>{{end}}
<form class="col" method="post" action="/settings/alone/set#alone"><input type="hidden" name="part" value="other">
{{range .Items}}<label class="check"><input type="checkbox" name="also" value="{{.ID}}"{{if .On}} checked{{end}}> {{.What}} <span class="muted tech">({{.ID}})</span></label>
{{end}}{{if .Sealed}}<label for="als">Passphrase of the seal</label><input id="als" type="password" name="seal" maxlength="1024" autocomplete="off" required>{{end}}
<button>Save</button></form>
<p class="muted easy">Each computer has its own settings, so tick on each one.{{if .Sealed}} Your settings are sealed: the passphrase shows it is you, and is kept nowhere.{{end}}</p>
<p class="muted tech">Saving writes one row of your CHARTER.md, auto_actions_also, and nothing else in it; the ticks under Updates stay as they are. Only the names whitehat lists can be in it.{{if .Sealed}} Your charter is sealed: the passphrase shows it is you, seals the charter again with the change in it, and is kept nowhere.{{end}} Each computer has its own copy of the charter, so tick on each one. The command <code>whitehat alone -env &lt;folder&gt;</code> does the same.</p>
{{end}}{{end}}</div>
</section>

<section class="tab" id="phone">
<h2>The overview on your phone</h2>
<div class="card">{{with .Phone}}
<p>Read the overview on your phone, without buttons, over your Tailscale network. The phone view is {{if .Running}}<span class="on">running</span>{{else}}<span class="off">not running</span>{{end}}.</p>
<div class="qrs"><figure>{{.AppQR}}<figcaption><b>1. Get Tailscale.</b> The app in Google Play; on an iPhone, "Tailscale" in the App Store. Sign in with the account this computer uses.</figcaption></figure>
{{if .LinkQR}}<figure>{{.LinkQR}}<figcaption><b>2. Open the overview.</b> In the browser, "Add to Home screen" keeps it one tap away. This code is the private link: do not let anyone photograph it.</figcaption></figure>{{end}}</div>
{{if .Running}}<p class="code">{{.Link}}</p>
{{else}}<p class="muted easy">The phone view is not running on this computer. Switch on <b>Developer mode</b> on the overview to see how it is started.</p>
{{if .Allowed}}<p class="muted tech">Start it in a terminal and leave it running, then reload this page for the code of its link: <code>whitehat view -env &lt;folder&gt;</code></p>
{{else}}<p class="muted tech">Your charter does not allow the phone view. To allow it, add the row <code>| remote_view | tailnet |</code> to its Rules table, then start <code>whitehat view -env &lt;folder&gt;</code> and reload this page for the code of its link. See docs/VIEW.md.</p>{{end}}{{end}}
{{end}}</div>
</section>

<section class="tab" id="signin">
<h2>Sign-in</h2>
<div class="card">
{{if .Required}}<p>This page asks who you are when it opens. <span class="on">On</span></p>
<form method="post" action="/signout"><button class="quiet">Sign out</button></form>
{{else}}<p>This page opens without sign-in. <span class="off">Off</span></p>{{end}}
<p class="muted">Sign-in keeps someone else at this keyboard out of the page. It does not lock the files in the environment folder.</p></div>
<div class="card"><h3>Passkeys</h3>
<p class="muted">Windows Hello (PIN, fingerprint or face), Touch ID, or a USB security key. whitehat keeps only a public key.</p>
{{if .Passkeys}}<table>{{range .Passkeys}}<tr><td>{{.Name}}</td><td class="muted">added {{.Added}}</td><td><form method="post" action="/settings/passkey/remove#signin"><input type="hidden" name="n" value="{{.N}}"><button class="quiet small">Remove</button></form></td></tr>{{end}}</table>{{end}}
` + addPasskeyForm + `</div>
<div class="card"><h3>Passphrase</h3>
<p class="muted">{{if .HasPass}}A passphrase is set.{{else}}No passphrase is set.{{end}} After five wrong tries the page makes you wait, longer each time.</p>
` + passphraseForm + `
{{if .HasPass}}<form method="post" action="/settings/passphrase/remove#signin"><button class="quiet">Remove the passphrase</button></form>{{end}}</div>
{{if .Required}}<div class="card"><h3>Switch sign-in off</h3>
<form method="post" action="/settings/signin/off#signin"><label class="check"><input type="checkbox" name="sure" value="yes" required> Remove my passphrase and passkeys from whitehat</label> <button class="quiet">Switch sign-in off</button></form></div>{{end}}
</section>

<section class="tab" id="feeds">
<h2>Threat data</h2>
<div class="card">{{with .Feeds}}<p>Updated by itself every <b>{{.Every}}</b> while this page runs.{{if .Last}} <span class="muted">{{.Last}}</span>{{end}}</p>
<form method="post">Update every: {{range .Choices}}<button class="small" formaction="/settings/feeds/{{.Minutes}}#feeds"{{if .Current}} disabled{{end}}>{{.Label}}</button>{{end}}</form>{{end}}
<p class="muted">Publisher addresses only. Nothing about your computers is sent.</p></div>
</section>

<section class="tab" id="about">
<h2>About</h2>
<div class="card"><table>
<tr><td>Version</td><td>{{.Version}}</td></tr>
<tr class="tech"><td>Environment folder</td><td>{{.Env}}</td></tr>
<tr class="tech"><td>Threat data folder</td><td>{{.Data}}</td></tr>
<tr class="tech"><td>Model</td><td>{{if .Model}}{{if .ModelWhere}}{{.ModelWhere}}{{else}}{{.Model}}{{end}}{{if .Second}}, second opinion from {{.Second}}{{end}}{{if .CloudOff}}. Asking it is off: it would read findings drawn from your inventories, so your charter's cloud_models rule must name {{.CloudOff}} first. Names and addresses are swapped for stand-ins before anything is sent{{end}}{{else}}none; start the page with -model &lt;name&gt; to use one{{end}}</td></tr>
<tr class="tech"><td>Rules</td><td>CHARTER.md in the environment folder. Only you edit it. This page writes a row only when you press its switch above: share_decisions, notifications, self_update, auto_actions_also, and the rows of "What whitehat does alone" (auto_actions and the tick boxes under it). Each change is noted in charter-changes.log.</td></tr>
</table></div>
</section>
</main>
` + pageFoot)))

// authScript is served as /auth.js to the three pages above.
const authScript = `(function(){
'use strict';
function b64(buf){var s='',b=new Uint8Array(buf);for(var i=0;i<b.length;i++)s+=String.fromCharCode(b[i]);return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function bytes(s){s=s.replace(/-/g,'+').replace(/_/g,'/');var r=atob(s),b=new Uint8Array(r.length);for(var i=0;i<r.length;i++)b[i]=r.charCodeAt(i);return b;}
function ids(s){return s?s.split(' ').map(function(x){return{type:'public-key',id:bytes(x)};}):[];}
function say(f,t){var e=f.querySelector('.pkmsg');if(e)e.textContent=t;}
function put(f,n,v){f.elements[n].value=b64(v);}
Array.prototype.forEach.call(document.querySelectorAll('form[data-passkey]'),function(f){
var btn=f.querySelector('button');
if(!window.PublicKeyCredential||!navigator.credentials){say(f,'This browser has no passkey support.');btn.disabled=true;return;}
f.addEventListener('submit',function(ev){
ev.preventDefault();
var d=f.dataset,p;
say(f,'Waiting for your passkey...');
if(d.passkey==='create'){
p=navigator.credentials.create({publicKey:{challenge:bytes(d.challenge),rp:{name:'whitehat',id:d.rp},
user:{id:bytes(d.user),name:'owner',displayName:'whitehat owner'},
pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-8},{type:'public-key',alg:-257}],
authenticatorSelection:{userVerification:'required',residentKey:'discouraged'},
excludeCredentials:ids(d.ids),attestation:'none',timeout:120000}}).then(function(c){
var r=c.response,k=r.getPublicKey&&r.getPublicKey();
if(!k||!r.getAuthenticatorData)throw new Error('this browser does not hand over the public key of a passkey');
put(f,'pk_id',c.rawId);put(f,'pk_client',r.clientDataJSON);put(f,'pk_auth',r.getAuthenticatorData());put(f,'pk_key',k);});
}else{
p=navigator.credentials.get({publicKey:{challenge:bytes(d.challenge),rpId:d.rp,allowCredentials:ids(d.ids),userVerification:'required',timeout:120000}}).then(function(c){
var r=c.response;
put(f,'pk_id',c.rawId);put(f,'pk_client',r.clientDataJSON);put(f,'pk_auth',r.authenticatorData);put(f,'pk_sig',r.signature);});
}
p.then(function(){f.submit();}).catch(function(e){say(f,'That did not work: '+((e&&e.message)||e));});
});
});
Array.prototype.forEach.call(document.querySelectorAll('input[type=password]'),function(i){
var w=document.createElement('span'),d=document.createElement('span');
w.className='pw';d.className='dots';d.setAttribute('aria-hidden','true');
i.parentNode.insertBefore(w,i);w.appendChild(i);w.appendChild(d);i.classList.add('masked');
if(i.autofocus)i.focus();
function draw(){d.textContent=i.value?'••••••••':'';}
['input','change','focus'].forEach(function(e){i.addEventListener(e,draw);});
draw();setTimeout(draw,300);
});
})();
`
