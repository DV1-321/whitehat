package report

import (
	"html/template"
	"strings"
)

// The side bar is the same on every page the program serves: the overview,
// History and Settings. Leaving the overview used to take the bar away, with
// one small link back, so the way around the pages changed from one page to
// the next.

// SideStyle is the bar's part of a page's style sheet. The page sets the
// colours (--side, --raise, --text, --muted, --line, --note) and lays its
// body out as a row: the bar, then main.
const SideStyle = `.side{flex:0 0 92px;background:var(--side);position:sticky;top:0;height:100vh;display:flex;flex-direction:column;align-items:center;gap:6px;padding:14px 6px;overflow:auto}
.side .brand{font-weight:700;font-size:.82rem;line-height:1.15;text-align:center;margin:0 0 14px;letter-spacing:.02em}
.side .brand span{display:block;color:var(--muted);font-weight:500;margin:0}
.side a{display:flex;flex-direction:column;align-items:center;gap:6px;width:100%;padding:10px 2px;border-radius:10px;color:var(--text);text-decoration:none;font-size:.78rem}
.side a:hover,.side a:focus-visible{background:var(--raise)}
.side a svg{width:26px;height:26px;padding:4px;border-radius:8px;stroke:var(--note)}
.side a.n-home svg,.side a.cur svg{background:var(--raise)}
.side a.cur{font-weight:600}
.mode{margin:auto 0 0;padding-top:12px;width:100%;text-align:center;font-size:.72rem;color:var(--muted)}
.mode button{width:100%;white-space:normal;font-size:.72rem;font-weight:500;line-height:1.25;padding:7px 4px;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--muted)}
.mode button b{display:block;color:var(--text)}
.mode button:hover b,.mode button:focus-visible b{color:inherit}
.mode label{display:block;cursor:pointer;line-height:1.25}
.ico{fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}
@media (max-width:820px){body{flex-direction:column}.side{flex:none;position:sticky;z-index:5;height:auto;width:100%;flex-direction:row;justify-content:center;flex-wrap:wrap;padding:8px}
.side .brand{margin:0 10px 0 0}.side a{width:auto;padding:6px 10px}.mode{margin:0;padding:0;width:auto}}
@media print{.side{display:none}}
`

// lightVars are a page's colours on a light ground. Each colour that carries
// text is at least 4.5 to 1 against every ground it is written on (the page,
// a card, the bar, a raised row, its own pill), and the bar's ground against
// --note and --bad, where it is the text of a filled button.
const lightVars = `color-scheme:light;--bg:#f3f5f8;--side:#e6eaf0;--card:#fff;--raise:#dfe5ed;--text:#1a1f29;--muted:#4f5a6b;--line:#b8c1ce;
--bad:#b3261e;--bad-bg:#fde7e4;--warn:#7a5200;--warn-bg:#fbedc8;--note:#1d55c4;--note-bg:#e1eaff;--good:#14693a;--good-bg:#dcf2e4;
--shadow:rgba(20,30,50,.12);--sheet-shadow:rgba(20,30,50,.25);--shade:rgba(20,30,50,.45)`

// LightStyle gives a page its light colours where the system asks for a light
// page, and on paper. It stands right after the page's own colours (the :root
// rule, which is the dark page) and changes nothing else: there is no switch,
// and a system set to dark, or to nothing, shows the page as it always was.
const LightStyle = "@media (prefers-color-scheme:light){:root{" + lightVars + "}}\n@media print{:root{" + lightVars + "}}\n"

// ColorSchemeMeta tells the browser, before it has read the style sheet, that
// the page has both schemes, so that it does not flash the wrong ground.
const ColorSchemeMeta = `<meta name="color-scheme" content="dark light">` + "\n"

// The drawings of the bar's entries.
const (
	icoHome     = `<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/>`
	icoFindings = `<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M12 8v5M12 16v.5"/>`
	icoActivity = `<path d="M3 12h4l3-7 4 14 3-7h4"/>`
	icoTools    = `<path d="M6 3v7M6 14v7M12 3v3M12 10v11M18 3v10M18 17v4"/><circle cx="6" cy="12" r="2"/><circle cx="12" cy="8" r="2"/><circle cx="18" cy="15" r="2"/>`
	icoAbout    = `<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>`
	icoHistory  = `<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>`
	icoSettings = `<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>`
)

// SideNav is the bar of the History page ("history") or of Settings
// ("settings"): the overview's own, with that page marked as the one shown.
func SideNav(page string, dev bool) template.HTML {
	return template.HTML(sideNav(page, true, dev))
}

// sideNav writes the bar. page is "" on the overview, whose entries are
// places in the page itself; live is false in the file written to disk, which
// has no server behind it and so no Tools, History or Settings.
func sideNav(page string, live, dev bool) string {
	var b strings.Builder
	at := "" // where the overview's sections are, seen from this page
	if page != "" {
		at = "/"
	}
	entry := func(href, class, icon, label string) {
		b.WriteString(`<a`)
		if class != "" {
			b.WriteString(` class="` + class + `"`)
		}
		if class == "cur" {
			b.WriteString(` aria-current="page"`)
		}
		b.WriteString(` href="` + href + `"><svg class="ico" viewBox="0 0 24 24" aria-hidden="true">` + icon + `</svg>` + label + "</a>\n")
	}
	cur := func(p string) string {
		if p == page {
			return "cur"
		}
		return ""
	}
	b.WriteString(`<nav class="side" aria-label="Sections">` + "\n" + `<div class="brand">Tenkai<span>Security</span></div>` + "\n")
	if page == "" {
		entry("#top", "n-home", icoHome, "Dashboard")
	} else {
		entry("/", "", icoHome, "Dashboard")
	}
	entry(at+"#findings", "", icoFindings, "Findings")
	entry(at+"#activity", "", icoActivity, "Activity")
	if live {
		entry(at+"#tools", "", icoTools, "Tools")
	}
	// What was not checked is technical detail: the overview hides it in the
	// plain view, and the other pages leave it out.
	if page == "" {
		entry("#about", "tech", icoAbout, "Not checked")
	} else if dev {
		entry("/#about", "", icoAbout, "Not checked")
	}
	if !live {
		b.WriteString(`<div class="mode"><label><input type="checkbox" id="devsw"> Developer mode</label></div>` + "\n</nav>")
		return b.String()
	}
	entry("/history", cur("history"), icoHistory, "History")
	entry("/settings", cur("settings"), icoSettings, "Settings")
	to, state := "dev", "Off"
	if dev {
		to, state = "simple", "On"
	}
	b.WriteString(`<form class="mode" method="post" action="/view/` + to + `">`)
	if page != "" {
		// The switch shows the page it was pressed on again.
		b.WriteString(`<input type="hidden" name="from" value="` + page + `">`)
	}
	b.WriteString(`<button title="Developer mode also shows the technical detail: commands, evidence, logs and how whitehat decides.">Developer mode<b>` + state + `</b></button></form>` + "\n</nav>")
	return b.String()
}
