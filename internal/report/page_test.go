package report

import (
	"bytes"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"whitehat/internal/assess"
)

// The page has one main heading, and each section the side bar leads to
// starts with a heading in the bar's own word for it.
func TestSectionHeadings(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	saveFindings(t, env, now, assess.Finding{Key: "firewall/laptop/off", Host: "laptop", Severity: "high", Title: "The firewall is off", Detail: "Short.", Recommendation: "Switch it on."})
	entry := regexp.MustCompile(`<a(?: class="[a-z-]+")? href="#([a-z]+)"><svg[^>]*>.*?</svg>([^<]+)</a>`)
	for name, live := range map[string]*Live{"the file": nil, "the live page": {Dev: true, Actions: []Action{{ID: "doctor", Label: "Run doctor"}}}} {
		raw, err := DashboardHTML(env, now, live)
		if err != nil {
			t.Fatal(err)
		}
		page := string(raw)
		if strings.Count(page, "<h1") != 1 {
			t.Errorf("%s has %d main headings", name, strings.Count(page, "<h1"))
		}
		seen := 0
		for _, m := range entry.FindAllStringSubmatch(sideNav("", live != nil, true), -1) {
			if m[1] == "top" {
				continue
			}
			seen++
			if want := `<section class="page" id="` + m[1] + `">` + "\n" + `<h2 class="sec">` + m[2] + `</h2>`; !strings.Contains(page, want) {
				t.Errorf("%s: the section the bar calls %q does not start with that heading", name, m[2])
			}
		}
		if want := map[bool]int{true: 4, false: 3}[live != nil]; seen != want || strings.Count(page, `<h2 class="sec">`) != want {
			t.Errorf("%s: %d entries of the bar lead to sections, %d sections are named; want %d", name, seen, strings.Count(page, `<h2 class="sec">`), want)
		}
	}
}

// A long group of tools is shown under headings, with every button in it
// once; a short one has none. Each panel keeps its name and Close in sight.
func TestToolParts(t *testing.T) {
	var all []Action
	for _, id := range []string{"doctor", "assess", "brief", "feeds-status", "changes", "hunt", "charter", "collect-help", "selfcheck", "daily", "weekly", "trim", "stop", "something-new",
		"recheck", "protect-check", "protect-fix", "watch-status", "decoy-status", "self-repair", "start-with", "update-now", "emergency"} {
		all = append(all, Action{ID: id, Label: "Do " + id})
	}
	l := &Live{Actions: all}
	for _, g := range l.Groups() {
		n := 0
		for _, p := range g.Parts {
			n += len(p.Actions)
			if (p.Name == "") != (len(g.Parts) == 1) || len(p.Actions) == 0 {
				t.Errorf("%s: part %q of %d has %d buttons", g.Name, p.Name, len(g.Parts), len(p.Actions))
			}
		}
		if n != len(g.Actions) || (len(g.Actions) > longGroup) != (len(g.Parts) > 1) {
			t.Errorf("%s: %d buttons in %d parts, of %d", g.Name, n, len(g.Parts), len(g.Actions))
		}
	}
	raw, err := DashboardHTML(t.TempDir(), time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), l)
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)
	for _, want := range []string{"<h3>Assess and look back</h3>", "<h3>Check whitehat&#39;s setup</h3>", "<h3>Check this computer</h3>", "<h3>whitehat itself</h3>",
		`<div class="sheet-head"><a class="btn x" href="#tools">Close</a>` + "\n<h2>This computer</h2></div>", ".sheet-head{position:sticky;top:0;"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	for _, a := range all {
		if n := strings.Count(page, `action="/run/`+a.ID+`#tools"`); n != 1 {
			t.Errorf("the button %s is on the page %d times", a.ID, n)
		}
	}
	if strings.Count(page, `<div class="sheet-head">`) != strings.Count(page, `<div class="sheet" role="dialog"`) {
		t.Error("a panel has no head that stays in sight")
	}
}

// contrast is the WCAG contrast ratio of two colours written as #rgb or #rrggbb.
func contrast(t *testing.T, a, b string) float64 {
	lum := func(c string) float64 {
		c = strings.TrimPrefix(c, "#")
		if len(c) == 3 {
			c = string([]byte{c[0], c[0], c[1], c[1], c[2], c[2]})
		}
		n, err := strconv.ParseUint(c, 16, 32)
		if err != nil || len(c) != 6 {
			t.Fatalf("colour %q", c)
		}
		lin := func(v uint64) float64 {
			x := float64(v&0xff) / 255
			if x <= 0.03928 {
				return x / 12.92
			}
			return math.Pow((x+0.055)/1.055, 2.4)
		}
		return 0.2126*lin(n>>16) + 0.7152*lin(n>>8) + 0.0722*lin(n)
	}
	x, y := lum(a), lum(b)
	if x < y {
		x, y = y, x
	}
	return (x + 0.05) / (y + 0.05)
}

// The light colours follow the system's setting, stand after the dark ones
// they replace, and every colour that carries text can be read on every
// ground it is written on. The dark colours are as they were.
func TestLightColours(t *testing.T) {
	vars := map[string]string{}
	for _, m := range regexp.MustCompile(`--([a-z-]+):(#[0-9a-f]{3,6})`).FindAllStringSubmatch(lightVars, -1) {
		vars[m[1]] = m[2]
	}
	for _, pair := range [][2]string{{"text", "bg"}, {"text", "card"}, {"text", "side"}, {"text", "raise"}, {"muted", "bg"}, {"muted", "card"}, {"muted", "side"}, {"muted", "raise"},
		{"bad", "card"}, {"bad", "bg"}, {"bad", "bad-bg"}, {"warn", "card"}, {"warn", "bg"}, {"warn", "warn-bg"}, {"note", "card"}, {"note", "bg"}, {"note", "side"}, {"note", "raise"}, {"note", "note-bg"},
		{"good", "card"}, {"good", "bg"}, {"good", "good-bg"}, {"side", "note"}, {"side", "bad"}} {
		if vars[pair[0]] == "" || vars[pair[1]] == "" {
			t.Fatalf("the light colours lack --%s or --%s", pair[0], pair[1])
		}
		if c := contrast(t, vars[pair[0]], vars[pair[1]]); c < 4.5 {
			t.Errorf("--%s on --%s: contrast %.2f, want 4.5 or more", pair[0], pair[1], c)
		}
	}
	env := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	saveFindings(t, env, now, assess.Finding{Key: "a/b", Host: "h", Severity: "low", Title: "T"})
	file, err := DashboardHTML(env, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	var hist bytes.Buffer
	if err := WriteHistory(&hist, History(env, now)); err != nil {
		t.Fatal(err)
	}
	const dark = ":root{color-scheme:dark;--bg:#14171d;--side:#0e1116;--card:#1d222b;--raise:#262c37;--text:#e8ebf0;--muted:#9aa3b2;--line:#2c3340;"
	for name, page := range map[string]string{"the overview": string(file), "History": hist.String()} {
		d, l, p := strings.Index(page, dark), strings.Index(page, "@media (prefers-color-scheme:light){:root{color-scheme:light;--bg:"), strings.Index(page, "@media print{:root{color-scheme:light;")
		if d < 0 || l < d || p < l || strings.Count(page, "prefers-color-scheme") != 1 {
			t.Errorf("%s: the dark colours, then the light ones, then paper's: at %d, %d, %d", name, d, l, p)
		}
		if !strings.Contains(page, `<meta name="color-scheme" content="dark light">`) {
			t.Errorf("%s does not tell the browser it has both schemes", name)
		}
	}
}
