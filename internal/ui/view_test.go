package ui

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"whitehat/internal/testutil"
)

// Developer mode is the owner's choice of what the page shows. It is kept in
// this browser, changes nothing else, and takes no button away or adds one.
func TestViewChoice(t *testing.T) {
	s := &Server{Env: t.TempDir(), Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	jar := map[string]string{}
	_, plainPage, _ := ask(s, jar, "GET", "/", nil)
	if !strings.Contains(plainPage, `<body class="simple">`) || !strings.Contains(plainPage, `action="/view/dev"`) {
		t.Fatal("the page does not start in the plain view, with the switch to developer mode")
	}
	if code, _, hdr := ask(s, jar, "POST", "/view/dev", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/" || jar[s.cookie(viewCookie)] != "dev" {
		t.Fatalf("switching developer mode on: %d %q %v", code, hdr.Get("Location"), jar)
	}
	_, devPage, _ := ask(s, jar, "GET", "/", nil)
	if !strings.Contains(devPage, `<body class="dev">`) || !strings.Contains(devPage, `action="/view/simple"`) {
		t.Error("the choice was not kept, or cannot be taken back")
	}
	if a, b := strings.Count(plainPage, "<form "), strings.Count(devPage, "<form "); a != b || a == 0 {
		t.Errorf("the views differ in their buttons: %d and %d forms", a, b)
	}
	if code, _, _ := ask(s, jar, "POST", "/view/simple", nil); code != http.StatusSeeOther || len(jar) != 0 {
		t.Errorf("switching it off: %d %v", code, jar)
	}
	if _, page, _ := ask(s, jar, "GET", "/", nil); !strings.Contains(page, `<body class="simple">`) {
		t.Error("the plain view did not come back")
	}
	// Only the two views exist, and only this page may choose.
	if code, _, _ := ask(s, jar, "POST", "/view/other", nil); code != http.StatusNotFound || len(jar) != 0 {
		t.Errorf("an unknown view: %d %v", code, jar)
	}
	if code, _, _ := do(t, s, "POST", "/view/dev", func(r *http.Request) { r.Header.Set("Origin", "http://elsewhere.example") }); code != http.StatusForbidden {
		t.Errorf("a request from another site chose the view: %d", code)
	}
	if code, _, _ := do(t, s, "GET", "/view/dev", nil); code != http.StatusNotFound {
		t.Errorf("a link chose the view: %d", code)
	}
}

// The side bar is on every page, with the page it stands on marked, and the
// switch to developer mode shows that page again and no other address.
func TestSideBarOnEveryPage(t *testing.T) {
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(env, "CHARTER.md"), raw, 0o640)
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	jar := map[string]string{}
	for path, cur := range map[string]string{"/": "", "/history": "history", "/settings": "settings"} {
		_, page, _ := ask(s, jar, "GET", path, nil)
		if strings.Count(page, `<nav class="side"`) != 1 || !strings.Contains(page, `href="/history"`) || !strings.Contains(page, `href="/settings"`) || strings.Contains(page, "Back to the overview") {
			t.Errorf("%s: the side bar is missing, or the old link back is still there", path)
		}
		if cur == "" {
			if !strings.Contains(page, `href="#findings"`) || strings.Contains(page, "aria-current") {
				t.Errorf("%s: the overview's bar does not lead into the page", path)
			}
			continue
		}
		for _, want := range []string{`<a class="cur" aria-current="page" href="/` + cur + `">`, `href="/#findings"`, `<input type="hidden" name="from" value="` + cur + `">`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s: the bar lacks %s", path, want)
			}
		}
	}
	for from, to := range map[string]string{"history": "/history", "settings": "/settings", "": "/", "//elsewhere.example": "/", "run/stop": "/"} {
		if code, _, hdr := ask(s, jar, "POST", "/view/dev", url.Values{"from": {from}}); code != http.StatusSeeOther || hdr.Get("Location") != to {
			t.Errorf("the switch pressed on %q leads to %q (%d), want %q", from, hdr.Get("Location"), code, to)
		}
	}
}

// The page's script closes a drawer by going back, so the browser's Back
// does not open it again, and Esc closes too.
func TestScriptClosesDrawers(t *testing.T) {
	for _, want := range []string{"'Escape'", "history.back()", "hashchange", "classList.contains('drawer')"} {
		if !strings.Contains(liveScript, want) {
			t.Errorf("the script lacks %s", want)
		}
	}
}

// Settings shows one section at a time. Each link of its row leads to a
// section, and a form answers into the section it stands in: without that a
// press under Messages would leave the owner looking at Sharing.
func TestSettingsSections(t *testing.T) {
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(env, "CHARTER.md"), raw, 0o640)
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	_, page, _ := ask(s, map[string]string{}, "GET", "/settings", nil)
	parts := strings.Split(page, `<section class="tab" id="`)
	if len(parts) != 9 {
		t.Fatalf("%d sections, want 8", len(parts)-1)
	}
	if strings.Count(page, "</section>") != 8 || strings.Contains(page, "<h2 id=") {
		t.Error("a section is not closed, or a heading is still the target of a link")
	}
	action := regexp.MustCompile(`action="(/settings/[^"]*)"`)
	for _, m := range action.FindAllStringSubmatch(parts[0], -1) {
		t.Errorf("a form stands outside the sections: %s", m[1])
	}
	for _, part := range parts[1:] {
		id := part[:strings.Index(part, `"`)]
		if !strings.Contains(parts[0], `<a href="#`+id+`">`) {
			t.Errorf("no link leads to the section %q", id)
		}
		for _, m := range action.FindAllStringSubmatch(part, -1) {
			if !strings.HasSuffix(m[1], "#"+id) {
				t.Errorf("under %q a form answers into another section: %s", id, m[1])
			}
		}
	}
}

// Settings and History follow the same choice as the overview: the plain
// view hides the technical notes, developer mode shows them, and neither
// takes a button away.
func TestViewChoiceOnOtherPages(t *testing.T) {
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(env, "CHARTER.md"), raw, 0o640)
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	jar := map[string]string{}
	for _, path := range []string{"/settings", "/history"} {
		_, page, _ := ask(s, jar, "GET", path, nil)
		if !strings.Contains(page, "<main>") || !strings.Contains(page, "main:not(.dev) .tech{display:none") {
			t.Errorf("%s does not start in the plain view", path)
		}
	}
	_, plain, _ := ask(s, jar, "GET", "/settings", nil)
	ask(s, jar, "POST", "/view/dev", nil)
	for _, path := range []string{"/settings", "/history"} {
		if _, page, _ := ask(s, jar, "GET", path, nil); !strings.Contains(page, `<main class="dev">`) {
			t.Errorf("%s does not follow developer mode", path)
		}
	}
	_, dev, _ := ask(s, jar, "GET", "/settings", nil)
	if a, b := strings.Count(plain, "<form "), strings.Count(dev, "<form "); a != b || a == 0 {
		t.Errorf("the views of Settings differ in their buttons: %d and %d forms", a, b)
	}
	// The plain view opens on what whitehat does alone, not on group sharing.
	if !strings.Contains(plain, "#alone{display:block}") {
		t.Error("Settings does not open on the section most owners need")
	}
}
