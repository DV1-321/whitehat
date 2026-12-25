package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/testutil"
)

// The welcome page and Settings follow the system's light or dark setting,
// as the overview does: the dark colours first, as they were, then the light
// ones for a system that asks for them. The sign-in page is built from the
// same head as the welcome page.
func TestPagesHaveBothSchemes(t *testing.T) {
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(env, "CHARTER.md"), raw, 0o640)
	first := &Server{Env: t.TempDir(), Data: t.TempDir(), Token: "tok", Host: host}
	_, welcome, _ := ask(first, map[string]string{}, "GET", "/welcome", nil)
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	noSignin(s)
	_, settings, _ := ask(s, map[string]string{}, "GET", "/settings", nil)
	for name, page := range map[string]string{"welcome": welcome, "settings": settings} {
		d, l := strings.Index(page, ":root{color-scheme:dark;--bg:#14171d;"), strings.Index(page, "@media (prefers-color-scheme:light){:root{color-scheme:light;--bg:")
		if d < 0 || l < d || !strings.Contains(page, `<meta name="color-scheme" content="dark light">`) || !strings.Contains(page, "@media print{:root{color-scheme:light;") {
			t.Errorf("%s: the dark colours at %d, the light ones at %d, or the page does not say it has both", name, d, l)
		}
	}
	if pageHead == shellHead || !strings.Contains(pageHead, "color-scheme") || !strings.Contains(shellHead, "color-scheme") {
		t.Error("a head lacks the note on the schemes")
	}
}
