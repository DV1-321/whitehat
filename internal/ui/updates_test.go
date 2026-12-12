package ui

import (
	"context"
	"errors"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// The section "Updates" says what this computer has, before anything is
// ticked; "Manage all updates" ticks every updater of this system; each form
// leaves the other's ticks as they were; the updaters that run as the person
// get their task; and the other computers and phones show what their own
// inventories say.
func TestUpdatesSection(t *testing.T) {
	sys := remediate.ThisOS()
	if sys == "" {
		t.Skip("whitehat has no updaters for this system")
	}
	env := t.TempDir()
	raw, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	raw = regexp.MustCompile(`(?m)^\| auto_actions \|[^|]*\|`).ReplaceAll(raw, []byte("| auto_actions | safe |"))
	charterPath := filepath.Join(env, "CHARTER.md")
	if err := os.WriteFile(charterPath, raw, 0o640); err != nil {
		t.Fatal(err)
	}
	also := func() string {
		c, err := charter.Load(charterPath)
		if err != nil {
			t.Fatal(err)
		}
		got := append([]string(nil), c.Rules.AutoAlso...)
		sort.Strings(got)
		return strings.Join(got, ",")
	}
	// sorted is names as also() gives them.
	sorted := func(names ...string) string {
		names = append([]string(nil), names...)
		sort.Strings(names)
		return strings.Join(names, ",")
	}

	// Every updater whitehat knows for this system is "found"; the first it
	// runs has a problem.
	var found []remediate.Found
	var managed, unmanaged []remediate.Found
	for _, u := range remediate.Updaters {
		if u.OS != "" && u.OS != sys {
			continue
		}
		f := remediate.Found{Updater: u, Where: "at-" + u.ID}
		if _, ok := u.Managed(sys); ok {
			if len(managed) == 0 {
				f.Problem = "its folder can be changed by others"
			}
			managed = append(managed, f)
		} else {
			unmanaged = append(unmanaged, f)
		}
		found = append(found, f)
	}
	looks := 0
	s := &Server{Env: env, Data: t.TempDir(), Token: "tok", Host: host}
	s.Updaters = func(context.Context) ([]remediate.Found, error) { looks++; return found, nil }
	clock := time.Now()
	s.Now = func() time.Time { return clock }
	problem, again, registered := "is not there", true, 0
	s.UserTask = func(_ context.Context, register bool) (string, bool, error) {
		if register {
			registered++
			problem, again = "", false
		}
		return problem, again, nil
	}
	noSignin(s)
	jar := map[string]string{}

	var here []string
	for _, u := range charter.Updates {
		if remediate.ForThisSystem(u) {
			here = append(here, u)
		}
	}
	_, page, _ := ask(s, jar, "GET", "/settings", nil)
	if !strings.Contains(page, `id="updates"`) || !strings.Contains(page, `name="all" value="yes">`) || strings.Contains(page, `checked disabled>`) {
		t.Fatal("the section with an unticked Manage all updates is not there")
	}
	for _, f := range managed {
		if !strings.Contains(page, "Found: ") || !strings.Contains(page, template.HTMLEscapeString(f.Name)+", at at-"+f.ID) {
			t.Errorf("%s is not shown as found", f.ID)
		}
	}
	if !strings.Contains(page, "its folder can be changed by others") {
		t.Error("the problem of an updater is not shown")
	}
	if len(unmanaged) > 0 && (!strings.Contains(page, "Found here, and not run by whitehat") || !strings.Contains(page, "at-"+unmanaged[0].ID)) {
		t.Error("the updaters whitehat does not run are not listed")
	}
	for _, u := range here {
		if !strings.Contains(page, `value="`+u+`">`) {
			t.Errorf("no unticked box for %s", u)
		}
	}
	if strings.Contains(page, `value="smb1-off" checked`) || !strings.Contains(page, `name="part" value="other"`) {
		t.Error("the protections' form")
	}

	// Manage all updates.
	_, page, _ = ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}, "all": {"yes"}})
	if also() != sorted(here...) || !strings.Contains(page, "manages all updates") {
		t.Fatalf("manage all: %q", also())
	}
	if !strings.Contains(page, `name="all" value="yes" checked>`) || !strings.Contains(page, `value="`+here[0]+`" checked disabled>`) {
		t.Error("with Manage all updates the boxes show ticked and cannot be changed one by one")
	}
	if sys == "windows" && (registered != 1 || !strings.Contains(page, "made the task")) {
		t.Errorf("the task that runs scoop and npm as you: registered %d times", registered)
	}
	if sys != "windows" && registered != 0 {
		t.Error("a task was registered on a system without one")
	}
	// Saving the same ticks again writes nothing, so it says so: no "Saved",
	// no word of a seal.
	_, page, _ = ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}, "all": {"yes"}})
	if !strings.Contains(page, "Nothing changed") || strings.Contains(page, "Saved.") || strings.Contains(page, "sealed again") {
		t.Error("a Save that changes nothing must say so")
	}
	if sys == "windows" {
		// A task the owner disabled is named, and not made again.
		problem, again, clock = "is disabled in Task Scheduler. Enable it there, or untick scoop and npm", false, clock.Add(updCache+time.Minute)
		if _, page, _ = ask(s, jar, "GET", "/settings", nil); !strings.Contains(page, "is disabled in Task Scheduler") || strings.Contains(page, "Press Save") {
			t.Error("a disabled task is not named as such")
		}
		ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}, "all": {"yes"}})
		// One made for another folder is made again on Save.
		problem, again, clock = "was made for another environment folder than x", true, clock.Add(updCache+time.Minute)
		if _, page, _ = ask(s, jar, "GET", "/settings", nil); !strings.Contains(page, "another environment folder") || !strings.Contains(page, "-UserUpdates") || !strings.Contains(page, "-EnvDir") {
			t.Error("a task for another folder is not named, or the other way lacks the folder")
		}
		if _, page, _ = ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}, "all": {"yes"}}); registered != 2 || !strings.Contains(page, "made the task") {
			t.Errorf("a task for another folder: registered %d times", registered)
		}
	}
	seen := looks // the clock may have moved past updCache above

	// The protections' form keeps the updates; the updates' form keeps the
	// protections.
	ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"other"}, "also": {"guest-off"}})
	if got := also(); got != sorted(append(here, "guest-off")...) {
		t.Fatalf("a protection ticked: %q", got)
	}
	_, page, _ = ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}})
	if got := also(); got != "guest-off" || !strings.Contains(page, "installs no updates by itself now") {
		t.Fatalf("Manage all updates unticked: %q", got)
	}
	ask(s, jar, "POST", "/settings/alone/set", url.Values{"part": {"updates"}, "also": {here[0]}})
	if got := also(); got != sorted(here[0], "guest-off") {
		t.Fatalf("one updater: %q", got)
	}
	// A box of the other form, or a name off the list, is refused and changes
	// nothing.
	for _, bad := range []url.Values{
		{"part": {"updates"}, "also": {"smb1-off"}},
		{"part": {"other"}, "also": {here[0]}},
		{"part": {"updates"}, "also": {"isolate"}},
		{"part": {"elsewhere"}, "also": {here[0]}},
	} {
		if _, page, _ := ask(s, jar, "POST", "/settings/alone/set", bad); also() != sorted(here[0], "guest-off") || !strings.Contains(page, "msg failed") {
			t.Fatalf("%v: %q", bad, also())
		}
	}
	if looks != seen {
		t.Errorf("the page looked for the updaters %d more times in ten minutes", looks-seen)
	}

	// Another computer and a phone, from their inventories.
	at := time.Now().UTC().Add(-time.Hour)
	inv := filepath.Join(env, "inventory")
	os.MkdirAll(inv, 0o755)
	other := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "den", CollectedAt: at, Platform: "linux", Tables: map[string]snapshot.Table{
		remediate.UpdatersTable: {Rows: []map[string]string{{"id": "apt", "where": "/usr/bin/apt-get"}, {"id": "pacman", "where": "/usr/bin/pacman"}, {"id": "winget", "where": "nope"}}},
	}}
	phone := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "pocket", CollectedAt: at, Platform: "android", Tables: map[string]snapshot.Table{
		"packages": {Rows: []map[string]string{
			{"name": "com.example.chat", "installer": "com.android.vending"},
			{"name": "com.example.maps", "installer": "com.android.vending"},
			{"name": "org.example.notes", "installer": "org.fdroid.fdroid"},
			{"name": "com.example.side", "installer": "com.google.android.packageinstaller"},
		}},
		"system_packages": {Rows: []map[string]string{}},
	}}
	for _, sn := range []*snapshot.Snapshot{other, phone} {
		if err := sn.Save(filepath.Join(inv, sn.Host+".json")); err != nil {
			t.Fatal(err)
		}
	}
	_, page, _ = ask(s, jar, "GET", "/settings", nil)
	for _, want := range []string{"<h3>den</h3>", "/usr/bin/apt-get", "can run it once linux-updates is ticked there", "/usr/bin/pacman", "<h3>pocket (a phone)</h3>", "<td>Google Play</td><td>2</td>", "<td>F-Droid</td><td>1</td>", "<td>app files someone opened</td><td>1</td>", "Network preferences"} {
		if !strings.Contains(page, want) {
			t.Errorf("the other computers lack %q", want)
		}
	}
	if strings.Contains(page, "nope") {
		t.Error("an updater the other system does not have is shown")
	}
}

// A look is not cut short by the request that started it going away, and a
// failure to look is kept for a minute, not for ten.
func TestUpdatesLook(t *testing.T) {
	clock := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	s := &Server{Env: t.TempDir(), Now: func() time.Time { return clock }}
	calls, fail := 0, false
	s.Updaters = func(ctx context.Context) ([]remediate.Found, error) {
		calls++
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if fail {
			return nil, errors.New("slow")
		}
		return []remediate.Found{{Updater: remediate.Updaters[0]}}, nil
	}
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if f, _, err := s.found(gone); err != nil || len(f) != 1 {
		t.Fatalf("a request that went away cut the look short: %v", err)
	}
	s.updAt, fail = time.Time{}, true
	s.found(context.Background())
	clock = clock.Add(30 * time.Second)
	if _, _, err := s.found(context.Background()); err == nil || calls != 2 {
		t.Errorf("a failure was not kept for a minute: %v, %d looks", err, calls)
	}
	clock, fail = clock.Add(time.Minute), false
	if _, _, err := s.found(context.Background()); err != nil || calls != 3 {
		t.Errorf("a failure was kept longer than a minute: %v, %d looks", err, calls)
	}
}

// updatesPress is the whole rule of the two forms.
func TestUpdatesPress(t *testing.T) {
	var here []string
	for _, u := range charter.Updates {
		if remediate.ForThisSystem(u) {
			here = append(here, u)
		}
	}
	got, err := updatesPress("", []string{"guest-off", "linux-updates"}, true, []string{"smb1-off"})
	if err != nil || strings.Join(got, ",") != "linux-updates,guest-off" {
		t.Errorf("the whole row: %v %v", got, err)
	}
	// The other system's updaters are kept as they were by the updates' form.
	got, err = updatesPress("updates", nil, false, charter.Updates)
	for _, n := range got {
		if remediate.ForThisSystem(n) {
			t.Errorf("unticked, %s stayed", n)
		}
	}
	if err != nil || len(got)+len(here) != len(charter.Updates) {
		t.Errorf("unticked: %v %v", got, err)
	}
	if _, err := updatesPress("updates", []string{"Guest-Off"}, false, nil); err == nil {
		t.Error("a protection through the updates' form")
	}
	if _, err := updatesPress("other", []string{" GUEST-OFF "}, false, []string{"windows-updates"}); err != nil {
		t.Error(err)
	}
}
