package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Every updater whitehat says it runs has a control the owner can tick, for
// the same system; one it does not run says why.
func TestUpdatersList(t *testing.T) {
	seen := map[string]bool{}
	for _, u := range Updaters {
		for _, sys := range []string{"windows", "linux"} {
			if u.OS != "" && u.OS != sys {
				continue
			}
			if seen[sys+"/"+u.ID] {
				t.Errorf("%s is listed twice for %s", u.ID, sys)
			}
			seen[sys+"/"+u.ID] = true
			if u.Control == "" {
				continue
			}
			c, ok := u.Managed(sys)
			if !ok || !c.Also {
				t.Errorf("%s on %s: control %q is not an updater the owner can tick there", u.ID, sys, u.Control)
			}
			if c.You != u.You {
				t.Errorf("%s: the updater says you=%v, its control %v", u.ID, u.You, c.You)
			}
		}
		if u.Name == "" || (u.Control == "" && u.Note == "") || (u.Control != "" && u.Note != "") {
			t.Errorf("%s: %+v", u.ID, u)
		}
		if u.OS != "" && u.OS != "windows" && u.OS != "linux" {
			t.Errorf("%s: system %q", u.ID, u.OS)
		}
	}
	if _, ok := UpdaterFor("linux", "winget"); ok {
		t.Error("winget is found on Linux")
	}
	if u, ok := UpdaterFor("linux", "npm"); !ok || u.Control != "" {
		t.Errorf("npm on Linux: %+v", u)
	}
	if u, ok := UpdaterFor("windows", "npm"); !ok || u.Control != "npm-updates" {
		t.Errorf("npm on Windows: %+v", u)
	}
}

// What a computer says it found is read as its word: only updaters whitehat
// knows for its system, once each, one short line each, and no more rows than
// there are updaters.
func TestFoundRead(t *testing.T) {
	out := "noise\r\n" +
		"u:winget|C:\\Program Files\\WindowsApps\\x\\winget.exe|\r\n" +
		"u:winget|elsewhere|\r\n" +
		"u:apt|/usr/bin/apt-get|\r\n" +
		"u:made-up|x|\r\n" +
		"u:chocolatey|C:\\ProgramData\\chocolatey|others can change it\r\n" +
		"u:scoop\r\n"
	got := parseFound("windows", out)
	if len(got) != 3 || got[0].ID != "winget" || !strings.HasSuffix(got[0].Where, "winget.exe") || got[1].ID != "chocolatey" || got[1].Problem != "others can change it" || got[2].ID != "scoop" || got[2].Where != "" {
		t.Fatalf("parsed: %+v", got)
	}
	if got := parseFound("linux", out); len(got) != 1 || got[0].ID != "apt" || got[0].Control != "linux-updates" {
		t.Fatalf("on linux: %+v", got)
	}

	rows := FoundRows(got)
	back := FoundFromRows("windows", rows)
	if len(back) != len(got) {
		t.Fatalf("round trip: %+v", back)
	}
	// A row may not add a line, end a field, or be long.
	evil := []map[string]string{
		{"id": "winget", "where": "a|b\nu:chocolatey|x|", "problem": strings.Repeat("p", 500)},
		{"id": "scoop\nu:npm", "where": "", "problem": ""},
	}
	back = FoundFromRows("windows", evil)
	if len(back) != 1 || back[0].ID != "winget" || strings.ContainsAny(back[0].Where, "|\n") || len(back[0].Problem) > 210 {
		t.Fatalf("from rows: %+v", back)
	}
	many := make([]map[string]string, 0, 3*len(Updaters))
	for range 3 * len(Updaters) {
		many = append(many, map[string]string{"id": "winget"})
	}
	if back := FoundFromRows("windows", many); len(back) != 1 {
		t.Fatalf("many rows: %+v", back)
	}
}

// Find runs one script and changes nothing: the script reads, and runs no
// updater.
func TestFindReadsOnly(t *testing.T) {
	for _, script := range []string{findWindows, findLinux} {
		for _, bad := range []string{" upgrade", " update ", "install ", "Set-", "Remove-", "Start-Process", "Invoke-WebRequest", "curl ", "wget ", "& $c", "& $s", "& $w"} {
			if strings.Contains(script, bad) {
				t.Errorf("the search for updaters has %q", bad)
			}
		}
	}
	var ran string
	run := func(_ context.Context, command, _ string) (string, error) {
		ran = command
		return "u:" + map[string]string{"windows": "winget", "linux": "apt"}[thisOS] + "|here|\n", nil
	}
	found, err := Find(context.Background(), run)
	if err != nil {
		t.Fatal(err)
	}
	if thisOS == "" {
		if found != nil || ran != "" {
			t.Errorf("found on a system with no catalogue: %+v", found)
		}
		return
	}
	if len(found) != 1 || found[0].Where != "here" {
		t.Errorf("found: %+v", found)
	}
}

// The updaters of the account's own folder run only in runs for the account
// (Options.User), and every other control only in runs that are not.
func TestYouOnlyAsYou(t *testing.T) {
	var ran []string
	run := func(_ context.Context, command, _ string) (string, error) {
		for _, c := range Controls {
			switch command {
			case c.Check:
				return "bad:wrong", nil
			case c.Fix:
				ran = append(ran, c.ID)
				return "", nil
			}
		}
		return "ok", nil
	}
	var all []string
	for _, c := range Controls {
		if c.Also {
			all = append(all, c.ID)
		}
	}
	now := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	for _, user := range []bool{false, true} {
		ran = nil
		opt := Options{LogDir: t.TempDir(), Mode: ModeAlone, Where: "here", Alone: true, Also: all, User: user, Now: now, Clock: func() time.Time { return now }}
		Apply(context.Background(), run, opt)
		for _, id := range ran {
			if c := control(t, id); c.You != user {
				t.Errorf("user=%v ran %s (you=%v)", user, id, c.You)
			}
		}
		if user && thisOS == "windows" && len(ran) == 0 {
			t.Error("a run as the account ran none of its updaters")
		}
	}
}

// The task that runs them is the account's own: signed in, without
// administrator rights, and its program and folder cannot end its command.
func TestUserTaskCommand(t *testing.T) {
	cmd := userTaskCommand(`C:\Program Files\whitehat\whitehat.exe`)
	for _, want := range []string{"-LogonType Interactive -RunLevel Limited", "remediate -apply -auto -user -env", "'" + UserTaskName + "'", "[Convert]::FromBase64String('", "$env:WHITEHAT_TARGET", `$exe -match '[''"\r\n\u2018-\u201E]'`, `$dir -match '[''"\r\n\u2018-\u201E]'`} {
		if !strings.Contains(cmd, want) {
			t.Errorf("the task lacks %q", want)
		}
	}
	for _, bad := range []string{"Highest", "S4U", "-Password", "whitehat.exe'"} {
		if strings.Contains(cmd, bad) {
			t.Errorf("the task has %q", bad)
		}
	}
	// A path with a quote PowerShell knows is refused before anything runs:
	// the runner would fail the test if it were reached.
	defer func(o string) { thisOS = o }(thisOS)
	thisOS = "windows"
	for _, dir := range []string{`C:\Users\o'brien\whitehat`, "C:\\Users\\Dave\u2019s PC\\whitehat", "C:\\a\u201Cb", "C:\\a\nb", `C:\a"b`} {
		if err := RegisterUserTask(context.Background(), `C:\Program Files\whitehat\whitehat.exe`, dir); err == nil || !strings.Contains(err.Error(), "quote or a line break") {
			t.Errorf("%q: %v", dir, err)
		}
	}
	if err := RegisterUserTask(context.Background(), "C:\\Program Files\\white\u2018hat\\whitehat.exe", `C:\env`); err == nil || !strings.Contains(err.Error(), "quote or a line break") {
		t.Errorf("a quote in the program's path: %v", err)
	}
	if got := UserTaskHow(`C:\Users\o'brien\env`); !strings.Contains(got, `-EnvDir 'C:\Users\o''brien\env' -UserUpdates`) || !strings.Contains(got, "not elevated") {
		t.Errorf("the other way: %s", got)
	}
}
