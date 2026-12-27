package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/feeds"
	"whitehat/internal/health"
	"whitehat/internal/snapshot"
	"whitehat/internal/testutil"
)

// Ubuntu's notices come in a file for each release. One that is not published
// any more fails every day, and that is no matter, unless a host runs it.
func TestDoctorAndUbuntuNotices(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	env, data := t.TempDir(), t.TempDir()
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(env, "CHARTER.md"), []byte("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| ubox | linux | high |\n\n## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n"))
	inventory := func(version string) {
		t.Helper()
		row := map[string]string{"name": "Ubuntu", "version": version + " LTS", "major": version[:2], "minor": strings.TrimPrefix(version[3:], "0"), "platform": "ubuntu"}
		s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: "ubox", Platform: "linux", CollectedAt: now.Add(-time.Hour), Tables: map[string]snapshot.Table{"os_version": {Rows: []map[string]string{row}}}}
		dir := filepath.Join(env, "inventory")
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := s.Save(filepath.Join(dir, "ubox-20261130T110000Z.json")); err != nil {
			t.Fatal(err)
		}
	}
	source := func(release string, asked time.Time, failed bool) {
		t.Helper()
		src := feeds.USNSource(release)
		m := feeds.Meta{Source: src.Key, URL: src.URLs[0], FetchedAt: asked, CheckedAt: asked}
		if failed {
			m.LastError, m.LastErrorAt = "404 Not Found", &now
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(data, filepath.FromSlash(src.File)), []byte("x"))
		write(filepath.Join(data, filepath.FromSlash(src.File+".meta.json")), b)
	}
	threat := func() Item {
		t.Helper()
		for _, it := range Run(context.Background(), Options{Env: env, Data: data, Version: "9.9.9", Now: now,
			Osquery: func(context.Context) (string, string, error) { return "", "", errors.New("absent") },
			Nmap:    func() (string, error) { return "", errors.New("absent") },
			Problem: func(string) string { return "" },
			Tasks:   func(context.Context) ([]health.Task, error) { return nil, nil }}) {
			if it.Name == "threat data" {
				return it
			}
		}
		t.Fatal("nothing about threat data")
		return Item{}
	}
	source("noble", now, false)
	source("trusty", now.Add(-60*24*time.Hour), true)
	inventory("24.04")
	if it := threat(); it.Status != "ok" {
		t.Errorf("a release no host runs: %+v", it)
	}
	inventory("14.04")
	if it := threat(); it.Status != "warn" || !strings.Contains(it.Note, "usn/trusty (60 days)") {
		t.Errorf("old notices of the release a host runs: %+v", it)
	}
	source("trusty", now.Add(-24*time.Hour), true)
	if it := threat(); it.Status != "warn" || !strings.Contains(it.Note, "failed for: usn/trusty") {
		t.Errorf("a failed download of the release a host runs: %+v", it)
	}
}

func TestDoctor(t *testing.T) {
	env := filepath.Join(testutil.Root(), "testdata", "env")
	opt := Options{Env: env, Data: t.TempDir(), Version: "9.9.9", Now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Osquery: func(context.Context) (string, string, error) { return "/opt/osq", "5.0.0", nil },
		Nmap:    func() (string, error) { return "", errors.New("absent") },
		Problem: func(string) string { return "" },
		Tasks:   func(context.Context) ([]health.Task, error) { return nil, nil }}
	byName := func(items []Item) map[string]Item {
		m := map[string]Item{}
		for _, it := range items {
			m[it.Name] = it
		}
		return m
	}
	got := byName(Run(context.Background(), opt))
	for name, want := range map[string]string{
		"charter":                 "ok",
		"osquery (this computer)": "fail", // older than the minimum
		"nmap (this computer)":    "info", // optional
		"threat data":             "fail", // nothing downloaded
		"host ghost":              "fail", // in the charter, never collected
		"host winbox":             "warn", // collected by another whitehat version
	} {
		if got[name].Status != want {
			t.Errorf("%s: %s (%s), want %s", name, got[name].Status, got[name].Note, want)
		}
	}
	if !strings.Contains(got["host winbox"].Note, "before this whitehat (9.9.9)") || !strings.Contains(got["host winbox"].Fix, "collect from winbox again; if it still says") {
		t.Errorf("winbox: %+v", got["host winbox"])
	}

	// A current osquery in a place anyone can write is still a failure.
	opt.Osquery = func(context.Context) (string, string, error) { return "/tmp/osq", "99.0.0", nil }
	opt.Problem = func(string) string { return "anyone can replace it" }
	if it := byName(Run(context.Background(), opt))["osquery (this computer)"]; it.Status != "fail" || !strings.Contains(it.Note, "anyone can replace it") {
		t.Errorf("unsafe osquery: %+v", it)
	}

	// The fixture has no round, no watch and no task: nothing runs by itself.
	if it := got["scheduled tasks"]; it.Status != "info" {
		t.Errorf("no tasks: %+v", it)
	}
	if _, ok := got["agent round"]; ok {
		t.Error("an agent round was judged where none ever ran and no task exists")
	}
	// Tasks that start an old copy and end with an error are a failure, with
	// what to do about it.
	const installed = `C:\Program Files\whitehat\whitehat.exe`
	args := func(exe, rest string) string {
		return `-NoProfile -NonInteractive -WindowStyle Hidden -Command "& '` + exe + `' ` + rest + `"`
	}
	opt.Want, opt.exists = installed, func(string) bool { return true }
	opt.Problem = func(string) string { return "" }
	opt.Tasks = func(context.Context) ([]health.Task, error) {
		return []health.Task{
			{Name: "whitehat agent round", State: "Ready", Program: "powershell.exe", Arguments: args(`C:\old\whitehat.exe`, "agent -popup -env 'C:\\e'"), Result: 1, Last: "2026-11-30T11:20:00Z"},
			{Name: "whitehat weekly report", State: "Ready", Program: "powershell.exe", Arguments: args(installed, "report -period weekly"), Result: 0, Last: "2026-11-29T11:00:00Z"},
		}, nil
	}
	got = byName(Run(context.Background(), opt))
	if it := got["scheduled tasks"]; it.Status != "fail" || !strings.Contains(it.Note, `"whitehat agent round" starts another copy`) ||
		!strings.Contains(it.Note, "ended with code 1") || strings.Contains(it.Note, "weekly") || !strings.Contains(it.Fix, "whitehat tasks -register") {
		t.Errorf("stale tasks: %+v", it)
	}
	if it := got["agent round"]; it.Status != "warn" || !strings.Contains(it.Note, "no round is recorded") {
		t.Errorf("a registered round that never ran: %+v", it)
	}
	opt.Tasks = func(context.Context) ([]health.Task, error) {
		return []health.Task{{Name: "whitehat weekly report", State: "Ready", Program: "powershell.exe", Arguments: args(installed, "report -period weekly"), Last: "2026-11-29T11:00:00Z"}}, nil
	}
	if it := byName(Run(context.Background(), opt))["scheduled tasks"]; it.Status != "ok" || !strings.Contains(it.Note, "weekly report") {
		t.Errorf("good tasks: %+v", it)
	}

	var b bytes.Buffer
	if !Print(&b, Run(context.Background(), opt)) || !strings.Contains(b.String(), "Doctor changed nothing.") || !strings.Contains(b.String(), "to fix:") {
		t.Errorf("output:\n%s", b.String())
	}
}
