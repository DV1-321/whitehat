package doctor

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/testutil"
)

func TestDoctor(t *testing.T) {
	env := filepath.Join(testutil.Root(), "testdata", "env")
	opt := Options{Env: env, Data: t.TempDir(), Version: "9.9.9", Now: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Osquery: func(context.Context) (string, string, error) { return "/opt/osq", "5.0.0", nil },
		Nmap:    func() (string, error) { return "", errors.New("absent") },
		Problem: func(string) string { return "" }}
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
	if !strings.Contains(got["host winbox"].Note, "differs from this whitehat (9.9.9)") || got["host winbox"].Fix == "" {
		t.Errorf("winbox: %+v", got["host winbox"])
	}

	// A current osquery in a place anyone can write is still a failure.
	opt.Osquery = func(context.Context) (string, string, error) { return "/tmp/osq", "99.0.0", nil }
	opt.Problem = func(string) string { return "anyone can replace it" }
	if it := byName(Run(context.Background(), opt))["osquery (this computer)"]; it.Status != "fail" || !strings.Contains(it.Note, "anyone can replace it") {
		t.Errorf("unsafe osquery: %+v", it)
	}

	var b bytes.Buffer
	if !Print(&b, Run(context.Background(), opt)) || !strings.Contains(b.String(), "Doctor changed nothing.") || !strings.Contains(b.String(), "to fix:") {
		t.Errorf("output:\n%s", b.String())
	}
}
