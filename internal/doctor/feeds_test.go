package doctor

import (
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
	"whitehat/internal/testutil"
)

// Threat data that was asked for again and had nothing newer is current: its
// age is counted from when it was last checked, not from the download.
func TestCheckedFeedsAreCurrent(t *testing.T) {
	data := testutil.BuildStore(t)
	opt := Options{Env: t.TempDir(), Data: data, Version: "9.9.9", Now: testutil.FetchedAt.Add(10 * 24 * time.Hour),
		Osquery: func(context.Context) (string, string, error) { return "", "", errors.New("none") },
		Nmap:    func() (string, error) { return "", errors.New("none") },
		Tasks:   func(context.Context) ([]health.Task, error) { return nil, nil }}
	item := func() Item {
		for _, it := range Run(context.Background(), opt) {
			if it.Name == "threat data" {
				return it
			}
		}
		t.Fatal("no item about the threat data")
		return Item{}
	}
	if it := item(); it.Status != "warn" || !strings.Contains(it.Note, "(10 days)") {
		t.Fatalf("downloaded ten days ago and never checked since: %+v", it)
	}
	metas, _ := filepath.Glob(filepath.Join(data, "*.meta.json"))
	more, _ := filepath.Glob(filepath.Join(data, "*", "*.meta.json"))
	for _, p := range append(metas, more...) {
		b, _ := os.ReadFile(p)
		var m feeds.Meta
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m.CheckedAt = opt.Now.Add(-time.Hour)
		b, _ = json.Marshal(m)
		os.WriteFile(p, b, 0o644)
	}
	if it := item(); it.Status != "ok" {
		t.Fatalf("checked an hour ago: %+v", it)
	}

	// A month of Microsoft's data that is no longer asked for stays on disk.
	// It does not make the threat data old while the newest months are current.
	part := ""
	for _, p := range more {
		if filepath.Base(filepath.Dir(p)) == "msrc" && !strings.HasPrefix(filepath.Base(p), "updates") {
			part = p
		}
	}
	if part == "" {
		t.Fatal("the store has no monthly part to copy")
	}
	b, _ := os.ReadFile(part)
	var m feeds.Meta
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(m.Source, msrcPart) {
		t.Fatalf("not a part of Microsoft's data: %s", m.Source)
	}
	m.Source = msrcPart + "2020-Jan"
	m.FetchedAt, m.CheckedAt = testutil.FetchedAt, testutil.FetchedAt
	b, _ = json.Marshal(m)
	os.WriteFile(filepath.Join(filepath.Dir(part), "2020-Jan.json.meta.json"), b, 0o644)
	if it := item(); it.Status != "ok" {
		t.Fatalf("an old month left on disk: %+v", it)
	}
}
