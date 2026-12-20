package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"whitehat/internal/watch"
)

// The round reads the ports reached from the internet out of the live watch's
// status: those of the last day, for a host of the charter, for seven days.
func TestWatchExposed(t *testing.T) {
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	env := t.TempDir()
	st := watch.Status{At: now, Host: "pc1", Interval: 60, Reached: []watch.Reach{
		{Port: 443, Program: "edge\x1b[2Jproxy.exe", Since: now.Add(-2 * time.Hour), From: []watch.Seen{{Addr: "203.0.113.9", At: now.Add(-time.Hour)}, {Addr: "203.0.113.10", At: now.Add(-25 * time.Hour)}}},
		{Port: 80, Since: now.Add(-8 * 24 * time.Hour), From: []watch.Seen{{Addr: "203.0.113.9", At: now.Add(-time.Minute)}}}, // known for more than seven days
		{Port: 8080, Since: now.Add(-2 * time.Hour), From: []watch.Seen{{Addr: "203.0.113.9", At: now.Add(-30 * time.Hour)}}}, // none in the last day
	}}
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(env, watch.StatusName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	got := watchExposed(env, map[string]bool{"pc1": true}, now, 7*24*time.Hour)
	if len(got) != 1 || got[0].Host != "pc1" || len(got[0].Ports) != 1 {
		t.Fatalf("exposed: %+v", got)
	}
	if p := got[0].Ports[0]; p.Port != 443 || p.Count != 1 || p.Program != "edge [2Jproxy.exe" || !p.Since.Equal(now.Add(-2*time.Hour)) {
		t.Errorf("port: %+v", p)
	}
	if got = watchExposed(env, map[string]bool{"pc2": true}, now, 7*24*time.Hour); got != nil {
		t.Errorf("a host the charter does not name: %+v", got)
	}
	if got = watchExposed(t.TempDir(), map[string]bool{"pc1": true}, now, 7*24*time.Hour); got != nil {
		t.Errorf("no watch: %+v", got)
	}
}
