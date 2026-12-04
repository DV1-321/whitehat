package investigate

import (
	"strings"
	"testing"
	"time"

	"whitehat/internal/snapshot"
)

func phone(at time.Time, apps ...string) *snapshot.Snapshot {
	var rows []map[string]string
	for _, a := range apps {
		rows = append(rows, map[string]string{"name": a, "installer": "com.android.vending"})
	}
	return &snapshot.Snapshot{Host: "phone1", Platform: "android", CollectedAt: at, Tables: map[string]snapshot.Table{
		"packages": {Rows: rows},
		"settings": {Rows: []map[string]string{{"name": "secure/enabled_accessibility_services", "value": "org.example.spy/.S"}, {"name": "global/adb_enabled", "value": "1"}}},
		"props":    {Rows: []map[string]string{{"name": "ro.build.version.security_patch", "value": "2026-11-01"}}},
	}}
}

// The phone lookups read the collected snapshot and nothing else.
func TestPhoneLookups(t *testing.T) {
	day := 24 * time.Hour
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	hist := []*snapshot.Snapshot{phone(t0, "org.example.notes"), phone(t0.Add(day), "org.example.notes", "org.example.spy"), phone(t0.Add(2*day), "org.example.notes", "org.example.spy")}
	c := &Case{Host: "phone1", Snap: hist[2], History: hist}
	get := func(id, arg string) string {
		l, ok := lookupByID(id)
		if !ok {
			t.Fatalf("no lookup %s", id)
		}
		if l.valid != nil && !l.valid.MatchString(arg) {
			t.Fatalf("%s refuses %q", id, arg)
		}
		return l.run(c, arg)
	}
	if out := get("phone-app", "example.spy"); !strings.Contains(out, "name=org.example.spy") || strings.Contains(out, "org.example.notes") {
		t.Errorf("phone-app:\n%s", out)
	}
	if out := get("phone-app-history", "spy"); !strings.Contains(out, "org.example.spy: installed in 2 of them, first on 2026-11-02, last on 2026-11-03") {
		t.Errorf("phone-app-history:\n%s", out)
	}
	if out := get("phone-rights", ""); !strings.Contains(out, "org.example.spy/.S") || strings.Contains(out, "adb_enabled") {
		t.Errorf("phone-rights:\n%s", out)
	}
	if out := get("phone-system", ""); !strings.Contains(out, "2026-11-01") || !strings.Contains(out, "adb_enabled") || strings.Contains(out, "accessibility") {
		t.Errorf("phone-system:\n%s", out)
	}
}
