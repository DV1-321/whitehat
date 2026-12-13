package remediate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Updaters that last found nothing to install, on that host and lately, say
// that there is nothing newer; anything else they did after says nothing.
func TestNothingNewer(t *testing.T) {
	dir := t.TempDir()
	at := func(m int) string { return time.Date(2026, 12, 13, 21, m, 0, 0, time.UTC).Format(time.RFC3339) }
	write := func(lines ...string) {
		b := ""
		for _, l := range lines {
			b += l + "\n"
		}
		os.WriteFile(filepath.Join(dir, LogName), []byte(b), 0o640)
	}
	ids := []string{"program-updates", "maker-updates"}
	since := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	base := []string{
		`{"at":"` + at(4) + `","control":"maker-updates","host":"box","action":"fix","outcome":"already","mode":"asked"}`,
		`{"at":"` + at(47) + `","control":"program-updates","host":"box","action":"fix","outcome":"already","mode":"asked"}`,
		`{"at":"` + at(50) + `","control":"maker-updates","host":"other","action":"fix","outcome":"fixed","mode":"asked"}`,
		`{"at":"` + at(51) + `","control":"service-disable","target":"x","host":"box","action":"fix","outcome":"fixed","mode":"asked"}`,
	}
	write(base...)
	if got, ok := NothingNewer(dir, "box", ids, since); !ok || got.Minute() != 47 {
		t.Errorf("both found nothing: %v %v", got, ok)
	}
	if _, ok := NothingNewer(dir, "box", ids, since.Add(21*time.Hour+10*time.Minute)); ok {
		t.Error("an answer older than since counts")
	}
	if _, ok := NothingNewer(dir, "box", nil, since); ok {
		t.Error("no updater at all says nothing newer")
	}
	if _, ok := NothingNewer(dir, "far", ids, since); ok {
		t.Error("another host's log counts")
	}
	for name, last := range map[string]string{
		"installed": `{"at":"` + at(55) + `","control":"maker-updates","host":"box","action":"fix","outcome":"fixed","mode":"asked"}`,
		"stuck":     `{"at":"` + at(55) + `","control":"program-updates","host":"box","action":"fix","outcome":"stuck","mode":"alone"}`,
		"undone":    `{"at":"` + at(55) + `","control":"maker-updates","action":"undo","outcome":"undone","mode":"asked"}`,
	} {
		write(append(append([]string(nil), base...), last)...)
		if _, ok := NothingNewer(dir, "box", ids, since); ok {
			t.Errorf("%s after: still nothing newer", name)
		}
	}
	// Found nothing again after installing: nothing newer again.
	write(append(append([]string(nil), base...),
		`{"at":"`+at(55)+`","control":"maker-updates","host":"box","action":"fix","outcome":"fixed","mode":"asked"}`,
		`{"at":"`+at(58)+`","control":"maker-updates","host":"box","action":"fix","outcome":"already","mode":"alone"}`)...)
	if got, ok := NothingNewer(dir, "box", ids, since); !ok || got.Minute() != 58 {
		t.Errorf("found nothing again: %v %v", got, ok)
	}
}
