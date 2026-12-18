package assess

import (
	"strings"
	"testing"
	"time"
)

func TestBitLockerKey(t *testing.T) {
	on := []map[string]string{{"drive_letter": "C:", "protection_status": "1", "conversion_status": "1", "percentage_encrypted": "100"}}
	off := []map[string]string{{"drive_letter": "C:", "protection_status": "0", "conversion_status": "0", "percentage_encrypted": "0"}}
	reach := []map[string]string{{"n": "12", "first": evTime(Now.Add(-200 * 24 * time.Hour))}}
	ev := func(id string, ago time.Duration) map[string]string {
		return map[string]string{"eventid": id, "n": "1", "last": evTime(Now.Add(-ago))}
	}
	run := func(bl, events []map[string]string) (map[string]Finding, Check) {
		t.Helper()
		all, ch := findingsAndCheck(tablesRun(t, "winbox", map[string][]map[string]string{
			"bitlocker": bl, "bitlocker_key_backup": events, "reach_bitlocker": reach,
		}), "winbox", "encryption/", "BitLocker recovery key")
		got := map[string]Finding{} // the charter's encrypted stores are judged elsewhere
		for k, f := range all {
			if strings.Contains(k, "/recovery-key") {
				got[k] = f
			}
		}
		return got, ch
	}
	day := 24 * time.Hour

	// Saved to a work account: nothing to say.
	got, ch := run(on, []map[string]string{ev("845", 30*day)})
	if f, ok := got["encryption/winbox/recovery-key-unsaved"]; ok || ch.Status != "pass" || !strings.Contains(ch.Note, "work or school account") {
		t.Errorf("saved: %+v %+v", f, ch)
	}

	// No record at all: low, with the press
	// that opens BitLocker's settings, and the way to set it aside.
	got, ch = run(on, nil)
	f, ok := got["encryption/winbox/recovery-key-unsaved"]
	if !ok || f.Severity != "low" || ch.Status != "fail" || len(f.Fixes) != 1 || f.Fixes[0] != (Fix{"open-settings", "BitLocker"}) || !f.FixesPartial ||
		!strings.Contains(f.Detail, "goes back to "+Now.Add(-200*day).UTC().Format("2006-01-02")+", records") || !strings.Contains(f.Recommendation, `answer "I expect this"`) {
		t.Errorf("no record: %+v %+v", f, ch)
	}

	// Saving failed after it last worked.
	got, _ = run(on, []map[string]string{ev("828", 90*day), ev("829", 3*day)})
	f, ok = got["encryption/winbox/recovery-key-failed"]
	if !ok || !strings.Contains(f.Title, "a Microsoft account") || !strings.Contains(f.Detail, "the last time it did save it was") {
		t.Errorf("failed: %+v (have %v)", f, keysOf(got))
	}
	// A failure before a later success is history.
	if got, ch := run(on, []map[string]string{ev("846", 90*day), ev("845", 3*day)}); len(got) != 0 || ch.Status != "pass" {
		t.Errorf("failed, then saved: %v %+v", keysOf(got), ch)
	}

	// No drive protected: no key to keep, so no word (the disk check speaks).
	if got, ch := run(off, nil); len(got) != 0 || ch.Status != "" {
		t.Errorf("not protected: %v %+v", keysOf(got), ch)
	}
}
