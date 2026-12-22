package seal

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const pass = "correct horse battery"

func setup(t *testing.T) string {
	t.Helper()
	env := t.TempDir()
	PinDir = t.TempDir()
	t.Cleanup(func() { PinDir = "" })
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | approve |\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestSeal(t *testing.T) {
	env := setup(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	charter := filepath.Join(env, "CHARTER.md")

	if st := Check(env); st.Sealed {
		t.Fatalf("a folder nobody sealed is sealed: %+v", st)
	}
	if _, err := Make(env, "short", true, now); err == nil {
		t.Fatal("a short passphrase made a seal")
	}
	st, err := Make(env, pass, true, now)
	if err != nil || !st.Intact() || !st.Pinned || !st.Notify || st.KeyID == "" {
		t.Fatalf("seal: %+v, %v", st, err)
	}
	if isNew, _ := Record(env, st, "me", now); isNew || len(Trips(env)) != 0 {
		t.Error("an intact seal that never broke was written down")
	}

	// A change nobody signed breaks it, once for each state.
	os.WriteFile(charter, []byte("| auto_actions | safe |\n"), 0o600)
	st = Check(env)
	if !st.Tripped() || !strings.Contains(st.Why(), "CHARTER.md was changed") || !st.Notify {
		t.Fatalf("a changed charter must break the seal: %+v", st)
	}
	if isNew, err := Record(env, st, "me", now); !isNew || err != nil {
		t.Fatalf("the first sight of a break is new: %v %v", isNew, err)
	}
	if isNew, _ := Record(env, st, "me", now.Add(time.Minute)); isNew {
		t.Error("the same break was reported twice")
	}
	trips := Trips(env)
	if len(trips) != 1 || trips[0].Copy == "" {
		t.Fatalf("record: %+v", trips)
	}
	if b, _ := os.ReadFile(filepath.Join(env, filepath.FromSlash(trips[0].Copy))); !strings.Contains(string(b), "safe") {
		t.Error("the charter that broke the seal was not kept")
	}

	// Only the passphrase seals again.
	if _, err := Make(env, "another long passphrase", true, now); err != ErrPassphrase {
		t.Errorf("another passphrase: %v", err)
	}
	if st, err := Make(env, pass, false, now.Add(time.Hour)); err != nil || !st.Intact() || st.Notify {
		t.Fatalf("sealing again: %+v %v", st, err)
	}
	Record(env, Check(env), "me", now.Add(time.Hour))
	if trips := Trips(env); len(trips) != 2 || len(trips[1].Broken) != 0 || ChainProblem(env) != "" {
		t.Errorf("record after sealing again: %+v, chain %q", trips, ChainProblem(env))
	}

	// A seal file somebody edited, or made with their own passphrase, or
	// deleted, is a broken seal and not an absent one.
	sealFile := filepath.Join(env, "agent", File)
	good, _ := os.ReadFile(sealFile)
	os.WriteFile(sealFile, []byte(strings.Replace(string(good), `"notify": false`, `"notify": true`, 1)), 0o600)
	if st := Check(env); !st.Tripped() || st.Notify {
		t.Errorf("an edited seal file: %+v", st)
	}
	os.Remove(sealFile)
	if st := Check(env); !st.Tripped() || !strings.Contains(st.Why(), "gone") {
		t.Errorf("a deleted seal file: %+v", st)
	}
	if _, err := Make(env, pass, true, now); err == nil {
		t.Error("a folder whose seal file is gone was sealed again without the pin being removed")
	}
	os.WriteFile(sealFile, good, 0o600)

	// A removed line of the record shows.
	log := filepath.Join(env, "agent", TripLog)
	raw, _ := os.ReadFile(log)
	lines := strings.SplitAfter(string(raw), "\n")
	os.WriteFile(log, []byte(strings.Join(lines[1:], "")), 0o600)
	if ChainProblem(env) == "" {
		t.Error("a removed line of the record went unnoticed")
	}
	os.WriteFile(log, raw, 0o600)

	// Taking the seal off needs the passphrase too.
	if err := Remove(env, "another long passphrase"); err != ErrPassphrase {
		t.Errorf("remove with another passphrase: %v", err)
	}
	if err := Remove(env, pass); err != nil {
		t.Fatal(err)
	}
	if st := Check(env); st.Sealed {
		t.Errorf("after removal: %+v", st)
	}
}

// Somebody who replaces the seal with one of their own passphrase is caught
// by the name kept beside the program.
func TestSealReplaced(t *testing.T) {
	env := setup(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	if _, err := Make(env, pass, true, now); err != nil {
		t.Fatal(err)
	}
	pins := PinDir
	// The attacker's own seal, made where no pin stands in the way.
	PinDir = t.TempDir()
	os.Remove(filepath.Join(env, "agent", File))
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | safe |\n"), 0o600)
	if _, err := Make(env, "the attacker's passphrase", true, now); err != nil {
		t.Fatal(err)
	}
	PinDir = pins
	if st := Check(env); !st.Tripped() || !strings.Contains(st.Why(), "another passphrase") {
		t.Errorf("a seal of another passphrase: %+v", st)
	}
}

// The owner is told once for each time phone messages are switched off.
func TestOffNews(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if OffNews(env, false) {
		t.Fatal("news while phone messages are on")
	}
	for i := 0; i < 2; i++ { // until the message went, it is still news
		if !OffNews(env, true) {
			t.Fatalf("look %d: no news before the message went", i+1)
		}
	}
	if err := OffTold(env, now); err != nil {
		t.Fatal(err)
	}
	if OffNews(env, true) {
		t.Fatal("told a second time while they stayed off")
	}
	if OffNews(env, false) || !OffNews(env, true) {
		t.Fatal("switched on and off again, and no news")
	}
}

// The owner's passphrase signs the charter that was shown or written, not one
// that was put in its place before the seal was made.
func TestMakeForAnotherCharter(t *testing.T) {
	env := setup(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	shown := sha256.Sum256([]byte("| auto_actions | approve |\n"))
	want := hex.EncodeToString(shown[:])
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | safe |\n"), 0o600)
	if _, err := MakeFor(env, pass, want, true, now); err == nil || Check(env).Sealed {
		t.Fatalf("a swapped charter was sealed: %v", err)
	}
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | approve |\n"), 0o600)
	if st, err := MakeFor(env, pass, want, true, now); err != nil || !st.Intact() {
		t.Fatalf("the shown charter was not sealed: %+v %v", st, err)
	}
}

// A file of any size can be put in the record's place. whitehat reads no more
// than tripMax of it, says so, and does not add to what it did not read.
func TestTripRecordTooLarge(t *testing.T) {
	env := t.TempDir()
	if err := os.MkdirAll(filepath.Join(env, agentDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if got := ChainProblem(env); got != "" {
		t.Fatalf("no record yet: %q", got)
	}
	p := filepath.Join(env, agentDir, TripLog)
	if err := os.WriteFile(p, make([]byte, tripMax+1), 0o640); err != nil {
		t.Fatal(err)
	}
	if got := Trips(env); got != nil {
		t.Errorf("Trips read %d lines of a record over the limit", len(got))
	}
	if got := ChainProblem(env); !strings.Contains(got, "larger than 8 MB") {
		t.Errorf("ChainProblem = %q", got)
	}
	if _, err := Record(env, Status{Sealed: true, Broken: []string{"a row"}}, "me", time.Now()); err == nil {
		t.Error("Record added to a record it did not read")
	}
	if st, err := os.Stat(p); err != nil || st.Size() != tripMax+1 {
		t.Errorf("the record was changed: %v %v", st, err)
	}
}
