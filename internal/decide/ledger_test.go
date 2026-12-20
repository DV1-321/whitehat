package decide

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// confirming switches confirmation on for a test, with dir standing for the
// administrators-only folder.
func confirming(t *testing.T, dir string, isElevated bool) {
	t.Helper()
	o, e, en, p := OwnDir, Elevated, ownEnsure, ownProblem
	OwnDir = func() string { return dir }
	Elevated = func() bool { return isElevated }
	ownEnsure = func(string) error { return nil }
	ownProblem = func(string) string { return "" }
	t.Cleanup(func() { OwnDir, Elevated, ownEnsure, ownProblem = o, e, en, p })
}

func answer(key, verdict string) Decision {
	return Decision{Key: key, Host: "box", Title: "t", Severity: "medium", Verdict: verdict}
}

func TestAnAnswerWaitsUntilItIsConfirmed(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, false)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	d, err := Add(env, answer("a/box/x", "expected"), now)
	if err != nil || !d.Pending {
		t.Fatalf("a new answer should wait: %+v %v", d, err)
	}
	if no, _ := Add(env, answer("a/box/y", "unexpected"), now); no.Pending {
		t.Fatal("\"I do not expect this\" sets nothing aside and needs no confirmation")
	}
	phone := answer("a/box/z", "expected")
	phone.Via = "phone view"
	if p, _ := Add(env, phone, now); p.Pending {
		t.Fatal("an answer from another device sets nothing aside and needs no confirmation")
	}
	w := Waiting(env)
	if len(w) != 1 || w[0].Key != "a/box/x" {
		t.Fatalf("waiting: %+v", w)
	}
	if Repeats(w, "a/box/x", "box") != 0 {
		t.Fatal("a waiting answer was counted")
	}
	if err := Confirm(env, w); err != nil {
		t.Fatal(err)
	}
	ds, _ := Load(env)
	if got := Latest(ds, "a/box/x"); got == nil || got.Pending || len(Waiting(env)) != 0 || len(ds) != 3 {
		t.Fatalf("after confirming: %+v (%d decisions)", got, len(ds))
	}
}

// A line written straight into the environment folder, as a program running
// as the owner could, never counts by itself.
func TestAForgedLineInTheFolderOnlyWaits(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, false)
	os.MkdirAll(filepath.Join(env, Dir), 0o750)
	forged := `{"id":"0123456789abcdef","at":"2026-12-15T12:00:00Z","finding":"a/box/x","host":"box","verdict":"expected","severity":"","standing":true}` + "\n"
	if err := os.WriteFile(filepath.Join(env, Dir, file), []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	ds, _ := Load(env)
	if len(ds) != 1 || !ds[0].Pending || ds[0].Stands("low") {
		t.Fatalf("a forged line counted: %+v", ds)
	}
}

func TestAnAnswerGivenElevatedIsConfirmedAtOnce(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, true)
	d, err := Add(env, answer("a/box/x", "expected"), time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	if err != nil || d.Pending || len(Waiting(env)) != 0 {
		t.Fatalf("%+v %v", d, err)
	}
	if ds, _ := Load(env); len(ds) != 1 || ds[0].Pending {
		t.Fatalf("%+v", ds)
	}
}

func TestAConfirmedAnswerCanBeTakenBackWithoutRights(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, true)
	d, _ := Add(env, answer("a/box/x", "expected"), time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	Elevated = func() bool { return false }
	if ok, err := Forget(env, d.ID); !ok || err != nil {
		t.Fatalf("forget: %v %v", ok, err)
	}
	if ds, _ := Load(env); len(ds) != 0 {
		t.Fatalf("still there: %+v", ds)
	}
}

func TestConfirmedAnswersThatOthersCouldChangeAreNotBelieved(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, true)
	Add(env, answer("a/box/x", "expected"), time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	ownProblem = func(string) string { return "Users may change it" }
	if ds, _ := Load(env); len(ds) != 0 {
		t.Fatalf("believed: %+v", ds)
	}
}

// Without confirmation switched on (tests, tools) an answer counts as written.
func TestWithoutConfirmationAnAnswerCounts(t *testing.T) {
	env := t.TempDir()
	d, err := Add(env, answer("a/box/x", "expected"), time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	if err != nil || d.Pending {
		t.Fatalf("%+v %v", d, err)
	}
}

// Taking back a confirmed answer opens its finding again and does not put the
// answer back among those that wait; and it works also where this account
// cannot read the confirmed answers, because the ID is noted in any case.
func TestForgetAConfirmedAnswer(t *testing.T) {
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, false)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	d, _ := Add(env, answer("a/box/x", "expected"), now)
	if err := Confirm(env, Waiting(env)); err != nil {
		t.Fatal(err)
	}
	if ok, err := Forget(env, d.ID); !ok || err != nil {
		t.Fatalf("forget: %v %v", ok, err)
	}
	ds, _ := Load(env)
	if len(ds) != 0 || len(Waiting(env)) != 0 {
		t.Fatalf("after taking it back: %+v, waiting %+v", ds, Waiting(env))
	}

	// The confirmed answers cannot be read by this account: what is in the
	// folder is taken back, and the ID noted, so the confirmed copy is left
	// out as soon as it can be read.
	env, admin = t.TempDir(), t.TempDir()
	confirming(t, admin, false)
	d, _ = Add(env, answer("a/box/y", "expected"), now)
	if err := Confirm(env, Waiting(env)); err != nil {
		t.Fatal(err)
	}
	ownProblem = func(string) string { return "cannot be read" }
	if ok, err := Forget(env, d.ID); !ok || err != nil {
		t.Fatalf("forget, unreadable: %v %v", ok, err)
	}
	ownProblem = func(string) string { return "" }
	if ds, _ := Load(env); len(ds) != 0 {
		t.Fatalf("the confirmed copy still counts: %+v", ds)
	}
}

// A run with administrator rights lets every account read the confirmed
// answers, as Users may on Windows, also a file an earlier version wrote 0640.
func TestConfirmedAnswersAreReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are a Linux and macOS matter")
	}
	env, admin := t.TempDir(), t.TempDir()
	confirming(t, admin, true)
	if _, err := Add(env, answer("a/box/x", "expected"), time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	path := ledger(env)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("written: %v %v", st, err)
	}
	os.Chmod(path, 0o640)
	Load(env)
	if st, _ = os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Errorf("an older file stays %v", st.Mode().Perm())
	}
}
