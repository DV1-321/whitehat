package decide

import (
	"os"
	"path/filepath"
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
