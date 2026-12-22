package isolate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fake struct {
	ups   []Adapter
	calls []string
	fail  bool
}

func (f *fake) Up(context.Context) ([]Adapter, error) { return f.ups, nil }
func (f *fake) Disable(_ context.Context, i []int) error {
	f.calls = append(f.calls, "disable "+indexList(i))
	if f.fail {
		return fmt.Errorf("denied")
	}
	var left []Adapter
	for _, a := range f.ups {
		down := false
		for _, n := range i {
			down = down || a.Index == n
		}
		if !down {
			left = append(left, a)
		}
	}
	f.ups = left
	return nil
}
func (f *fake) Enable(_ context.Context, i []int) error {
	f.calls = append(f.calls, "enable "+indexList(i))
	return nil
}

func TestIsolate(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := &fake{ups: []Adapter{{12, "Wi-Fi"}, {5, "Ethernet"}}}
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	ctx := context.Background()

	if err := Run(ctx, Options{Env: env, Undo: true, Out: &out, Sys: sys}); err == nil {
		t.Error("undo with nothing recorded should fail")
	}
	dry := opt
	dry.DryRun = true
	if err := Run(ctx, dry); err != nil || len(sys.calls) != 0 || Load(env).Active {
		t.Fatalf("dry run changed something: %v %v", err, sys.calls)
	}
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	st := Load(env)
	if !st.Active || indexList(st.Adapters) != "5,12" || sys.calls[0] != "disable 5,12" {
		t.Fatalf("state %+v calls %v", st, sys.calls)
	}
	if err := Run(ctx, opt); err == nil {
		t.Error("isolating twice should fail, or the record of what to restore is lost")
	}
	// Undo enables exactly what was disabled, even if other adapters exist now.
	sys.ups = nil
	undo := opt
	undo.Undo = true
	if err := Run(ctx, undo); err != nil || sys.calls[len(sys.calls)-1] != "enable 5,12" || Load(env).Active {
		t.Fatalf("undo: %v %v", err, sys.calls)
	}
	if err := Run(ctx, opt); err == nil {
		t.Error("with no adapter up there is nothing to disable")
	}
	// A failed disable that took nothing down reports the error and does not
	// leave a record saying "isolated": the next press must try again.
	sys.ups, sys.fail = []Adapter{{7, "Ethernet 2"}}, true
	if err := Run(ctx, opt); err == nil || Load(env).Active {
		t.Error("a failed disable must report the error and not call the computer isolated")
	}
	sys.fail = false
	if err := Run(ctx, opt); err != nil || !Load(env).Active || indexList(Load(env).Adapters) != "7" {
		t.Errorf("the press after a failed one: %v %+v", err, Load(env))
	}
	// Somebody enabled one adapter by hand: the record is out of date, the
	// stop works again, and undo still brings back both.
	sys.ups = []Adapter{{7, "Ethernet 2"}, {9, "Wi-Fi 2"}}
	if err := Run(ctx, opt); err != nil || indexList(Load(env).Adapters) != "7,9" {
		t.Fatalf("a stale record: %v %+v", err, Load(env))
	}
	sys.ups = []Adapter{{9, "Wi-Fi 2"}}
	if err := Run(ctx, opt); err != nil || len(Load(env).Adapters) != 2 {
		t.Errorf("an adapter still down was dropped from the record: %v %+v", err, Load(env))
	}
}

// A link planted where the record goes is replaced, never written through.
func TestSaveDoesNotFollowAPlantedLink(t *testing.T) {
	env, elsewhere := t.TempDir(), t.TempDir()
	defer KeepIn(env)()
	victim := filepath.Join(elsewhere, "victim")
	if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(env, FileName)); err != nil {
		t.Skip("cannot make a symbolic link here:", err)
	}
	if err := save(env, State{Active: true, Adapters: []int{7}}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatalf("the save wrote through the link: %q", b)
	}
	if st := Load(env); !st.Active || len(st.Adapters) != 1 || st.Adapters[0] != 7 {
		t.Fatalf("record not saved: %+v", st)
	}
}

// A record in the environment folder, which anyone running as the owner can
// write, neither stops a cut nor counts as one. It still lets a computer that
// an earlier version cut off be reconnected.
func TestARecordInTheEnvironmentFolderDoesNotStopACut(t *testing.T) {
	env, own := t.TempDir(), t.TempDir()
	defer KeepIn(own)()
	forged := `{"active":true,"at":"2026-12-01T12:00:00Z","adapters":[9],"names":["x"]}`
	if err := os.WriteFile(filepath.Join(env, FileName), []byte(forged), 0o640); err != nil {
		t.Fatal(err)
	}
	if Load(env).Active {
		t.Fatal("the record in the environment folder was believed")
	}
	sys := &fake{ups: []Adapter{{5, "Ethernet"}}}
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	if err := Run(context.Background(), opt); err != nil || len(sys.calls) != 1 || sys.calls[0] != "disable 5" {
		t.Fatalf("the cut did not happen: %v %v", err, sys.calls)
	}
	if st := Load(env); !st.Active || indexList(st.Adapters) != "5" {
		t.Fatalf("state %+v", st)
	}
}

func TestUndoOfACutByAnEarlierVersion(t *testing.T) {
	env, own := t.TempDir(), t.TempDir()
	defer KeepIn(own)()
	old := `{"active":true,"at":"2026-12-01T12:00:00Z","adapters":[5,12],"names":["Ethernet","Wi-Fi"]}`
	if err := os.WriteFile(filepath.Join(env, FileName), []byte(old), 0o640); err != nil {
		t.Fatal(err)
	}
	sys := &fake{}
	var out bytes.Buffer
	opt := Options{Env: env, Undo: true, Now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	if err := Run(context.Background(), opt); err != nil || len(sys.calls) != 1 || sys.calls[0] != "enable 5,12" {
		t.Fatalf("undo: %v %v", err, sys.calls)
	}
}

// A record that someone other than an administrator could have written is
// not believed, wherever it is.
func TestAnUntrustedRecordIsNotBelieved(t *testing.T) {
	own := t.TempDir()
	defer KeepIn(own)()
	stateProblem = func(string) string { return "Users may change it" }
	os.WriteFile(filepath.Join(own, FileName), []byte(`{"active":true,"adapters":[5]}`), 0o640)
	if Load("").Active {
		t.Fatal("an untrusted record was believed")
	}
}
