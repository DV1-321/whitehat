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
	return nil
}
func (f *fake) Enable(_ context.Context, i []int) error {
	f.calls = append(f.calls, "enable "+indexList(i))
	return nil
}

func TestIsolate(t *testing.T) {
	env := t.TempDir()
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
	// A failed disable still leaves the record, so undo stays possible.
	sys.ups, sys.fail = []Adapter{{7, "Ethernet 2"}}, true
	if err := Run(ctx, opt); err == nil || !Load(env).Active {
		t.Error("a failed disable must report the error and keep the record")
	}
}

// A link planted where the record goes is replaced, never written through.
func TestSaveDoesNotFollowAPlantedLink(t *testing.T) {
	env, elsewhere := t.TempDir(), t.TempDir()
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
