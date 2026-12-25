package isolate

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fake stands in for the computer's adapters: ups are switched on, off are
// disabled. Nothing on the real computer is touched.
type fake struct {
	ups, off []Adapter
	calls    []string
	fail     bool            // Disable is refused and changes nothing
	refuse   map[string]bool // names of adapters that Disable cannot take down
	stuck    map[string]bool // names of adapters that Enable cannot bring back
	enableBy []string        // what the last Enable chose each adapter by
}

func idx(as []Adapter) string {
	n := make([]int, len(as))
	for i, a := range as {
		n[i] = a.Index
	}
	return indexList(n)
}

func (f *fake) Up(context.Context) ([]Adapter, error)  { return f.ups, nil }
func (f *fake) Off(context.Context) ([]Adapter, error) { return f.off, nil }
func (f *fake) Present(context.Context) ([]Adapter, error) {
	return append(append([]Adapter(nil), f.ups...), f.off...), nil
}
func (f *fake) Disable(_ context.Context, as []Adapter) error {
	f.calls = append(f.calls, "disable "+idx(as))
	if f.fail {
		return fmt.Errorf("denied")
	}
	var left []Adapter
	var err error
	for _, a := range f.ups {
		switch {
		case !among(a, as):
			left = append(left, a)
		case f.refuse[a.Name]:
			left = append(left, a)
			err = fmt.Errorf("1 could not be changed")
		default:
			f.off = append(f.off, a)
		}
	}
	f.ups = left
	return err
}

// Enable chooses as the real command does: by identifier, and by index only
// for an adapter that has none.
func (f *fake) Enable(_ context.Context, as []Adapter) error {
	f.calls = append(f.calls, "enable "+idx(as))
	guids, indexes := selection(as)
	f.enableBy = []string{guids, indexes}
	named := func(o Adapter) bool {
		return o.GUID != "" && strings.Contains(","+guids+",", ","+cleanGUID(o.GUID)+",") ||
			strings.Contains(","+indexes+",", ","+strconv.Itoa(o.Index)+",")
	}
	found := 0
	for _, o := range append(append([]Adapter(nil), f.ups...), f.off...) {
		if named(o) {
			found++
		}
	}
	var left []Adapter
	for _, o := range f.off {
		if named(o) && !f.stuck[o.Name] {
			f.ups = append(f.ups, o)
		} else {
			left = append(left, o)
		}
	}
	f.off = left
	if found < len(as) {
		return fmt.Errorf("%d of %d adapters found", found, len(as))
	}
	return nil
}

func init() { settle = 0 }

const (
	guidEth  = "a896b83a-9c19-4722-9632-282748129721"
	guidWifi = "94585da9-f8ec-4297-849b-75662a6826f0"
	guidBlue = "930154f4-0496-46bb-9ed4-b93e4838c8e2"
)

func TestIsolate(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := &fake{ups: []Adapter{{Index: 12, Name: "Wi-Fi"}, {Index: 5, Name: "Ethernet"}}}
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
	if len(sys.ups) != 2 || len(sys.off) != 0 {
		t.Fatalf("the undo did not bring both back: up %v off %v", sys.ups, sys.off)
	}
	sys.ups = nil
	if err := Run(ctx, opt); err == nil {
		t.Error("with no adapter up there is nothing to disable")
	}
	// A failed disable that took nothing down reports the error and does not
	// leave a record saying "isolated": the next press must try again.
	sys.ups, sys.fail = []Adapter{{Index: 7, Name: "Ethernet 2"}}, true
	if err := Run(ctx, opt); err == nil || Load(env).Active {
		t.Error("a failed disable must report the error and not call the computer isolated")
	}
	sys.fail = false
	if err := Run(ctx, opt); err != nil || !Load(env).Active || indexList(Load(env).Adapters) != "7" {
		t.Errorf("the press after a failed one: %v %+v", err, Load(env))
	}
	// Somebody enabled one adapter by hand: the record is out of date, the
	// stop works again, and undo still brings back both.
	sys.ups = []Adapter{{Index: 7, Name: "Ethernet 2"}, {Index: 9, Name: "Wi-Fi 2"}}
	if err := Run(ctx, opt); err != nil || indexList(Load(env).Adapters) != "7,9" {
		t.Fatalf("a stale record: %v %+v", err, Load(env))
	}
	sys.ups = []Adapter{{Index: 9, Name: "Wi-Fi 2"}}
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
	sys := &fake{ups: []Adapter{{Index: 5, Name: "Ethernet"}}}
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
	sys := &fake{off: []Adapter{{Index: 5, Name: "Ethernet"}, {Index: 12, Name: "Wi-Fi"}}}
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

func twoAdapters() *fake {
	return &fake{ups: []Adapter{
		{Index: 5, Name: "Ethernet", GUID: "{A896B83A-9C19-4722-9632-282748129721}"},
		{Index: 12, Name: "Wi-Fi", GUID: "{94585DA9-F8EC-4297-849B-75662A6826F0}"},
	}}
}

// After a restart the adapters have other index numbers, and the old numbers
// may belong to other adapters. The undo goes by the identifiers and enables
// the two that were disabled, not the one that now has an old number.
func TestUndoByIdentifierAfterTheIndexesChanged(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := twoAdapters()
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	ctx := context.Background()
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	st := Load(env)
	if !st.Active || indexList(st.Adapters) != "5,12" || strings.Join(st.Guids, ",") != guidEth+","+guidWifi || strings.Join(st.Names, ",") != "Ethernet,Wi-Fi" {
		t.Fatalf("the record does not name the adapters by identifier: %+v", st)
	}
	// The restart: new numbers, and number 5 now belongs to an adapter that
	// the owner had disabled long before and that the record does not name.
	sys.off = []Adapter{
		{Index: 9, Name: "Ethernet", GUID: guidEth},
		{Index: 3, Name: "Wi-Fi", GUID: guidWifi},
		{Index: 5, Name: "Bluetooth Network Connection", GUID: guidBlue},
	}
	opt.Undo = true
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	if sys.enableBy[0] != guidEth+","+guidWifi || sys.enableBy[1] != "" {
		t.Fatalf("the undo did not choose by identifier alone: %q", sys.enableBy)
	}
	if len(sys.ups) != 2 || len(sys.off) != 1 || sys.off[0].GUID != guidBlue {
		t.Fatalf("the wrong adapters came back: up %v off %v", sys.ups, sys.off)
	}
	if st := Load(env); st.Active || st.Reconnect.IsZero() {
		t.Fatalf("the record still says cut off: %+v", st)
	}
}

// An undo that leaves an adapter off says which, and the record stays active
// and keeps naming it, so that the undo can be run again.
func TestUndoThatLeavesAnAdapterOffKeepsTheRecord(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := twoAdapters()
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	ctx := context.Background()
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	undo := opt
	undo.Undo = true
	sys.stuck = map[string]bool{"Wi-Fi": true}
	err := Run(ctx, undo)
	if err == nil || !strings.Contains(err.Error(), "Still switched off: Wi-Fi.") || strings.Contains(err.Error(), "Ethernet") {
		t.Fatalf("the undo did not name the adapter that is still off: %v", err)
	}
	st := Load(env)
	if !st.Active || !st.Reconnect.IsZero() || strings.Join(st.Guids, ",") != guidEth+","+guidWifi {
		t.Fatalf("the record was cleared or no longer names the adapter: %+v", st)
	}
	if strings.Contains(out.String(), "back on the network") {
		t.Fatalf("the undo said the computer is back: %s", out.String())
	}
	// The second try, when the adapter can come back, finishes the job.
	sys.stuck = nil
	if err := Run(ctx, undo); err != nil || Load(env).Active || len(sys.off) != 0 {
		t.Fatalf("the second undo: %v %+v off %v", err, Load(env), sys.off)
	}
}

// An adapter that is unplugged at the undo is not called back: the others
// reconnect the computer, the record keeps the absent one, and an undo when
// it is plugged in again switches it on.
func TestUndoWithAnAdapterUnplugged(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := twoAdapters()
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	undo := opt
	undo.Undo = true
	ctx := context.Background()
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	dock := sys.off[0]
	sys.off = sys.off[1:]
	if err := Run(ctx, undo); err != nil {
		t.Fatal(err)
	}
	st := Load(env)
	if st.Active || len(st.Missing) != 1 || cleanGUID(st.Missing[0].GUID) != guidEth || !strings.Contains(out.String(), "Not plugged in now: Ethernet.") {
		t.Fatalf("record %+v, said: %s", st, out.String())
	}
	// Still unplugged: nothing is called done, and it stays in the record.
	out.Reset()
	if err := Run(ctx, undo); err == nil || strings.Contains(out.String(), "Done") || len(Load(env).Missing) != 1 {
		t.Fatalf("undo while it is unplugged: %v %+v %s", err, Load(env), out.String())
	}
	// The next emergency stop is not refused and does not forget it.
	if err := Run(ctx, opt); err != nil || !Load(env).Active || len(Load(env).Missing) != 1 {
		t.Fatalf("a new cut: %v %+v", err, Load(env))
	}
	// Plugged in again, still switched off: this undo brings back both.
	sys.off = append(sys.off, dock)
	if err := Run(ctx, undo); err != nil || len(sys.off) != 0 || len(sys.ups) != 2 {
		t.Fatalf("undo with it back: %v off %v", err, sys.off)
	}
	if st := Load(env); st.Active || len(st.Missing) != 0 {
		t.Fatalf("record at the end: %+v", st)
	}
}

// With no recorded adapter plugged in nothing was reconnected, and it is not
// said. A computer on the network by another adapter can be cut off again.
func TestUndoWithEveryAdapterUnplugged(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := &fake{ups: []Adapter{{Index: 5, Name: "Dock", GUID: guidEth}}}
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	undo := opt
	undo.Undo = true
	ctx := context.Background()
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	sys.off = nil
	if err := Run(ctx, undo); err == nil || !strings.Contains(err.Error(), "not plugged in now: Dock") || !Load(env).Active || strings.Contains(out.String(), "back on the network") {
		t.Fatalf("undo: %v %+v %s", err, Load(env), out.String())
	}
	sys.ups = []Adapter{{Index: 12, Name: "Wi-Fi", GUID: guidWifi}}
	if err := Run(ctx, undo); err != nil || Load(env).Active || len(Load(env).Missing) != 1 || !strings.Contains(out.String(), "are switched on: Wi-Fi.") {
		t.Fatalf("undo with another adapter on: %v %+v %s", err, Load(env), out.String())
	}
	if err := Run(ctx, opt); err != nil || len(sys.ups) != 0 {
		t.Fatalf("a new cut: %v %v", err, sys.ups)
	}
}

// A disable that fails leaves a record that says what is so: active and
// naming the adapters when some went down, not active when none did.
func TestAFailedDisableLeavesATruthfulRecord(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	var out bytes.Buffer
	ctx := context.Background()

	// One of two went down.
	sys := twoAdapters()
	sys.refuse = map[string]bool{"Wi-Fi": true}
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	err := Run(ctx, opt)
	if err == nil || !strings.Contains(err.Error(), "Switched off: Ethernet. Still on: Wi-Fi.") {
		t.Fatalf("a half cut was not told as one: %v", err)
	}
	if strings.Contains(out.String(), "off the network") {
		t.Fatalf("a half cut was called a cut: %s", out.String())
	}
	st := Load(env)
	if !st.Active || !strings.Contains(strings.Join(st.Guids, ","), guidEth) {
		t.Fatalf("the adapter that went down is not recorded for the undo: %+v", st)
	}
	// The next press is not refused: it takes down what is still on.
	sys.refuse = nil
	if err := Run(ctx, opt); err != nil || len(sys.ups) != 0 {
		t.Fatalf("the press after a half cut: %v up %v", err, sys.ups)
	}
	// And the undo brings back both.
	undo := opt
	undo.Undo = true
	if err := Run(ctx, undo); err != nil || len(sys.off) != 0 || len(sys.ups) != 2 || Load(env).Active {
		t.Fatalf("the undo after a half cut: %v up %v off %v", err, sys.ups, sys.off)
	}

	// None went down: the record is not active, and an undo has nothing to do.
	sys = twoAdapters()
	sys.fail = true
	opt.Sys, undo.Sys = sys, sys
	if err := Run(ctx, opt); err == nil || Load(env).Active {
		t.Fatalf("a cut that took nothing down left the record active: %v %+v", err, Load(env))
	}
	if err := Run(ctx, undo); err == nil {
		t.Fatal("an undo with nothing cut should say that nothing is recorded")
	}

	// The system reports a problem although every adapter did go down: the
	// record stays active, so the undo works.
	sys = twoAdapters()
	opt.Sys, undo.Sys = &lateError{sys}, sys
	if err := Run(ctx, opt); err == nil || !strings.Contains(err.Error(), "every adapter is switched off now") || !Load(env).Active {
		t.Fatalf("a reported problem with everything down: %v %+v", err, Load(env))
	}
	if err := Run(ctx, undo); err != nil || Load(env).Active || len(sys.off) != 0 {
		t.Fatalf("the undo after it: %v", err)
	}
}

// lateError disables and then reports a problem all the same.
type lateError struct{ *fake }

func (l *lateError) Disable(ctx context.Context, as []Adapter) error {
	l.fake.Disable(ctx, as)
	return fmt.Errorf("timed out")
}

// A record written before identifiers were kept has index numbers and names
// only. The undo still works for it: by index when nothing changed, and by
// the adapter's name when a restart gave it another number.
func TestUndoOfARecordWithoutIdentifiers(t *testing.T) {
	old := `{"active":true,"at":"2026-12-01T12:00:00Z","adapters":[5,12],"names":["Ethernet","Wi-Fi"]}`
	for _, c := range []struct {
		what string
		off  []Adapter
		by   []string
	}{
		{"same numbers, adapters without identifiers",
			[]Adapter{{Index: 5, Name: "Ethernet"}, {Index: 12, Name: "Wi-Fi"}},
			[]string{"", "5,12"}},
		{"same numbers",
			[]Adapter{{Index: 5, Name: "Ethernet", GUID: guidEth}, {Index: 12, Name: "Wi-Fi", GUID: guidWifi}},
			[]string{guidEth + "," + guidWifi, ""}},
		{"other numbers after a restart",
			[]Adapter{{Index: 9, Name: "Ethernet", GUID: guidEth}, {Index: 3, Name: "Wi-Fi", GUID: guidWifi}},
			[]string{guidEth + "," + guidWifi, ""}},
		{"a renamed adapter is found by its index",
			[]Adapter{{Index: 5, Name: "Office", GUID: guidEth}, {Index: 3, Name: "Wi-Fi", GUID: guidWifi}},
			[]string{guidEth + "," + guidWifi, ""}},
	} {
		own := t.TempDir()
		back := KeepIn(own)
		if err := os.WriteFile(filepath.Join(own, FileName), []byte(old), 0o640); err != nil {
			t.Fatal(err)
		}
		sys := &fake{off: c.off}
		var out bytes.Buffer
		opt := Options{Env: t.TempDir(), Undo: true, Now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
		if err := Run(context.Background(), opt); err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
		if len(sys.off) != 0 || len(sys.ups) != 2 || Load("").Active {
			t.Errorf("%s: up %v off %v record %+v", c.what, sys.ups, sys.off, Load(""))
		}
		if strings.Join(sys.enableBy, "|") != strings.Join(c.by, "|") {
			t.Errorf("%s: chosen by %q, want %q", c.what, sys.enableBy, c.by)
		}
		back()
	}
}

// An older record's adapter that is on already, under another number, is not
// called unplugged; and one that is unplugged is not taken for the adapter
// that has its number now.
func TestUndoOfAnOldRecordWithOtherNumbers(t *testing.T) {
	old := `{"active":true,"at":"2026-12-01T12:00:00Z","adapters":[5],"names":["Ethernet"]}`
	for _, c := range []struct {
		what    string
		up      Adapter
		missing int
	}{
		{"on by hand", Adapter{Index: 7, Name: "Ethernet", GUID: guidEth}, 0},
		{"unplugged", Adapter{Index: 5, Name: "Wi-Fi", GUID: guidWifi}, 1},
	} {
		own := t.TempDir()
		back := KeepIn(own)
		if err := os.WriteFile(filepath.Join(own, FileName), []byte(old), 0o640); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err := Run(context.Background(), Options{Env: t.TempDir(), Undo: true, Now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC), Out: &out, Sys: &fake{ups: []Adapter{c.up}}})
		if st := Load(""); err != nil || st.Active || len(st.Missing) != c.missing || strings.Contains(out.String(), "Not plugged in now") != (c.missing > 0) {
			t.Errorf("%s: %v %+v %s", c.what, err, st, out.String())
		}
		back()
	}
}

// The record says cut off and an adapter it does not list is on: the stop is
// not refused, and the undo still brings back everything.
func TestACutWhileAnotherAdapterIsOn(t *testing.T) {
	env := t.TempDir()
	defer KeepIn(env)()
	sys := &fake{ups: []Adapter{{Index: 5, Name: "Dock", GUID: guidEth}}}
	var out bytes.Buffer
	opt := Options{Env: env, Now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Out: &out, Sys: sys}
	ctx := context.Background()
	if err := Run(ctx, opt); err != nil {
		t.Fatal(err)
	}
	sys.ups = []Adapter{{Index: 9, Name: "USB", GUID: guidBlue}}
	if err := Run(ctx, opt); err != nil || len(sys.ups) != 0 || len(Load(env).Adapters) != 2 {
		t.Fatalf("the stop with another adapter on: %v up %v %+v", err, sys.ups, Load(env))
	}
	opt.Undo = true
	if err := Run(ctx, opt); err != nil || len(sys.off) != 0 || len(sys.ups) != 2 {
		t.Fatalf("undo: %v off %v", err, sys.off)
	}
	// The same for one that was not plugged in at an undo.
	if err := save(env, State{Active: true, Adapters: []int{12}, Names: []string{"Wi-Fi"}, Guids: []string{guidWifi}, Missing: []Adapter{{Index: 5, Name: "Dock", GUID: guidEth}}}); err != nil {
		t.Fatal(err)
	}
	opt.Undo, sys.ups, sys.off = false, []Adapter{{Index: 5, Name: "Dock", GUID: guidEth}}, []Adapter{{Index: 12, Name: "Wi-Fi", GUID: guidWifi}}
	if err := Run(ctx, opt); err != nil || len(sys.ups) != 0 || len(Load(env).Missing) != 0 || len(Load(env).Adapters) != 2 {
		t.Fatalf("the stop with a missing one on: %v up %v %+v", err, sys.ups, Load(env))
	}
}

// Only a real identifier is handed to the system; anything else in a record
// is dropped and the index number is used.
func TestOnlyIdentifiersAreHandedOver(t *testing.T) {
	for in, want := range map[string]string{
		"{A896B83A-9C19-4722-9632-282748129721}":  guidEth,
		" a896b83a-9c19-4722-9632-282748129721 ":  guidEth,
		"":                                        "",
		"a896b83a-9c19-4722-9632-28274812972":     "",
		"a896b83a-9c19-4722-9632-28274812972g":    "",
		"a896b83a9c19-4722-9632-2827481297211":    "",
		"{a896b83a-9c19-4722-9632-282748129721":   "",
		"x'; Remove-Item C:\\ -Recurse; '-000000": "",
		"*": "",
	} {
		if got := cleanGUID(in); got != want {
			t.Errorf("cleanGUID(%q) = %q, want %q", in, got, want)
		}
	}
	guids, indexes := selection([]Adapter{
		{Index: 5, GUID: "{A896B83A-9C19-4722-9632-282748129721}"},
		{Index: 12, GUID: "$(calc)"},
		{Index: 0, GUID: "*"},
		{Index: -3},
	})
	if guids != guidEth || indexes != "12" {
		t.Errorf("selection: %q %q", guids, indexes)
	}
}
