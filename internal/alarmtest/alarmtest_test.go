package alarmtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

// The bytes are the standard antivirus test file. Only its hash is written
// here: a test that held the file, or left it on disk, would be caught by the
// antivirus of whoever runs the tests.
func TestTestFile(t *testing.T) {
	sum := sha256.Sum256(testFile())
	if hex.EncodeToString(sum[:]) != "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" {
		t.Fatal("not the standard test file")
	}
	src, err := os.ReadFile("alarmtest.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), string(testFile()[20:40])) {
		t.Fatal("the source holds the test file as text")
	}
}

type fakeSys struct {
	added, removed []string
	addErr         error
	removeErr      error
	av             bool
}

func (f *fakeSys) AddAccount(_ context.Context, n string) error {
	f.added = append(f.added, n)
	return f.addErr
}
func (f *fakeSys) RemoveAccount(_ context.Context, n string) error {
	f.removed = append(f.removed, n)
	return f.removeErr
}
func (f *fakeSys) Antivirus() (bool, string) { return f.av, "not here" }

// harmless keeps the tests from ever writing the real test file.
func harmless(t *testing.T) {
	old := fileContent
	fileContent = func() []byte { return []byte("whitehat test of the test") }
	t.Cleanup(func() { fileContent = old })
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time             { return c.now }
func (c *clock) Sleep(d time.Duration)      { c.now = c.now.Add(d) }
func (c *clock) after(d time.Duration) bool { return c.now.Sub(t0) >= d }

func TestRunAllPass(t *testing.T) {
	harmless(t)
	dir := t.TempDir()
	c := &clock{now: t0}
	sys := &fakeSys{av: true}
	var sent string
	opt := Options{
		Dir: dir, Sys: sys, Now: c.Now,
		Watching: func() bool { return true },
		Phone:    func(_ context.Context, code string) error { sent = code; return nil },
		Delivered: func(_ context.Context, code string, since time.Time) (bool, error) {
			return code == sent && since.Before(c.now), nil
		},
	}
	// The "antivirus" takes the file after 6 seconds, and the "watch" sees
	// the account after 30.
	opt.Sleep = func(d time.Duration) {
		c.Sleep(d)
		if c.after(6 * time.Second) {
			matches, _ := filepath.Glob(filepath.Join(dir, folderName, "*.txt"))
			for _, m := range matches {
				os.Remove(m)
			}
		}
		if a := Running(dir, c.now); a != "" && len(sys.added) > 0 && c.now.Sub(t0) > 30*time.Second+fileWait {
			if err := Saw(dir, a, c.now); err != nil {
				t.Error(err)
			}
		}
	}
	rec, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{Antivirus, Watch, Phone} {
		if p, ok := rec.Part(name); !ok || p.Result != Passed {
			t.Errorf("%s: %+v", name, p)
		}
	}
	if !ValidAccount(rec.Account) || len(sys.added) != 1 || sys.added[0] != rec.Account || len(sys.removed) != 1 || len(rec.Left) != 0 {
		t.Errorf("account: %+v added %v removed %v", rec, sys.added, sys.removed)
	}
	if len(sent) != 12 || len(rec.Dropped) != 1 {
		t.Errorf("code %q dropped %v", sent, rec.Dropped)
	}
	// The notes for the watch are gone, and the record is kept.
	if Running(dir, c.now) != "" {
		t.Error("the note of the test's account outlived the test")
	}
	if last, ok := Last(dir); !ok || last.Account != rec.Account {
		t.Errorf("record: %+v", last)
	}
	if Due(dir, c.now.Add(6*24*time.Hour)) || !Due(dir, rec.At.Add(Every-time.Hour)) {
		t.Error("due")
	}
}

func TestRunFailures(t *testing.T) {
	harmless(t)
	dir := t.TempDir()
	c := &clock{now: t0}
	sys := &fakeSys{av: true, removeErr: errors.New("busy")}
	opt := Options{
		Dir: dir, Sys: sys, Now: c.Now, Sleep: c.Sleep,
		Watching:  func() bool { return true },
		Phone:     func(context.Context, string) error { return nil },
		Delivered: func(context.Context, string, time.Time) (bool, error) { return false, nil },
	}
	rec, err := Run(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{Antivirus: Failed, Watch: Failed, Phone: Failed}
	for n, w := range want {
		if p, _ := rec.Part(n); p.Result != w {
			t.Errorf("%s: %+v", n, p)
		}
	}
	// The file that was not taken is removed by the test itself.
	if m, _ := filepath.Glob(filepath.Join(dir, folderName, "*")); len(m) != 0 {
		t.Errorf("left: %v", m)
	}
	// The account that could not be removed is noted and tried next time.
	if len(rec.Left) != 1 || len(rec.Problems) != 1 {
		t.Fatalf("left: %+v", rec)
	}
	// A failed test runs again the next day, not a week later.
	if Due(dir, rec.At.Add(12*time.Hour)) || !Due(dir, rec.At.Add(Again-time.Hour)) {
		t.Error("a failed test is not tried again the next day")
	}
	sys.removeErr = nil
	sys.removed = nil
	c.now = c.now.Add(Every)
	opt.Watching = func() bool { return false }
	opt.Phone = nil
	rec2, _ := Run(context.Background(), opt)
	if len(sys.removed) == 0 || sys.removed[0] != rec.Account || len(rec2.Left) != 0 {
		t.Errorf("the account left behind was not removed: %v %+v", sys.removed, rec2)
	}
	if p, _ := rec2.Part(Watch); p.Result != Failed || !strings.Contains(p.Why, "not running") {
		t.Errorf("watch not running: %+v", p)
	}
	if len(rec2.Dropped) != 2 {
		t.Errorf("the times of the earlier test file were not kept: %v", rec2.Dropped)
	}
	if p, _ := rec2.Part(Phone); p.Result != Untried {
		t.Errorf("no phone: %+v", p)
	}
	if len(sys.added) != 1 {
		t.Error("an account was added while the watch was not running")
	}
}

func TestRunUntriedAndUnchecked(t *testing.T) {
	harmless(t)
	dir := t.TempDir()
	c := &clock{now: t0}
	notCheckable := errors.New("not ntfy")
	sys := &fakeSys{av: false, addErr: errors.New("no rights")}
	rec, _ := Run(context.Background(), Options{
		Dir: dir, Sys: sys, Now: c.Now, Sleep: c.Sleep,
		Watching:     func() bool { return true },
		Phone:        func(context.Context, string) error { return nil },
		Delivered:    func(context.Context, string, time.Time) (bool, error) { return false, notCheckable },
		NotCheckable: notCheckable,
	})
	if p, _ := rec.Part(Antivirus); p.Result != Untried || p.Why != "not here" || len(rec.Dropped) != 0 {
		t.Errorf("antivirus: %+v", p)
	}
	if p, _ := rec.Part(Watch); p.Result != Untried || !strings.Contains(p.Why, "no rights") {
		t.Errorf("watch: %+v", p)
	}
	if p, _ := rec.Part(Phone); p.Result != Unchecked {
		t.Errorf("phone: %+v", p)
	}
}

// The note for the live watch counts only for a test's own name, within its
// time, and Saw writes only for that account.
func TestRunningAndSaw(t *testing.T) {
	dir := t.TempDir()
	put := func(m marker) {
		if err := writeJSON(filepath.Join(dir, markerName), m); err != nil {
			t.Fatal(err)
		}
	}
	put(marker{Account: "wh-test-abc123", Until: t0.Add(10 * time.Minute)})
	if Running(dir, t0) != "wh-test-abc123" || Running(dir, t0.Add(11*time.Minute)) != "" {
		t.Error("time")
	}
	if Saw(dir, "wh-test-ffffff", t0) == nil || Saw(dir, "wh-test-abc123", t0) != nil || !sawAccount(dir, "wh-test-abc123", t0) {
		t.Error("saw")
	}
	for _, m := range []marker{
		{Account: "Administrator", Until: t0.Add(time.Minute)},
		{Account: "wh-test-ABC123", Until: t0.Add(time.Minute)},
		{Account: "wh-test-abc123", Until: t0.Add(24 * time.Hour)}, // longer than any test
	} {
		put(m)
		if a := Running(dir, t0); a != "" {
			t.Errorf("%+v counted", m)
		}
	}
}

func TestRows(t *testing.T) {
	dir := t.TempDir()
	rec := Record{At: t0, Account: "wh-test-abc123", Parts: []Part{{Antivirus, Passed, "ok"}, {Watch, Failed, "not\x1b[2J running"}, {Phone, Untried, "off"}},
		Dropped: []time.Time{t0}, Left: []string{"wh-test-abc123", "root"}}
	if err := writeJSON(filepath.Join(dir, recordName), rec); err != nil {
		t.Fatal(err)
	}
	rows := Rows(dir)
	back, ok := FromRows(append(rows, map[string]string{"kind": "part", "at": t0.Format(time.RFC3339), "name": "other", "result": Passed}))
	if !ok || len(back.Parts) != 3 || len(back.Dropped) != 1 || len(back.Left) != 1 || !back.At.Equal(t0) {
		t.Fatalf("back: %+v", back)
	}
	if p, _ := back.Part(Watch); strings.ContainsRune(p.Why, 0x1b) {
		t.Error("control characters")
	}
	if _, ok := FromRows(nil); ok {
		t.Error("nothing read as a record")
	}
}
