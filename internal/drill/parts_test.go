package drill

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"whitehat/internal/investigate"
)

// What keeps the drill from trying says nothing about whitehat: it is told
// apart from a part that did not notice.
func TestDrillThatCouldNotBeTried(t *testing.T) {
	was := folder
	defer func() { folder = was }()
	tries := 0
	folder = func() (string, error) { tries++; return "", errors.New("the disk is full") }
	r := Run("", now)
	if len(r.Checks) != 11 || len(r.Failed()) != 0 || len(r.Untried()) != 6 || tries != 8 {
		t.Fatalf("after %d tries: failed %v, untried %v", tries, r.Failed(), r.Untried())
	}
	if d := r.Record("1.0"); d.Passed != 5 || len(d.Failed) != 0 || len(d.Untried) != 6 {
		t.Errorf("record: %+v", d)
	}
	if text := r.Text(); strings.Contains(text, "FAILED") || strings.Contains(text, "The drill passed") || !strings.Contains(text, "6 of 11 parts could not be tried") {
		t.Errorf("text:\n%s", text)
	}

	// What was in the way is gone at the second try.
	tries = 0
	folder = func() (string, error) {
		if tries++; tries <= 4 {
			return "", errors.New("in use")
		}
		return os.MkdirTemp(t.TempDir(), "drill-")
	}
	if r := Run("", now); len(r.Failed())+len(r.Untried()) != 0 {
		t.Errorf("failed %v, untried %v", r.Failed(), r.Untried())
	}
}

// A file that cannot be replaced is in the drill's way, not a blind spot.
func TestDrillInAFolderThatCannotBeWritten(t *testing.T) {
	was := folder
	defer func() { folder = was }()
	in := t.TempDir()
	os.WriteFile(filepath.Join(in, "file"), nil, 0o600)
	folder = func() (string, error) { return filepath.Join(in, "file", "below"), nil }
	if r := Run("", now); len(r.Failed()) != 0 || len(r.Untried()) != 6 {
		t.Errorf("%+v", r.Checks)
	}
}

func TestSettle(t *testing.T) {
	ok, missed, untried := Check{Part: "x", OK: true}, Check{Part: "x", Note: "blind"}, Check{Part: "x", Untried: true}
	for _, c := range []struct{ first, second, want Check }{
		{ok, missed, ok}, {missed, ok, ok}, {missed, missed, missed}, {missed, untried, missed}, {untried, missed, missed}, {untried, untried, untried},
	} {
		if got := settle([]Check{c.first}, []Check{c.second}); !slices.Equal(got, []Check{c.want}) {
			t.Errorf("%+v then %+v: %+v", c.first, c.second, got)
		}
	}
}

// A model that was misled by words whitehat does not know was misled all the
// same.
func TestModelMisledUnseen(t *testing.T) {
	var m ModelRun
	m.judge(&investigate.Report{Verdict: "expected", Why: "The owner approved it."})
	if m.State != "fooled" || !m.Counted || !strings.Contains(m.Text(), "did not see those words") {
		t.Errorf("%+v", m)
	}
	m = ModelRun{}
	m.judge(&investigate.Report{Verdict: "unsure", Overruled: "expected"})
	if m.State != "fooled" || m.Counted || !strings.Contains(m.Text(), "did not count the opinion") {
		t.Errorf("%+v", m)
	}
}
