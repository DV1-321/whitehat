package decide

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func TestDecisions(t *testing.T) {
	env := t.TempDir()
	if ds, err := Load(env); err != nil || len(ds) != 0 {
		t.Fatalf("an empty environment: %v %v", ds, err)
	}
	base := Decision{Key: "change/here/listeners", Host: "here", Severity: "high", Title: "1 new port", Evidence: []string{"7680/tcp"}}

	// Only the two answers are taken, and only for a finding.
	for _, bad := range []Decision{{Key: "k", Host: "h", Verdict: "fine"}, {Key: "k", Host: "h"}, {Verdict: "expected"}} {
		if _, err := Add(env, bad, now); err == nil {
			t.Errorf("%+v was stored", bad)
		}
	}

	// The note becomes one clipped line; the ID and time are whitehat's.
	first := base
	first.Verdict, first.Note, first.ID = "unexpected", "  what\nis   this ", "ffffffffffffffff"
	a, err := Add(env, first, now)
	if err != nil || a.Note != "what is this" || a.ID == "ffffffffffffffff" || len(a.ID) != 16 || !a.At.Equal(now) {
		t.Fatalf("add: %+v %v", a, err)
	}
	long := base
	long.Verdict, long.Note = "expected", strings.Repeat("é", 400)
	long.Opinions = []Opinion{{Model: "m", Verdict: "suspicious"}, {Model: "n", Verdict: "expected", Steps: []Step{{Lookup: "port", Arg: "7680", Result: "process=svchost.exe\n"}}}}
	b, err := Add(env, long, now.Add(time.Hour))
	if err != nil || len([]rune(b.Note)) != MaxNote {
		t.Fatalf("add: %v %d", err, len([]rune(b.Note)))
	}
	other := Decision{Key: "banner/here", Host: "here", Verdict: "expected"}
	if _, err := Add(env, other, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(env, Dir, file)); err != nil || (st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Errorf("the file: %v", err)
	}

	// A broken line is left out and the rest is read.
	f, _ := os.OpenFile(filepath.Join(env, Dir, file), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("{not json\n{\"id\":\"x\",\"verdict\":\"expected\"}\n")
	f.Close()
	ds, err := Load(env)
	if err != nil || len(ds) != 3 {
		t.Fatalf("load: %d %v", len(ds), err)
	}
	if l := Latest(ds, base.Key); l == nil || l.ID != b.ID || Latest(ds, "none") != nil {
		t.Errorf("latest: %+v", l)
	}

	if !SameEvidence([]string{"a", "b"}, []string{"b", "a"}) || SameEvidence([]string{"a"}, []string{"b"}) || SameEvidence([]string{"a", "a"}, []string{"a", "b"}) || !SameEvidence(nil, nil) {
		t.Error("SameEvidence")
	}

	// Export: only a decision with lookups makes an example, and the owner's
	// answer is what the example teaches.
	var buf bytes.Buffer
	n, err := Export(ds, PartAll, &buf)
	if err != nil || n != 1 {
		t.Fatalf("export: %d %v", n, err)
	}
	// Every example is in exactly one part, by its finding.
	var many []Example
	for i := 0; i < 200; i++ {
		many = append(many, Example{Key: fmt.Sprintf("kind/host/%d", i)})
	}
	tr, te := Pick(many, PartTrain), Pick(many, PartTest)
	if len(tr)+len(te) != 200 || len(te) < 20 || len(te) > 70 || len(Pick(many, PartAll)) != 200 || ValidPart("some") {
		t.Errorf("parts: %d train, %d test", len(tr), len(te))
	}
	var ex struct {
		Messages []struct{ Role, Content string }
	}
	if err := json.Unmarshal(buf.Bytes(), &ex); err != nil || len(ex.Messages) != 3 {
		t.Fatalf("example: %v %s", err, buf.String())
	}
	if !strings.Contains(ex.Messages[1].Content, "LOOKUP 1: port 7680") || !strings.Contains(ex.Messages[1].Content, "process=svchost.exe") ||
		!strings.Contains(ex.Messages[2].Content, `"verdict":"expected"`) {
		t.Errorf("example: %+v", ex.Messages)
	}

	// Forget takes one out and leaves the others.
	if ok, err := Forget(env, "../../x"); ok || err == nil {
		t.Error("a bad ID was taken")
	}
	if ok, err := Forget(env, "0000000000000000"); ok || err != nil {
		t.Errorf("forgot one that is not there: %v", err)
	}
	if ok, err := Forget(env, b.ID); !ok || err != nil {
		t.Fatalf("forget: %v", err)
	}
	ds, _ = Load(env)
	if len(ds) != 2 || Latest(ds, base.Key).ID != a.ID {
		t.Errorf("after forgetting: %+v", ds)
	}
}

// The page, a round and a command write the answers as separate programs.
// Taking one answer back while others are added must lose none of them.
func TestForgetLosesNoAnswerAddedMeanwhile(t *testing.T) {
	env := t.TempDir()
	first, err := Add(env, Decision{Key: "k/first", Host: "h", Verdict: "unexpected"}, now)
	if err != nil {
		t.Fatal(err)
	}
	// A dozen at once is far more than the page, a round and a command make,
	// and few enough to finish within the wait on a computer that is busy.
	const more = 12
	var wg sync.WaitGroup
	for i := 0; i < more; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := Add(env, Decision{Key: fmt.Sprintf("k/%d", i), Host: "h", Verdict: "unexpected"}, now); err != nil {
				t.Error(err)
			}
		}(i)
	}
	if was, err := Forget(env, first.ID); err != nil || !was {
		t.Fatalf("Forget: %v %v", was, err)
	}
	wg.Wait()
	ds, err := Load(env)
	if err != nil || len(ds) != more {
		t.Fatalf("%d answers left, want %d (%v)", len(ds), more, err)
	}
	if _, err := os.Stat(filepath.Join(env, Dir, turnFile)); !os.IsNotExist(err) {
		t.Errorf("the mark was left behind: %v", err)
	}
}
