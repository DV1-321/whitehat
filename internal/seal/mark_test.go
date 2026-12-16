package seal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// keepMarks has the marks kept in a folder of the test's, as a run with
// administrator rights would keep them.
func keepMarks(t *testing.T) (elevated *bool) {
	t.Helper()
	dir, on := t.TempDir(), true
	MarkDir = func() string { return dir }
	MarkEnsure = func(string) error { return nil }
	MarkProblem = func(string) string { return "" }
	Elevated = func() bool { return on }
	t.Cleanup(func() { MarkDir, MarkEnsure, MarkProblem, Elevated = nil, nil, nil, nil })
	return &on
}

// An earlier charter put back with its own seal and copy is a broken seal,
// and there is then no copy whitehat keeps to.
func TestEarlierSealPutBack(t *testing.T) {
	env := setup(t)
	elevated := keepMarks(t)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	files := []string{"CHARTER.md", filepath.Join(agentDir, File), filepath.Join(agentDir, CopyName)}
	keep := func() (out [][]byte) {
		for _, f := range files {
			b, err := os.ReadFile(filepath.Join(env, f))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b)
		}
		return out
	}
	put := func(bs [][]byte) {
		for i, f := range files {
			if err := os.WriteFile(filepath.Join(env, f), bs[i], 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	// The owner seals a wide charter, then narrows it and seals again.
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | safe |\n"), 0o600)
	if st, err := Make(env, pass, true, now); err != nil || !st.Intact() {
		t.Fatalf("first seal: %+v %v", st, err)
	}
	wide := keep()
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | approve |\n"), 0o600)
	if st, err := Make(env, pass, true, now.Add(time.Hour)); err != nil || !st.Intact() {
		t.Fatalf("second seal: %+v %v", st, err)
	}
	narrow := keep()

	put(wide)
	st := Check(env)
	if !st.Tripped() || !strings.Contains(st.Why(), "earlier") {
		t.Fatalf("the earlier seal was taken for the owner's word: %+v", st)
	}
	if _, ok := SealedCharter(env); ok {
		t.Error("the earlier charter is what whitehat would keep to")
	}
	// Reading it, with whatever rights, does not move the mark back.
	Note(env)
	put(narrow)
	if st := Check(env); !st.Intact() {
		t.Fatalf("the newest seal: %+v", st)
	}
	if _, ok := SealedCharter(env); !ok {
		t.Error("the newest seal has no copy")
	}

	// A mark somebody without administrator rights could have written is not
	// believed: it could also name a time no seal of the owner's reaches.
	MarkProblem = func(string) string { return "Users can write here" }
	put(wide)
	if st := Check(env); !st.Intact() {
		t.Errorf("an unsafe mark was believed: %+v", st)
	}
	MarkProblem = func(string) string { return "" }

	// Without administrator rights a new seal is made and holds, and the mark
	// stays; the next run with those rights raises it.
	put(narrow)
	*elevated = false
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("| auto_actions | off |\n"), 0o600)
	if st, err := Make(env, pass, true, now.Add(2*time.Hour)); err != nil || !st.Intact() {
		t.Fatalf("third seal: %+v %v", st, err)
	}
	if m := marks()[envKey(env)]; !m.Made.Equal(now.Add(time.Hour)) {
		t.Errorf("a run without administrator rights moved the mark to %v", m.Made)
	}
	*elevated = true
	Note(env)
	put(narrow)
	if st := Check(env); !st.Tripped() {
		t.Error("the second seal put back after the third was not noticed")
	}

	// A seal whose key is not the pinned one does not raise the mark.
	loose := setup(t) // a new pin folder
	if _, err := Make(loose, pass, true, now); err != nil {
		t.Fatal(err)
	}
	if _, ok := marks()[envKey(loose)]; !ok {
		t.Fatal("a pinned seal made with administrator rights left no mark")
	}
	bare := setup(t)
	os.MkdirAll(filepath.Join(bare, agentDir), 0o750)
	b, _ := os.ReadFile(filepath.Join(loose, agentDir, File))
	os.WriteFile(filepath.Join(bare, agentDir, File), b, 0o600)
	Note(bare)
	if _, ok := marks()[envKey(bare)]; ok {
		t.Error("a seal nobody pinned raised a mark")
	}
}
