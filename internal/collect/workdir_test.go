package collect

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// With administrator rights on Windows, osquery works where only
// administrators write, or not at all; never in the person's temporary folder.
func TestWorkDir(t *testing.T) {
	own := t.TempDir()
	problem := ""
	d0, e0, p0 := ownDir, ownEnsure, ownProblem
	defer func() { ownDir, ownEnsure, ownProblem = d0, e0, p0 }()
	ownDir = func() string { return own }
	ownEnsure = func(string) error { return nil }
	ownProblem = func(string) string { return problem }
	under := func(dir, base string) bool {
		rel, err := filepath.Rel(base, dir)
		return err == nil && !strings.HasPrefix(rel, "..")
	}

	dir, err := workDir("windows", true, "osq")
	if err != nil || !under(dir, filepath.Join(own, "work")) {
		t.Fatalf("elevated: %q %v", dir, err)
	}
	os.RemoveAll(dir)
	for _, c := range []struct {
		platform string
		elevated bool
	}{{"windows", false}, {"linux", true}, {"linux", false}} {
		dir, err := workDir(c.platform, c.elevated, "osq")
		if err != nil || under(dir, own) {
			t.Errorf("%s elevated=%v: %q %v", c.platform, c.elevated, dir, err)
		}
		os.RemoveAll(dir)
	}

	problem = "Users can write here"
	if dir, err := workDir("windows", true, "osq"); err == nil {
		os.RemoveAll(dir)
		t.Error("worked in a folder others can write")
	}
	problem = ""
	ownEnsure = func(string) error { return errors.New("no") }
	if dir, err := workDir("windows", true, "osq"); err == nil {
		os.RemoveAll(dir)
		t.Error("worked although the folder could not be made ready")
	}
	ownDir = func() string { return "" }
	if _, err := workDir("windows", true, "osq"); err == nil {
		t.Error("worked without knowing the folder")
	}
}
