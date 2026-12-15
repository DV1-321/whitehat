package progress

import (
	"os"
	"path/filepath"
	"testing"
)

// The page looks up the current step by its number, so a note whose number
// points outside its steps is no note.
func TestLoadRefusesAStepOutsideTheSteps(t *testing.T) {
	env := t.TempDir()
	for _, step := range []string{"9", "-1"} {
		os.WriteFile(filepath.Join(env, Name), []byte(`{"title":"x","steps":["Fix"],"step":`+step+`,"started":"2026-01-02T03:04:05Z","updated":"2026-01-02T03:04:05Z"}`), 0o600)
		if _, ok := Load(env); ok {
			t.Errorf("step %s was accepted", step)
		}
	}
}
