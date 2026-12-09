package health

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
)

// A round that has a task and does not run is said, whatever the task list
// says about its last result.
func TestSilent(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 9, 16, 0, 0, 0, time.UTC)
	round := []Task{task(RoundTask, installed, "agent", 0)}
	if got := Silent(env, nil, now); got != nil {
		t.Errorf("with no task for the round: %v", got)
	}
	if got := Silent(env, round, now); len(got) != 1 || !strings.Contains(got[0], "no round is recorded") {
		t.Errorf("with a task and no round: %v", got)
	}
	write := func(at time.Time) {
		t.Helper()
		b, _ := json.Marshal(agent.Round{At: at})
		os.MkdirAll(filepath.Join(env, agent.Dir), 0o750)
		if err := os.WriteFile(filepath.Join(env, agent.Dir, "last-round.json"), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(now.Add(-2 * time.Hour))
	if got := Silent(env, round, now); got != nil {
		t.Errorf("a round two hours ago: %v", got)
	}
	write(now.Add(-48 * time.Hour))
	if got := Silent(env, round, now); len(got) != 1 || !strings.Contains(got[0], "2026-12-07 16:00 UTC") {
		t.Errorf("a round two days ago: %v", got)
	}
	off := round[0]
	off.State = "Disabled"
	if got := Silent(env, []Task{off}, now); got != nil {
		t.Errorf("a disabled task is said as disabled, not as silent: %v", got)
	}
}
