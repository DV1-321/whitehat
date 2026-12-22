package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestLockStandsAsideForARunningRound(t *testing.T) {
	env, now := t.TempDir(), time.Now()
	release, ok := Lock(env, now)
	if !ok {
		t.Fatal("the first round did not get the mark")
	}
	if _, ok := Lock(env, now); ok {
		t.Fatal("a second round got the mark while the first one, this process, runs")
	}
	release()
	if release, ok = Lock(env, now); !ok {
		t.Fatal("no mark after the first round let go")
	}
	release()
}

// A round that was stopped half-way leaves its mark. The next one goes on at
// once when the process the mark names is gone.
func TestLockTakesOverFromAStoppedRound(t *testing.T) {
	env, now := t.TempDir(), time.Now()
	p := filepath.Join(env, Dir, lockFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	write := func(text string) {
		t.Helper()
		os.Remove(p)
		if err := os.WriteFile(p, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	old := alive
	defer func() { alive = old }()
	asked := 0
	alive = func(pid int) bool { asked = pid; return false }

	write(now.UTC().Format(time.RFC3339) + "\n4242\n")
	release, ok := Lock(env, now)
	if !ok || asked != 4242 {
		t.Fatalf("mark of a stopped round: ok=%v, asked about process %d", ok, asked)
	}
	release()

	// An older whitehat's mark names no process: it holds for its two hours.
	write(now.UTC().Format(time.RFC3339) + "\n")
	if _, ok := Lock(env, now); ok {
		t.Fatal("a fresh mark without a process number was taken over")
	}
	if release, ok = Lock(env, now.Add(lockStale+time.Minute)); !ok {
		t.Fatal("a mark older than two hours was not taken over")
	}
	release()

	// And a mark whose process runs holds.
	alive = func(int) bool { return true }
	write(now.UTC().Format(time.RFC3339) + "\n" + strconv.Itoa(os.Getpid()) + "\n")
	if _, ok := Lock(env, now); ok {
		t.Fatal("the mark of a running round was taken over")
	}
}

func TestProcessAlive(t *testing.T) {
	if !processAlive(os.Getpid()) {
		t.Error("this process is said not to run")
	}
}
