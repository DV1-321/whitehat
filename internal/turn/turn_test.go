package turn

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Many writers at the same moment, each reading the number and writing it one
// higher: none is lost, and no mark stays.
func TestTake(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	mark, file := filepath.Join(dir, "x.lock"), filepath.Join(dir, "x")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := Take(mark, "the number", func() error {
				b, _ := os.ReadFile(file)
				n, _ := strconv.Atoi(string(b))
				time.Sleep(time.Millisecond)
				return os.WriteFile(file, []byte(strconv.Itoa(n+1)), 0o600)
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if b, _ := os.ReadFile(file); string(b) != "20" {
		t.Errorf("after 20 writers: %q", b)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Error("the mark is still there")
	}
}

// A mark left by a program that was stopped does not hold the others up, and
// what the writer says went wrong comes back.
func TestTakeLeftOver(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "x.lock")
	if err := os.WriteFile(mark, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(mark, old, old); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := Take(mark, "the note", func() error { return errors.New("the disk is full") }); err == nil || !strings.Contains(err.Error(), "the disk is full") {
		t.Errorf("err = %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("waited %s for a mark that was left over", d)
	}
}
