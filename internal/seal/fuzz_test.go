package seal

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A seal that was not made with a key never vouches for a charter: whatever
// is written into the file, it is the true one or a broken one.
func FuzzSeal(f *testing.F) {
	PinDir = f.TempDir()
	env := f.TempDir()
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte("the charter\n"), 0o640); err != nil {
		f.Fatal(err)
	}
	if err := Trial(env, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		f.Fatal(err)
	}
	p := filepath.Join(env, agentDir, File)
	good, err := os.ReadFile(p)
	if err != nil {
		f.Fatal(err)
	}
	made, _ := load(env)
	f.Add(good)
	f.Add(bytes.Replace(good, []byte(`"notify": false`), []byte(`"notify": true`), 1))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(p, b, 0o640); err != nil {
			t.Skip()
		}
		st := Check(env)
		if !st.Sealed {
			t.Fatal("a folder with a seal file counts as never sealed")
		}
		if !st.Intact() {
			return
		}
		// The same seal may be written in another way; it must say the same.
		// Each run of the test has its own key, so a seal of another run that
		// was kept as an input is a seal too, of somebody else's.
		s, err := load(env)
		if err != nil || s.Charter != made.Charter || !s.verify() {
			t.Fatalf("taken: %s", b)
		}
	})
}
