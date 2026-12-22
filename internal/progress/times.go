package progress

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"whitehat/internal/safefile"
)

// TimesName is the file in the environment folder that keeps how long the
// steps of earlier fixes took. It only sets how fast the bar moves and what
// the page says about the time; nothing reads it to decide what to do.
const TimesName = "progress-times.json"

const (
	timesKept  = 5         // the last runs of one step that are remembered
	timesKeys  = 400       // steps remembered; beyond it the file starts anew
	timesBytes = 512 << 10 // a larger file is not one whitehat wrote
	timesLong  = 6 * time.Hour
)

// timeKey names the step, or the item of it, that is under way: the same
// finding on the same host takes about as long each time.
func timeKey(n Note) string {
	if n.Key == "" || n.Step < 0 || n.Step >= len(n.Steps) {
		return ""
	}
	if usual[n.Steps[n.Step]] == 0 {
		return "" // waiting for the person is not timed
	}
	return fmt.Sprintf("%s|%s|%d/%d", n.Key, n.Steps[n.Step], n.Part, n.Parts)
}

func loadTimes(env string) map[string][]int {
	m := map[string][]int{}
	f, err := os.Open(filepath.Join(env, TimesName))
	if err != nil {
		return m
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, timesBytes+1))
	if err != nil || len(b) > timesBytes || json.Unmarshal(b, &m) != nil || m == nil {
		return map[string][]int{}
	}
	return m
}

// expected is how long the current step or item took before: the middle one
// of the runs remembered, so that one slow run does not set the pace. Zero
// when it was never timed.
func expected(env string, n Note) time.Duration {
	k := timeKey(n)
	if k == "" {
		return 0
	}
	var ok []int
	for _, s := range loadTimes(env)[k] {
		if s > 0 && time.Duration(s)*time.Second <= timesLong {
			ok = append(ok, s)
		}
	}
	if len(ok) == 0 {
		return 0
	}
	slices.Sort(ok)
	return time.Duration(ok[len(ok)/2]) * time.Second
}

// took notes how long the step or item that is ending ran.
func (t *Tracker) took() {
	k := timeKey(t.n)
	if k == "" || t.n.Since.IsZero() || !t.n.Ended.IsZero() {
		return
	}
	d := t.now().Sub(t.n.Since)
	if d < time.Second || d > timesLong {
		return
	}
	m := loadTimes(t.env)
	if _, known := m[k]; !known && len(m) >= timesKeys {
		m = map[string][]int{}
	}
	got := append(m[k], int(d.Seconds()))
	if len(got) > timesKept {
		got = got[len(got)-timesKept:]
	}
	m[k] = got
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return
	}
	// The bar works without this file, so a failed write is not said.
	_ = safefile.Write(filepath.Join(t.env, TimesName), b, 0o640)
}
