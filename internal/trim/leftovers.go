package trim

import (
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// leftoverRe is the passing name whitehat writes a file under before it is
// renamed into place (internal/safefile): a dot, the file's name, a run of
// digits or hex letters, ".tmp".
var leftoverRe = regexp.MustCompile(`^\..+\.[0-9a-f]{6,}\.tmp$`)

// leftoverAge is how old such a file must be before it counts as left
// behind: no write of whitehat's takes anywhere near that long.
const leftoverAge = 24 * time.Hour

// leftovers lists, relative to env, the passing files a write cut short left
// in the environment folder and the folders whitehat writes into. Only
// regular files directly in those folders, and only old ones.
func leftovers(env string, now time.Time) []string {
	var out []string
	for _, dir := range []string{"", "reports", "inventory", "investigations", "briefings"} {
		entries, err := os.ReadDir(filepath.Join(env, dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || !leftoverRe.MatchString(e.Name()) {
				continue
			}
			fi, err := e.Info()
			if err != nil || now.Sub(fi.ModTime()) < leftoverAge {
				continue
			}
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}
