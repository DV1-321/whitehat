package seal

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"whitehat/internal/safefile"
)

// An earlier seal put back.
//
// Each seal the owner made stays a valid seal: it carries their signature.
// Somebody who kept an earlier CHARTER.md with its seal and its copy could put
// the three back, and whitehat would take a charter the owner has since
// narrowed for the owner's word. So the newest seal whitehat has seen is
// written down where only administrators write ("the mark"), and a seal made
// before it counts as broken, with no copy to keep to.
//
// The mark is raised by a run with administrator rights: when it makes a seal,
// and whenever it reads a charter (the hourly task does). A seal made without
// those rights is therefore protected from the next such run on, not before.
// Only a seal made with the pinned key raises the mark, so a seal by somebody
// else cannot push it into the future.

// MarkName is the file of the marks, in MarkDir.
const MarkName = "seal-latest.json"

// The command sets these. MarkDir nil: no mark is read or written.
var (
	MarkDir     func() string
	MarkEnsure  func(dir string) error
	MarkProblem func(path string) string // why a file is not safe from a person without administrator rights
	Elevated    func() bool
)

type mark struct {
	Made    time.Time `json:"made"`
	Key     string    `json:"key"` // the short name of the key that made it
	Charter string    `json:"charter"`
}

func markPath() string {
	if MarkDir == nil || MarkDir() == "" {
		return ""
	}
	return filepath.Join(MarkDir(), MarkName)
}

// marks reads the marks, and nothing when the file could have been written by
// somebody who is not an administrator.
func marks() map[string]mark {
	out := map[string]mark{}
	p := markPath()
	if p == "" || MarkProblem == nil || MarkProblem(p) != "" {
		return out
	}
	if st, err := os.Stat(p); err != nil || st.Size() > maxFile {
		return out
	}
	if b, err := os.ReadFile(p); err == nil {
		json.Unmarshal(b, &out)
	}
	return out
}

// stale reports a seal that was made before the newest one this folder was
// seen with, by the same key.
func (s *Seal) stale(env string) bool {
	m, ok := marks()[envKey(env)]
	if !ok {
		return false
	}
	pub, _ := hex.DecodeString(s.Key)
	return m.Key == keyID(pub) && s.Made.Before(m.Made)
}

// Note raises the mark to the folder's seal when that is newer. It does
// nothing without administrator rights, or for a seal that does not verify or
// was not made with the pinned key.
func Note(env string) {
	p := markPath()
	if p == "" || Elevated == nil || !Elevated() || MarkEnsure == nil {
		return
	}
	s, err := load(env)
	if err != nil || !s.verify() {
		return
	}
	pub, _ := hex.DecodeString(s.Key)
	id := keyID(pub)
	if pin, pinned := readPins()[envKey(env)]; !pinned || pin != id {
		return
	}
	if MarkEnsure(filepath.Dir(p)) != nil {
		return
	}
	all := marks()
	if m, ok := all[envKey(env)]; ok && m.Key == id && !s.Made.After(m.Made) {
		return
	}
	all[envKey(env)] = mark{Made: s.Made, Key: id, Charter: s.Charter}
	b, _ := json.MarshalIndent(all, "", " ")
	safefile.Write(p, append(b, '\n'), 0o644)
}
