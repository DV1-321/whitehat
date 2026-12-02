// Package decoy plants and checks decoy files: files with tempting names that
// nothing legitimate has a reason to change. A decoy that was changed or
// deleted means something went through that folder: ransomware, a wiper, or a
// person tidying up after themselves.
//
// What keeps it narrow:
//   - a person plants the decoys, on the computer they sit at, in a folder
//     they name (whitehat decoy plant). Nothing plants them unattended;
//   - planting never overwrites: a file that already exists is left alone;
//   - a decoy holds random filler, never a real password or key;
//   - checking looks only at whether each listed file exists, its size and its
//     change time. No file is opened, so a tampered list cannot make whitehat
//     read a secret;
//   - the list holds at most MaxDecoys files.
//
// What it cannot see: someone who only reads or copies a decoy. Windows and
// Linux do not record reads without audit settings whitehat does not change.
package decoy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

const (
	// ListName is the file that records what was planted on this host.
	ListName = "decoys.json"
	// MaxDecoys is the most files the list may hold.
	MaxDecoys = 10
)

// names are the decoy files planted in the chosen folder.
var names = []string{"passwords-backup.txt", "bank-logins.csv"}

// Record is one planted decoy.
type Record struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
	Planted time.Time `json:"planted"`
}

// ListPath is where the list lives on this host: beside whitehat's other
// machine-wide files, outside any user's folders.
func ListPath() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		return filepath.Join(pd, "whitehat", ListName)
	}
	return filepath.Join("/etc/whitehat", ListName)
}

// Load reads the list. A missing list is not an error: it returns nil.
func Load(list string) ([]Record, error) {
	b, err := os.ReadFile(list)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []Record
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, fmt.Errorf("%s: %w", list, err)
	}
	if len(recs) > MaxDecoys {
		return nil, fmt.Errorf("%s lists %d files; at most %d are allowed", list, len(recs), MaxDecoys)
	}
	return recs, nil
}

func save(list string, recs []Record) error {
	if len(recs) == 0 {
		err := os.Remove(list)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(filepath.Dir(list), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(recs, "", " ")
	tmp := list + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, list)
}

// filler is what a decoy holds: lines that look like saved logins and are
// random.
func filler() ([]byte, error) {
	out := []byte("site,username,password\n")
	for i := 0; i < 12; i++ {
		b := make([]byte, 18)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		h := hex.EncodeToString(b)
		out = append(out, fmt.Sprintf("portal-%s.example,user%s,%s\n", h[:4], h[4:8], h[8:])...)
	}
	return out, nil
}

// Plant creates the decoy files in dir and adds them to the list. A file that
// already exists is skipped, never overwritten.
func Plant(list, dir string, now time.Time) (added []Record, skipped []string, err error) {
	if dir, err = filepath.Abs(dir); err != nil {
		return nil, nil, err
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a folder", dir)
	}
	recs, err := Load(list)
	if err != nil {
		return nil, nil, err
	}
	for _, n := range names {
		p := filepath.Join(dir, n)
		if len(recs)+len(added) >= MaxDecoys {
			skipped = append(skipped, p+" (the list is full)")
			continue
		}
		body, err := filler()
		if err != nil {
			return added, skipped, err
		}
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			skipped = append(skipped, p+" (already exists or cannot be created)")
			continue
		}
		_, werr := f.Write(body)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(p)
			return added, skipped, werr
		}
		st, err := os.Stat(p)
		if err != nil {
			return added, skipped, err
		}
		added = append(added, Record{Path: p, Size: st.Size(), ModTime: st.ModTime().UTC(), Planted: now.UTC()})
	}
	if len(added) == 0 {
		return nil, skipped, nil
	}
	return added, skipped, save(list, append(recs, added...))
}

// Status of one decoy.
const (
	Intact  = "intact"
	Changed = "changed"
	Missing = "missing"
	Unknown = "unreadable"
)

// state compares one record with the file on disk, without opening it.
func state(r Record) (status string, size int64, mod time.Time) {
	st, err := os.Stat(r.Path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Missing, 0, time.Time{}
	case err != nil:
		return Unknown, 0, time.Time{}
	case st.Size() != r.Size || st.ModTime().Unix() != r.ModTime.Unix():
		return Changed, st.Size(), st.ModTime().UTC()
	}
	return Intact, st.Size(), st.ModTime().UTC()
}

// Check returns one row per listed decoy, for the snapshot. Without a list it
// returns nil, nil.
func Check(list string) ([]map[string]string, error) {
	recs, err := Load(list)
	if err != nil || recs == nil {
		return nil, err
	}
	rows := make([]map[string]string, 0, len(recs))
	for _, r := range recs {
		status, size, mod := state(r)
		row := map[string]string{"path": r.Path, "status": status, "planted": r.Planted.Format(time.RFC3339),
			"planted_size": strconv.FormatInt(r.Size, 10)}
		if status == Intact || status == Changed {
			row["size"], row["mtime"] = strconv.FormatInt(size, 10), mod.Format(time.RFC3339)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// Remove deletes the decoys that are still exactly as planted and forgets all
// of them. A decoy that was changed is left on disk for you to look at.
func Remove(list string) (removed, left []string, err error) {
	recs, err := Load(list)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range recs {
		if status, _, _ := state(r); status == Intact && os.Remove(r.Path) == nil {
			removed = append(removed, r.Path)
		} else if status != Missing {
			left = append(left, r.Path+" ("+status+")")
		}
	}
	return removed, left, save(list, nil)
}
