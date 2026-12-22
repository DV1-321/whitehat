// Package snapshot defines the inventory file the collector writes on each host
// and the assessor reads. A snapshot is evidence: it is hashed when read and
// every finding that relies on it names the table it came from.
package snapshot

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"whitehat/internal/safefile"
)

// Schema identifies the snapshot format version.
const Schema = "whitehat.snapshot/v1"

// Snapshot is one host's inventory at one moment.
type Snapshot struct {
	Schema      string           `json:"schema"`
	Host        string           `json:"host"`
	CollectedAt time.Time        `json:"collected_at"`
	Platform    string           `json:"platform"` // windows, linux, darwin
	Collector   Collector        `json:"collector"`
	Osquery     Osquery          `json:"osquery"`
	Tables      map[string]Table `json:"tables"`
	Warnings    []string         `json:"warnings,omitempty"`

	// Set when loaded; not part of the file.
	File   string `json:"-"`
	SHA256 string `json:"-"`
}

// Collector describes the program that wrote the snapshot.
type Collector struct {
	Version string `json:"version"`
	GOOS    string `json:"goos"`
	GOARCH  string `json:"goarch"`
	User    string `json:"user,omitempty"`
}

// Osquery describes the osquery binary and the flags it ran with.
type Osquery struct {
	Path    string   `json:"path"`
	Version string   `json:"version"`
	SHA256  string   `json:"sha256"`
	Flags   []string `json:"flags"`
}

// Table is the result of one fixed query (or one fixed read-only command).
type Table struct {
	Source   string              `json:"source"` // "osquery" or "apt-simulation"
	Query    string              `json:"query"`
	QuerySHA string              `json:"query_sha256"`
	Rows     []map[string]string `json:"rows"`
	Error    string              `json:"error,omitempty"`
	Redacted []string            `json:"redacted,omitempty"`
	Millis   int64               `json:"millis"`
}

// Rows returns the rows of a table, or nil when the table is missing or failed.
func (s *Snapshot) Rows(name string) []map[string]string {
	t, ok := s.Tables[name]
	if !ok || t.Error != "" {
		return nil
	}
	return t.Rows
}

// Has reports whether a table was collected without error.
func (s *Snapshot) Has(name string) bool {
	t, ok := s.Tables[name]
	return ok && t.Error == ""
}

// First returns the first row of a table, or an empty map.
func (s *Snapshot) First(name string) map[string]string {
	rows := s.Rows(name)
	if len(rows) == 0 {
		return map[string]string{}
	}
	return rows[0]
}

// Load reads a snapshot file. It accepts UTF-8 with or without a byte-order
// mark and UTF-16 (which Windows PowerShell 5.1 writes when output is redirected).
func Load(path string) (*Snapshot, error) {
	// A real inventory is a few megabytes. One far beyond that is not an
	// inventory, and reading it whole would take the memory of every
	// assessment that meets it.
	if fi, err := os.Stat(path); err == nil && fi.Size() > MaxBytes {
		return nil, fmt.Errorf("%s: %d MB is too large to be an inventory (the limit is %d MB)", path, fi.Size()>>20, MaxBytes>>20)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decode(path, raw)
}

// MaxBytes is the largest inventory file that is read.
const MaxBytes = 256 << 20

func decode(path string, raw []byte) (*Snapshot, error) {
	b, err := toUTF8(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// A field this whitehat does not know is let through: of two computers
	// that keep themselves up to date, one is always the newer for a while,
	// and its inventory must not look unreadable to the other. The schema
	// line below is what says the format changed.
	dec := json.NewDecoder(bytes.NewReader(b))
	var s Snapshot
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: not a whitehat snapshot: %w", path, err)
	}
	if s.Schema != Schema {
		return nil, fmt.Errorf("%s: schema %q, want %q", path, s.Schema, Schema)
	}
	if s.Host == "" || s.CollectedAt.IsZero() || s.Tables == nil {
		return nil, fmt.Errorf("%s: snapshot is missing host, time or tables", path)
	}
	sum := sha256.Sum256(raw)
	s.File = path
	s.SHA256 = hex.EncodeToString(sum[:])
	return &s, nil
}

// FutureTolerance is how far ahead of the assessment time a snapshot's own
// timestamp may be (clock differences between hosts) before it is refused.
const FutureTolerance = 24 * time.Hour

// LoadLatest reads every *.json snapshot in dir and keeps the newest per host.
// A snapshot dated after now (plus FutureTolerance) is refused: its timestamp
// is self-reported, and a file dated far ahead would otherwise look fresh and
// stay "newest" forever.
//
// A program that stays up (the page, the live watch) asks this many times
// over, and a folder holds a month of inventories. So what each file says of
// itself is remembered for as long as its size and time stay the same, and
// only a file that is new or changed is read again (latest.go).
func LoadLatest(dir string, now time.Time) (map[string]*Snapshot, []string, error) {
	return loadLatest(dir, now)
}

// Elevated reports whether the collector had administrator or root rights
// when it took the snapshot.
func (s *Snapshot) Elevated() bool {
	for _, w := range s.Warnings {
		if strings.HasPrefix(w, "not-elevated") {
			return false
		}
	}
	return true
}

// Newest returns, per host, the newest snapshot of a history and the one
// before it. The earlier one is the newest snapshot that is strictly older,
// is not a second copy of the same file and was taken with the same rights:
// a snapshot taken without administrator rights sees less, and compared with
// one taken with them everything it could not read would look changed. When
// no earlier snapshot has the same rights, the newest earlier one is used.
// Hosts with only one snapshot have no entry in previous.
func Newest(hist map[string][]*Snapshot) (latest, previous map[string]*Snapshot) {
	latest, previous = map[string]*Snapshot{}, map[string]*Snapshot{}
	for host, list := range hist {
		if len(list) == 0 {
			continue
		}
		cur := list[len(list)-1]
		latest[host] = cur
		var any *Snapshot
		for i := len(list) - 2; i >= 0; i-- {
			if !list[i].CollectedAt.Before(cur.CollectedAt) || list[i].SHA256 == cur.SHA256 {
				continue
			}
			if any == nil {
				any = list[i]
			}
			if list[i].Elevated() == cur.Elevated() {
				previous[host] = list[i]
				break
			}
		}
		if previous[host] == nil && any != nil {
			previous[host] = any
		}
	}
	return latest, previous
}

// LoadHistory reads every *.json snapshot in dir and returns them per host,
// oldest first. Snapshots dated in the future are refused, as in LoadLatest.
func LoadHistory(dir string, now time.Time) (map[string][]*Snapshot, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	hist := map[string][]*Snapshot{}
	var problems []string
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		s, err := Load(filepath.Join(dir, n))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if !now.IsZero() && s.CollectedAt.After(now.Add(FutureTolerance)) {
			problems = append(problems, fmt.Sprintf("%s: dated %s, which is in the future; ignored", filepath.Join(dir, n), s.CollectedAt.Format("2006-01-02 15:04 UTC")))
			continue
		}
		hist[s.Host] = append(hist[s.Host], s)
	}
	for _, list := range hist {
		// Of two snapshots with the same time, the one whose file name sorts
		// first counts as newer (it is the one LoadLatest has always used).
		sort.SliceStable(list, func(i, j int) bool {
			if !list[i].CollectedAt.Equal(list[j].CollectedAt) {
				return list[i].CollectedAt.Before(list[j].CollectedAt)
			}
			return list[i].File > list[j].File
		})
	}
	return hist, problems, nil
}

func toUTF8(b []byte) ([]byte, error) {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return b[3:], nil
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return decodeUTF16(b[2:], binary.LittleEndian)
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return decodeUTF16(b[2:], binary.BigEndian)
	}
	return b, nil
}

func decodeUTF16(b []byte, order binary.ByteOrder) ([]byte, error) {
	if len(b)%2 != 0 {
		return nil, fmt.Errorf("UTF-16 text has an odd number of bytes")
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = order.Uint16(b[2*i:])
	}
	return []byte(string(utf16.Decode(u))), nil
}

// Save writes the snapshot as indented JSON with owner-only permissions.
func (s *Snapshot) Save(path string) error {
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if path == "" || path == "-" {
		_, err = os.Stdout.Write(b)
		return err
	}
	// A fresh, unpredictable temporary name (created exclusively, mode 0600),
	// then a rename: a file or link planted at the destination is replaced,
	// never written through.
	return safefile.Write(path, b, 0o600)
}
