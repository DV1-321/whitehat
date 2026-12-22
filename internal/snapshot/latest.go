package snapshot

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// seen is what one inventory file said of itself the last time it was read.
type seen struct {
	size int64
	mod  time.Time
	host string
	at   time.Time
	err  string
	// whole is kept only while the file is the newest of its host.
	whole *Snapshot
}

var (
	seenMu sync.Mutex
	seenBy = map[string]seen{}
)

// loadLatest is LoadLatest. It gives the same answer as reading every file
// and keeping the newest of each host; every snapshot it hands out is a copy
// of the caller's own.
func loadLatest(dir string, now time.Time) (map[string]*Snapshot, []string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	names := make([]string, 0, len(entries))
	stat := map[string]os.FileInfo{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			names = append(names, e.Name())
			if fi, err := e.Info(); err == nil {
				stat[e.Name()] = fi
			}
		}
	}
	sort.Strings(names)

	seenMu.Lock()
	defer seenMu.Unlock()
	var problems []string
	best := map[string]string{} // host -> path of its newest
	here := map[string]bool{}
	for _, n := range names {
		path := filepath.Join(dir, n)
		here[path] = true
		m, known := seenBy[path]
		if fi := stat[n]; !known || fi == nil || fi.Size() != m.size || !fi.ModTime().Equal(m.mod) {
			m = seen{}
			if fi != nil {
				m.size, m.mod = fi.Size(), fi.ModTime()
			}
			if s, err := Load(path); err != nil {
				m.err = err.Error()
			} else {
				m.host, m.at, m.whole = s.Host, s.CollectedAt, s
			}
		}
		switch {
		case m.err != "":
			problems = append(problems, m.err)
		case !now.IsZero() && m.at.After(now.Add(FutureTolerance)):
			problems = append(problems, fmt.Sprintf("%s: dated %s, which is in the future; ignored", path, m.at.Format("2006-01-02 15:04 UTC")))
		default:
			// Of two with the same time the one whose name sorts first is
			// the newer, as in LoadHistory; names come sorted.
			if b, ok := best[m.host]; !ok || m.at.After(seenBy[b].at) {
				if ok {
					old := seenBy[b]
					old.whole = nil
					seenBy[b] = old
				}
				best[m.host] = path
				seenBy[path] = m
				continue
			}
		}
		m.whole = nil
		seenBy[path] = m
	}
	latest := map[string]*Snapshot{}
	for host, path := range best {
		m := seenBy[path]
		if m.whole == nil {
			s, err := Load(path)
			if err != nil { // gone or changed since the look above
				delete(seenBy, path)
				problems = append(problems, err.Error())
				continue
			}
			m.whole = s
			seenBy[path] = m
		}
		latest[host] = m.whole.clone()
	}
	// Files that are gone are forgotten.
	for path := range seenBy {
		if filepath.Dir(path) == filepath.Clean(dir) && !here[path] {
			delete(seenBy, path)
		}
	}
	return latest, problems, nil
}

// clone is a copy that shares nothing with s: an assessment cleans the rows
// of the snapshot it is given, in place.
func (s *Snapshot) clone() *Snapshot {
	c := *s
	c.Warnings = append([]string(nil), s.Warnings...)
	c.Osquery.Flags = append([]string(nil), s.Osquery.Flags...)
	c.Tables = make(map[string]Table, len(s.Tables))
	for name, t := range s.Tables {
		t.Redacted = append([]string(nil), t.Redacted...)
		if t.Rows != nil {
			rows := make([]map[string]string, len(t.Rows))
			for i, r := range t.Rows {
				if r == nil {
					continue
				}
				row := make(map[string]string, len(r))
				for k, v := range r {
					row[k] = v
				}
				rows[i] = row
			}
			t.Rows = rows
		}
		c.Tables[name] = t
	}
	return &c
}
