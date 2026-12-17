package locker

import (
	"encoding/json"
	"strings"
	"testing"
)

// The record of evidence and what another host says about its own.
func FuzzRecord(f *testing.F) {
	sha, id := strings.Repeat("a", 64), strings.Repeat("b", 32)
	f.Add([]byte(`{"seq":0,"at":"2026-01-02T03:04:05Z","kind":"decoy-read"}`))
	f.Add([]byte(`[{"kind":"head","state":"ok","genesis":"` + id + `","seq":"3","sha256":"` + sha + `","at":"2026-01-02T03:04:05Z"},{"kind":"entry","seq":"2","sha256":"` + sha + `"}]`))
	f.Add([]byte(`[{"kind":"head","state":"broken"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if e, ok := parseLine(b); ok && (e.Seq < 0 || e.Seq > maxSeq || e.At.IsZero() || !knownKind(e.Kind)) {
			t.Fatalf("entry %+v", e)
		}
		var rows []map[string]string
		if json.Unmarshal(b, &rows) != nil {
			return
		}
		st, has, broken, bad := parseRows(rows)
		if bad < 0 || has && broken {
			t.Fatalf("head %v, broken %v, bad %d", has, broken, bad)
		}
		if !has {
			return
		}
		if !shaRe.MatchString(st.sha) || !idRe.MatchString(st.genesis) || st.entries[st.seq] != st.sha || len(st.entries) > RowEntries {
			t.Fatalf("statement %+v", st)
		}
		for n, s := range st.entries {
			if n > st.seq || !shaRe.MatchString(s) {
				t.Fatalf("entry %d %q", n, s)
			}
		}
	})
}
