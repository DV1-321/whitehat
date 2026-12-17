package snapshot

import (
	"testing"
)

// An inventory comes from another computer: whatever is in the file, what is
// taken has the right schema, a host and a time.
func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"schema":"` + Schema + `","host":"pc1","collected_at":"2026-12-01T00:00:00Z","platform":"windows","tables":{"users":{"source":"osquery","rows":[{"username":"a"}]}}}`))
	f.Add([]byte("\xef\xbb\xbf{}"))
	f.Add([]byte("\xff\xfe{\x00}\x00"))
	f.Add([]byte("\xfe\xff\x00{\x00}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := decode("x.json", b)
		if err != nil {
			return
		}
		if s.Schema != Schema || s.Host == "" || s.CollectedAt.IsZero() || s.Tables == nil || len(s.SHA256) != 64 {
			t.Fatalf("taken: %+v", s)
		}
		for name := range s.Tables {
			s.Has(name)
			s.Rows(name)
		}
	})
}
