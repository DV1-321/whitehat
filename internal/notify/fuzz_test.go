package notify

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// The address messages go to is read from a file: one that is taken is an
// address of the one form whitehat sends to.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(`{"url":"https://ntfy.example/abcdefghijklmnop","label":"den"}`))
	f.Add([]byte(`{"url":"file:///etc/passwd"}`))
	env := f.TempDir()
	if err := os.MkdirAll(filepath.Join(env, dir), 0o750); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(filepath.Join(env, dir, toFile), b, 0o600); err != nil {
			t.Skip()
		}
		to, ok := Load(env)
		if !ok {
			return
		}
		u, err := url.Parse(to.URL)
		if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || !ValidLabel(to.Label) {
			t.Fatalf("taken: %+v", to)
		}
	})
}
