package feeds

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewerRelease(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, _, ok := s.NewerRelease("0.3.13"); ok {
		t.Error("an update without a list")
	}
	os.MkdirAll(filepath.Join(s.Dir, "whitehat"), 0o750)
	put := func(body string) { os.WriteFile(s.path(releaseFile), []byte(body), 0o640) }
	put(`[{"tag_name":"v0.3.13"},{"tag_name":"v0.3.9"},{"tag_name":"v0.10.0","draft":true},{"tag_name":"v0.4.2","html_url":"https://evil.example/x"},
		{"tag_name":"v9.9.9-rc1"},{"tag_name":"v99999.0.0"},{"tag_name":"latest\"><script>"},{"tag_name":"v0.4.10"}]`)
	for running, want := range map[string]string{"0.3.13": "0.4.10", "0.3.13-dev": "0.4.10", "v0.4.2": "0.4.10", "0.4.10": "", "1.0.0": "", "dev": "", "": ""} {
		v, url, ok := s.NewerRelease(running)
		if v != want || ok != (want != "") {
			t.Errorf("running %q: got %q %v, want %q", running, v, ok, want)
		}
		if ok && url != "https://github.com/DV1-321/whitehat/releases/tag/v0.4.10" {
			t.Errorf("url: %s", url)
		}
	}
	put(`{"message":"rate limited"}`)
	if _, _, ok := s.NewerRelease("0.3.13"); ok {
		t.Error("an update from something that is not a list")
	}
	if err := ReleaseSource().Validate(s.path(releaseFile)); err == nil {
		t.Error("a reply that is not a list passed validation")
	}
}

// When GitHub's API refuses (it answers one address 60 times an hour without
// signing in), the newest release's list of hashes says its version.
func TestNewerReleaseByItsHashes(t *testing.T) {
	if src := ReleaseSource(); len(src.URLs) != 2 || src.URLs[0] != releaseAPI || src.URLs[1] != "https://github.com/DV1-321/whitehat/releases/latest/download/SHA256SUMS.txt" {
		t.Errorf("%q", src.URLs)
	}
	h := strings.Repeat("ab", 32) + "  "
	sums := h + "whitehat-0.4.10-windows-amd64.zip\r\n" + h + "whitehat-windows-amd64.exe\r\n" + h + "whitehat-setup-0.4.10-windows-amd64.exe\r\n" + h + "whitehat-image-0.4.10\r\n"
	for running, want := range map[string]string{"0.3.13": "0.4.10", "0.4.10": "", "0.5.0": "", "dev": ""} {
		v, url, ok := newerIn([]byte(sums), running)
		if v != want || ok != (want != "") || (ok && url != ReleasesPage+"/tag/v0.4.10") {
			t.Errorf("running %q: got %q %q %v, want %q", running, v, url, ok, want)
		}
	}
	s := NewStore(t.TempDir())
	os.MkdirAll(filepath.Join(s.Dir, "whitehat"), 0o750)
	os.WriteFile(s.path(releaseFile), []byte(sums), 0o640)
	if err := ReleaseSource().Validate(s.path(releaseFile)); err != nil {
		t.Errorf("a list of hashes: %v", err)
	}
	for name, bad := range map[string]string{
		"two versions":   sums + h + "whitehat-0.9.0-linux-amd64.zip\n",
		"no version":     h + "whitehat-windows-amd64.exe\n",
		"not a hash":     "abc  whitehat-0.4.10-linux-amd64.zip\n",
		"something else": sums + "<html>\n",
		"empty":          "",
	} {
		if _, _, ok := newerIn([]byte(bad), "0.3.13"); ok {
			t.Errorf("%s: offered", name)
		}
		os.WriteFile(s.path(releaseFile), []byte(bad), 0o640)
		if ReleaseSource().Validate(s.path(releaseFile)) == nil {
			t.Errorf("%s: passed validation", name)
		}
	}

	// Fetched: the API refuses, the list of hashes answers.
	s = NewStore(t.TempDir())
	var asked []string
	s.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.String())
		reply := &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"message":"API rate limit exceeded"}`)), Header: http.Header{}, Request: r}
		if r.URL.Host == "github.com" {
			reply.StatusCode, reply.Body = http.StatusOK, io.NopCloser(strings.NewReader(sums))
		}
		return reply, nil
	})}
	if _, err := s.Fetch(context.Background(), ReleaseSource(), "whitehat/test"); err != nil || len(asked) != 2 {
		t.Fatalf("%v, asked %q", err, asked)
	}
	if v, _, ok := s.NewerRelease("0.3.13"); !ok || v != "0.4.10" {
		t.Errorf("%q %v", v, ok)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
