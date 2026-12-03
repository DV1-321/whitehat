package feeds

import (
	"os"
	"path/filepath"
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
