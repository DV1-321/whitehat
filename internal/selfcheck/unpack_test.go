package selfcheck

import (
	"archive/zip"
	"bytes"
	"testing"
)

func pack(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range files {
		w, err := z.Create(f[0])
		if err == nil {
			_, err = w.Write([]byte(f[1]))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestUnpack(t *testing.T) {
	const dir = "whitehat-0.3.65-linux-arm64/"
	good := pack(t, [2]string{dir + "README.md", "read me"}, [2]string{dir + "docs/whitehat", "a page"}, [2]string{dir + "whitehat", "the program"})
	if b, err := Unpack(good, "0.3.65", "linux", "arm64", 100); err != nil || string(b) != "the program" {
		t.Errorf("%q, %v", b, err)
	}
	// As PowerShell's older Compress-Archive names it.
	if b, err := Unpack(pack(t, [2]string{`whitehat-0.3.65-linux-arm64\whitehat`, "the program"}), "0.3.65", "linux", "arm64", 100); err != nil || string(b) != "the program" {
		t.Errorf("%q, %v", b, err)
	}
	for name, try := range map[string]func() ([]byte, error){
		"larger than allowed": func() ([]byte, error) { return Unpack(good, "0.3.65", "linux", "arm64", 5) },
		"another version":     func() ([]byte, error) { return Unpack(good, "0.3.66", "linux", "arm64", 100) },
		"another system":      func() ([]byte, error) { return Unpack(good, "0.3.65", "darwin", "arm64", 100) },
		"no package":          func() ([]byte, error) { return Unpack([]byte("x"), "0.3.65", "linux", "arm64", 100) },
	} {
		if b, err := try(); err == nil {
			t.Errorf("%s gave %q", name, b)
		}
	}
}
