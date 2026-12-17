package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func archiveOf(t *testing.T, headers []tar.Header, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for _, h := range headers {
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			w.Write([]byte(text)[:h.Size])
		}
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

func TestOsquerydToTakesOnlyThatFile(t *testing.T) {
	const text = "the program"
	size := int64(len(text))
	b := archiveOf(t, []tar.Header{
		{Name: "opt/osquery/bin/osqueryd", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		{Name: "opt/osquery/share/osqueryd.conf", Typeflag: tar.TypeReg, Size: 3},
		{Name: "../../opt/osquery/bin/osqueryd", Typeflag: tar.TypeReg, Size: size},
		{Name: "another/osqueryd", Typeflag: tar.TypeReg, Size: 2},
	}, text)
	var out bytes.Buffer
	if err := OsquerydTo(&out, b); err != nil || out.String() != text {
		t.Errorf("%q, %v", out.String(), err)
	}
	for name, bad := range map[string][]byte{
		"no archive":    []byte("<html>"),
		"not in it":     archiveOf(t, []tar.Header{{Name: "README", Typeflag: tar.TypeReg, Size: 2}}, text),
		"cut off early": b[:len(b)/2],
	} {
		if err := OsquerydTo(&bytes.Buffer{}, bad); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestOsqueryUnix(t *testing.T) {
	for _, p := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}} {
		url, sha, err := OsqueryUnix(p[0], p[1])
		if err != nil || len(sha) != 64 || !strings.HasPrefix(url, "https://github.com/osquery/osquery/releases/download/"+OsqueryVersion+"/") || !strings.Contains(url, OsqueryVersion+"_1.") && !strings.Contains(url, OsqueryVersion+".tar") {
			t.Errorf("%v: %s %s %v", p, url, sha, err)
		}
	}
	if _, _, err := OsqueryUnix("linux", "riscv64"); err == nil {
		t.Error("a processor osquery has no program for")
	}
}
