package feeds_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/feeds"
	"whitehat/internal/testutil"
)

func usnSample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "feeds-src", "usn", "noble.xml"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseUSN(t *testing.T) {
	got, err := feeds.ParseUSN(context.Background(), bytes.NewReader(usnSample(t)), "noble")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	by := map[string]feeds.USN{}
	for _, n := range got {
		ids = append(ids, n.ID)
		by[n.ID] = n
	}
	// The live-patch notice (LSN) repeats a kernel notice and is left out.
	if s := strings.Join(ids, " "); s != "USN-9001-1 USN-9002-1 USN-9003-1 USN-9005-1 USN-9006-1" {
		t.Fatalf("notices = %s", s)
	}
	tls := by["USN-9001-1"]
	if tls.Title != "Example TLS vulnerabilities" || tls.Severity != "medium" || strings.Join(tls.CVEs, " ") != "CVE-2099-7701 CVE-2099-7702" {
		t.Errorf("notice = %+v", tls)
	}
	if len(tls.Fixes) != 1 || strings.Join(tls.Fixes[0].Packages, " ") != "exampletls libexampletls3t64" || tls.Fixes[0].Fixed != "3.0.13-0ubuntu3.4" || tls.Fixes[0].Pro {
		t.Errorf("fixes = %+v", tls.Fixes)
	}
	if f := by["USN-9002-1"].Fixes; len(f) != 1 || !f[0].Pro {
		t.Errorf("a fix in esm-apps comes with Ubuntu Pro: %+v", f)
	}
	k := by["USN-9003-1"].Fixes
	if len(k) != 2 || k[0].Kernel != "linux" || k[1].Kernel != "linux-raspi" || k[0].Fixed != "0:6.8.0-35" || !k[0].Running.MatchString("6.8.0-31-generic") || k[0].Running.MatchString("6.8.0-1004-raspi") {
		t.Errorf("kernel fixes = %+v", k)
	}
	if db := by["USN-9005-1"]; db.Severity != "" || len(db.Fixes) != 2 {
		t.Errorf("notice for two versions of a program = %+v", db)
	}
	// Canonical writes the day in two forms, and not in every file.
	for id, want := range map[string]string{"USN-9001-1": "2026-10-16", "USN-9003-1": "2026-05-21", "USN-9002-1": "0001-01-01"} {
		if got := by[id].Issued.Format("2006-01-02"); got != want {
			t.Errorf("%s came out on %s, want %s", id, got, want)
		}
	}
}

func TestParseUSNRefuses(t *testing.T) {
	good := string(usnSample(t))
	for name, c := range map[string]struct{ body, release string }{
		"another release's file": {good, "jammy"},
		"cut short":              {good[:len(good)/2], "noble"},
		"not XML":                {"<html>Sorry", "noble"},
		"empty":                  {"", "noble"},
		"no notices":             {`<d><definition class="inventory"><metadata><title>Check that Ubuntu 24.04 LTS (noble) is installed.</title></metadata></definition></d>`, "noble"},
	} {
		if n, err := feeds.ParseUSN(context.Background(), strings.NewReader(c.body), c.release); err == nil {
			t.Errorf("%s: accepted, %d notices", name, len(n))
		}
	}
}

func TestKernelVersion(t *testing.T) {
	for in, want := range map[string]string{
		"6.8.0-31-generic":                   "0:6.8.0-31",
		"6.8.0-1005-raspi":                   "0:6.8.0-1005",
		"6.8.0-31-lowlatency-64k":            "0:6.8.0-31",
		"5.15.153.1-microsoft-standard-WSL2": "",
		"6.12.43+deb13-amd64":                "",
		"":                                   "",
	} {
		if got := feeds.KernelVersion(in); got != want {
			t.Errorf("KernelVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

// packedNotices is what bzip2 made of a file with one invented notice; Go can
// unpack the format but not write it.
const packedNotices = `
QlpoOTFBWSZTWXTK5+sAAUjfgFQQWOf/twoHD0C//99gUAPe7GwnU7uS0IJIqaeim1PUem0ETxCBo0aAaAAklMTEp+pG1NP1Ro2o
BoNAGTI00CRCmJU9TPUnqbUND1HtUMQ9IAAwYAAAADQAAAAAJIhGmiaMqfqemp6mkaaADQMaj1P1REBagkwCCQC07j5eigHi3Qx0
Pr06WTeaOjHbXdbEmIbMHR0FLKoWdpmRRIUR/MvxlZsXiYQwJ9cSVjWzDD8Nxvkgy94uuuzO/cKQkrdQnyoQQWjEOQ6WvybTMs4W
UMtwRX1nSLWHCrCcpLhyUpUqGRsApESKxHeBuTC4IdDizLAsVS3kUxE7Q0CO4PS8IIgiCdSHIheWGvv9xrWTtH2eBHDlCA0Bq4bs
12oj/dOfvKqabaYFhwOHCIZocTiceal63lX/xa0fLFyCC+JJUBRVKRs6hchwPDER2THs2aKFF9ItgsNttjxqVe2Y9Tpsalqltl4m
Ks7TbcyKUO7kyvCkybfL+hevy8kOc0S/ASPPmDIqYlYNRyPMUEcN+XEwzWw+eTE4jMSUDRGw4wxLaB3zkHhfw5f4AkMF+LSl90lE
aIqQvMVhXIKEgvYndLoOITMmblPUhLBMrNjtRRUtR8+PHvTDhUlazVvcChAJmP5VBKky4tc8HvdIc5roimX1rjs05gc/ClYiqi1R
XIWPIMzDFkHZZrzDDCNpn/pICaSYSmjI5RpDgWp6ZKFAWUC+CokCYHWBaadKwz9HVhfWhLVU6xYSncJs8iK1Fv57M2P20lWgGBac
6NqyFijdOW3cKwxEpFELwV1oVGgnEnVSOwcVeQlINyIkdZK3eLAOQs0iaYgQiDKjsrqF8lq01j5/Q2221u9Jka+NHIpCq370VZZm
ZPmRwRcLUlBdmbJYJvZSmoHXNAkbF3G3a4siyGrDKwmNMIoDMVDkzU0DN9NAmLgwKLAQHxRfa2zMOFwii54ImLdpGzAVKV93Eqlj
kGYaY0BJF3ETC3qSuQwTKhzqQMTWjilKpWwYOvLqQ+9OE4PEZQWW7QUzeEqDWvcoKwOGbVuPnXje7M90LeynOKmCgnrGHJhcEAHR
NxyU7xWm4T4sqmdmZBgYDharsAIIuL8F1gVBJTkoeZGsLoU6p8QtCtUIToTKJEgTEDLEyCvHTznMhN9yCeRDlJCl6kf4u5IpwoSD
plc/WA==
`

// ubuntuNet serves Canonical's files, for the releases it has.
type ubuntuNet struct {
	have  map[string][]byte
	asked []string
}

func (u *ubuntuNet) RoundTrip(r *http.Request) (*http.Response, error) {
	u.asked = append(u.asked, r.URL.String())
	code, body := http.StatusNotFound, []byte(nil)
	for name, b := range u.have {
		if r.URL.String() == "https://security-metadata.canonical.com/oval/com.ubuntu."+name+".usn.oval.xml.bz2" {
			code, body = http.StatusOK, b
		}
	}
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// The notices of every release are fetched without being asked for. A release
// that is not published any more fails nothing, and none at all does.
func TestUpdateFetchesUbuntuNotices(t *testing.T) {
	packed, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(packedNotices), ""))
	if err != nil {
		t.Fatal(err)
	}
	net := &ubuntuNet{have: map[string][]byte{"noble": packed}}
	st := feeds.NewStore(t.TempDir())
	st.Client = &http.Client{Transport: net}
	// The archive an older version downloaded on request, and its record.
	old := filepath.Join(st.Dir, "osv", "Ubuntu-all.zip")
	os.MkdirAll(filepath.Dir(old), 0o755)
	os.WriteFile(old, []byte("old"), 0o644)
	os.WriteFile(old+".meta.json", []byte(`{"source":"osv/Ubuntu"}`), 0o644)
	var log strings.Builder
	opt := feeds.UpdateOptions{Sources: []string{"osv", "usn"}, OSVEcosystems: []string{"Ubuntu"}, Log: &log}
	if err := st.Update(context.Background(), opt); err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	if len(net.asked) < 10 {
		t.Errorf("asked only for %v", net.asked)
	}
	if !strings.Contains(log.String(), "not needed any more") || !strings.Contains(log.String(), "Ubuntu's own notices replace it") {
		t.Errorf("log:\n%s", log.String())
	}
	for _, p := range []string{old, old + ".meta.json"} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s was left", filepath.Base(p))
		}
	}
	d := st.Load(feeds.LoadOptions{})
	n, err := d.UbuntuNotices(context.Background(), "noble")
	if err != nil || len(n) != 1 || n[0].ID != "USN-9001-1" {
		t.Errorf("notices = %+v, %v", n, err)
	}
	if _, err := d.UbuntuNotices(context.Background(), "jammy"); err == nil {
		t.Error("notices for a release that was not downloaded")
	}

	st = feeds.NewStore(t.TempDir())
	st.Client = &http.Client{Transport: &ubuntuNet{}}
	if err := st.Update(context.Background(), feeds.UpdateOptions{Sources: []string{"usn"}}); err == nil || !strings.Contains(err.Error(), "Ubuntu") {
		t.Errorf("nothing could be fetched: %v", err)
	}
}
