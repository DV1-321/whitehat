package decoy

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Another host's list comes back as its bytes; what is shown and the sum a
// person approves are those of exactly these bytes, as for this computer's.
func TestRemoteShown(t *testing.T) {
	list := filepath.Join(t.TempDir(), ListName)
	if _, _, err := Plant(list, t.TempDir(), time.Now()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(list)
	want, sum, _ := Shown(list)
	answer := "Windows PowerShell\r\n" + remoteMark + "begin\r\n" + base64.StdEncoding.EncodeToString(b) + "\r\n" + remoteMark + "end\r\n"
	recs, got, err := RemoteShown("far", answer)
	if err != nil || got != sum || len(recs) != len(want) || len(recs) == 0 {
		t.Fatalf("recs %d (want %d), sum %q (want %q), err %v", len(recs), len(want), got, sum, err)
	}
	if recs, got, err := RemoteShown("far", remoteMark+"none\n"); err != nil || got != "" || recs != nil {
		t.Errorf("no list: %v %q %v", recs, got, err)
	}
	for name, bad := range map[string]string{
		"nothing":    "",
		"no end":     remoteMark + "begin\nAAAA\n",
		"damaged":    remoteMark + "begin\n***\n" + remoteMark + "end\n",
		"too big":    remoteMark + "too-big\n",
		"not a list": remoteMark + "begin\n" + base64.StdEncoding.EncodeToString([]byte(`[{"path":"\\\\server\\share\\x"}]`)) + "\n" + remoteMark + "end\n",
	} {
		if _, sum, err := RemoteShown("far", bad); err == nil || sum != "" {
			t.Errorf("%s: accepted (sum %q)", name, sum)
		}
	}
	// The scripts: one only reads; the other hands on nothing but a SHA-256,
	// and to the whitehat under Program Files.
	for _, word := range []string{"Set-", "Remove-", "WriteAll", "Start(", "Invoke-Expression"} {
		if strings.Contains(RemoteShow, word) {
			t.Errorf("RemoteShow contains %q", word)
		}
	}
	for _, want := range []string{"-notmatch '^[0-9a-f]{64}$'", "'decoy review -sha ' + $env:WHITEHAT_TARGET", "ProgramW6432Dir", "IsInRole("} {
		if !strings.Contains(RemoteKeep, want) {
			t.Errorf("RemoteKeep lacks %q", want)
		}
	}
}

func TestRemoteKept(t *testing.T) {
	if err := RemoteKept("far", "noise\r\n"+remoteMark+"kept\r\n"); err != nil {
		t.Errorf("kept: %v", err)
	}
	for answer, want := range map[string]string{
		remoteMark + "not-elevated":  "no administrator rights",
		remoteMark + "not-installed": "is not installed on far",
		remoteMark + "bad-sum":       "not the SHA-256",
		remoteMark + "failed\nflag provided but not defined: -sha\nUsage of decoy review:": "older than this one",
		remoteMark + "failed\nthe decoy list changed after you looked at it":               "changed after you looked",
		"": "did not say",
	} {
		if err := RemoteKept("far", answer); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", answer, err, want)
		}
	}
}
