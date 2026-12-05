package report

import (
	"strings"
	"testing"

	"whitehat/internal/assess"
)

// A tripped decoy is a sign of compromise: one is a warning, and with any
// other sign on the same host it makes a likely compromise. A decoy list that
// has gone is not a sign.
func TestDecoySignsOfCompromise(t *testing.T) {
	f := func(key string) assess.Finding {
		return assess.Finding{Key: key, Host: strings.Split(key, "/")[1], Category: "decoy", Severity: "high", Title: key}
	}
	for _, key := range []string{"decoy/a/touched", "decoy/a/read", "decoy/a/signin"} {
		if signOf(f(key)) == "" {
			t.Errorf("%s is not a sign", key)
		}
	}
	if signOf(f("decoy/a/list")) != "" {
		t.Error("a missing decoy list counts as a sign")
	}
	likely, warning := Compromise([]assess.Finding{
		f("decoy/a/read"), f("decoy/a/signin"),
		f("decoy/b/touched"),
		f("decoy/c/read"), {Key: "change/c/admins", Host: "c"},
		f("decoy/d/read"), f("decoy/d/read"),
	})
	if len(likely) != 2 || likely[0].Host != "a" || likely[1].Host != "c" || len(likely[0].Signs) != 2 {
		t.Errorf("likely = %+v", likely)
	}
	if len(warning) != 2 || warning[0].Host != "b" || warning[1].Host != "d" || warning[0].Signs[0] != "a decoy file was changed or deleted" {
		t.Errorf("warning = %+v", warning)
	}
}
