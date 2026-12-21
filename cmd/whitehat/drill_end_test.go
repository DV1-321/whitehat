package main

import (
	"strings"
	"testing"

	"whitehat/internal/drill"
)

// A drill that could not try a part ends with an error, so that a script
// sees it; not in the try-out of a new version, which an older whitehat takes
// back for good on any error.
func TestDrillEndUntried(t *testing.T) {
	pc := newPC(t, "0.5.0")
	untried := &drill.Result{Checks: []drill.Check{{Part: "watch", OK: true}, {Part: "files", Untried: true, Note: "no temporary folder could be made"}}}
	if err := drillEnd(untried); err == nil || !strings.Contains(err.Error(), "could not try 1 part(s) (files)") {
		t.Errorf("untried: %v", err)
	}
	pc.note(updateNote{From: "0.4.0", To: "0.5.0", State: upChecking})
	if err := drillEnd(untried); err != nil {
		t.Errorf("in the try-out: %v", err)
	}
	// The copy for the page can lag behind the note; with administrator
	// rights the note itself counts.
	was := elevated
	t.Cleanup(func() { elevated = was })
	elevated = func() bool { return true }
	pc.note(updateNote{From: "0.4.0", To: "0.5.0", State: upDone})
	saveCopy(updateNote{From: "0.4.0", To: "0.5.0", State: upChecking})
	if err := drillEnd(untried); err == nil {
		t.Error("an old copy of the note made a drill by hand a try-out")
	}
	elevated = func() bool { return false }
	if err := drillEnd(untried); err != nil {
		t.Errorf("without administrator rights the copy counts: %v", err)
	}
	failed := &drill.Result{Checks: []drill.Check{{Part: "watch", Note: "it did not notice"}}}
	if err := drillEnd(failed); err == nil {
		t.Error("a part that failed in the try-out passed")
	}
	if err := drillEnd(&drill.Result{Checks: []drill.Check{{Part: "watch", OK: true}}}); err != nil {
		t.Errorf("passed: %v", err)
	}
}
