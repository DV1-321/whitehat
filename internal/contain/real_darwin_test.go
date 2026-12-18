//go:build darwin

package contain

import (
	"os"
	"path/filepath"
	"testing"

	"whitehat/internal/admindir"
)

// TestRealFirewall blocks a documentation address with pf and takes it off
// again. pf must be left on or off as it was, and whitehat's token file must
// be gone. Only when asked to: see realTrial.
func TestRealFirewall(t *testing.T) {
	realTrial(t)
	p := pfFirewall{run: execRun, tokens: fileTokens{path: filepath.Join(admindir.Dir(), pfTokenName)}}
	before, err := p.view(ctx)
	if err != nil {
		t.Fatal(err)
	}
	trialBlock(t, local{}, nil)
	after, err := p.view(ctx)
	if err != nil || after.enabled != before.enabled || after.anchor {
		t.Fatalf("pf after the last undo: %v %+v (before: %+v)", err, after, before)
	}
	if _, err := os.Lstat(filepath.Join(admindir.Dir(), pfTokenName)); err == nil {
		t.Fatal("the token file is still there after the last undo")
	}
}
