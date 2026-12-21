package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A negative -for is said to be one, not that it is too long; neither
// changes anything.
func TestContainFor(t *testing.T) {
	env := t.TempDir()
	text := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| containment | allowed |\n"
	if err := os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	for give, want := range map[string]string{"-1h": "less than nothing", "721h": "at most 720h"} {
		err := cmdContain(context.Background(), []string{"-env", env, "-block", "192.0.2.10", "-for", give, "-yes"})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-for %s: %v, want it to say %q", give, err, want)
		}
	}
}
