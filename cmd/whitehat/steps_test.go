package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"whitehat/internal/agent"
)

// Every step a round can take has its words.
func TestStepsHaveWords(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	re := regexp.MustCompile(`(?:Step\{ID: |\bstep\()"([a-z]+)"`)
	seen := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
		}
	}
	if len(seen) < 20 || !seen["self"] || !seen["feeds"] {
		t.Fatalf("steps found: %v", seen)
	}
	for id := range seen {
		if w := (agent.Step{ID: id, OK: true}).Did(); strings.Contains(w, "does not know") {
			t.Errorf("%s has no words", id)
		}
	}
}
