package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/charter"
	"whitehat/internal/collect"
)

// What kubectl answers: the collector in the cluster is moved only when it is
// whitehat's own image, at a release older than this one.
func FuzzClusterPlan(f *testing.F) {
	c, err := charter.Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector |\n|---|---|---|---|\n| cluster1 | kubernetes | medium | k8s |\n")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(cronJobJSON(clusterImage+":0.3.1", "cluster1"))
	f.Add(cronJobJSON(clusterImage+":0.3.1@sha256:"+strings.Repeat("a", 64), "cluster1"))
	f.Add(cronJobJSON("example/other:0.3.1", "cluster1"))
	f.Fuzz(func(t *testing.T, out string) {
		how, from := clusterPlan(out, c)
		if from != "" && !releaseRe.MatchString(from) {
			t.Fatalf("from %q", from)
		}
		if how == "" && (from == "" || collect.CompareDotted(from, Version) >= 0 || !strings.Contains(strings.ToLower(out), "cluster1") && !strings.Contains(out, `\`)) {
			t.Fatalf("would move %q, from %q", out, from)
		}
	})
}

// The note of the last update is read by a task with administrator rights.
func FuzzUpdateNote(f *testing.F) {
	dir := f.TempDir()
	oldDir, oldProblem := adminDir, adminProblem
	adminDir, adminProblem = func() string { return dir }, func(string) string { return "" }
	f.Cleanup(func() { adminDir, adminProblem = oldDir, oldProblem })
	f.Add([]byte(`{"from":"0.3.1","to":"0.3.2","state":"checking","tries":1,"never":["0.3.0"]}`))
	f.Add([]byte(`{"to":"..\\..\\x","state":"installing"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, updateFile), b, 0o640); err != nil {
			t.Skip()
		}
		n := loadUpdate()
		for _, v := range append([]string{n.From, n.To}, n.Never...) {
			if v != "" && !releaseRe.MatchString(v) {
				t.Fatalf("a version that is none: %q", v)
			}
		}
	})
}
