package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/charter"
)

func clusterCharter(t *testing.T, rule string) (string, *charter.Charter) {
	t.Helper()
	dir := t.TempDir()
	text := "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector |\n|---|---|---|---|\n| pc1 | windows | high | osquery |\n| cluster1 | kubernetes | high | k8s |\n\n## Rules\n| rule | value |\n|---|---|\n| auto_actions | none |\n"
	if rule != "" {
		text += "| cluster_collector | " + rule + " |\n"
	}
	p := filepath.Join(dir, "CHARTER.md")
	if err := os.WriteFile(p, []byte(text), 0o640); err != nil {
		t.Fatal(err)
	}
	c, err := charter.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return dir, c
}

func cronJobJSON(image, host string) string {
	return `{"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"collect","image":"` + image + `","args":["collect-k8s","-host","` + host + `","-inbox","/inbox"]}]}}}}}}`
}

func TestClusterPlan(t *testing.T) {
	old := Version
	defer func() { Version = old }()
	Version = "1.2.3"
	_, c := clusterCharter(t, "update")
	for _, tc := range []struct {
		name, out, how, from string
	}{
		{"an older release", cronJobJSON(clusterImage+":1.2.0", "cluster1"), "", "1.2.0"},
		{"this release", cronJobJSON(clusterImage+":1.2.3", "cluster1"), "current", "1.2.3"},
		{"a newer release", cronJobJSON(clusterImage+":1.3.0", "cluster1"), "current", "1.3.0"},
		{"an image built by the owner", cronJobJSON("whitehat:local", "cluster1"), "own-image", ""},
		{"another registry", cronJobJSON("example.org/whitehat:1.2.0", "cluster1"), "own-image", ""},
		{"a tag that is no release", cronJobJSON(clusterImage+":latest", "cluster1"), "own-image", ""},
		{"an older release named by digest", cronJobJSON(clusterImage+":1.2.0@sha256:"+strings.Repeat("ab", 32), "cluster1"), "", "1.2.0"},
		{"this release named by digest", cronJobJSON(clusterImage+":1.2.3@sha256:"+strings.Repeat("ab", 32), "cluster1"), "current", "1.2.3"},
		{"a release with something that is no digest", cronJobJSON(clusterImage+":1.2.0@evil", "cluster1"), "own-image", ""},
		{"a cluster that is not in the charter", cronJobJSON(clusterImage+":1.2.0", "elsewhere"), "other-host", "1.2.0"},
		{"a host that is no cluster", cronJobJSON(clusterImage+":1.2.0", "pc1"), "other-host", "1.2.0"},
		{"not JSON", "error: no such thing", "failed", ""},
		{"two containers", `{"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"collect","image":"` + clusterImage + `:1.2.0"},{"name":"x","image":"y"}]}}}}}}`, "own-image", ""},
	} {
		if how, from := clusterPlan(tc.out, c); how != tc.how || from != tc.from {
			t.Errorf("%s: %q %q", tc.name, how, from)
		}
	}
}

func TestUpdateCluster(t *testing.T) {
	old, oldK, oldP := Version, kubectl, imagePublished
	defer func() { Version, kubectl, imagePublished = old, oldK, oldP }()
	Version = "1.2.3"
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	hosts := []agent.Host{{Name: "pc1", Collector: "osquery", ReadBy: "1.2.0"}, {Name: "cluster1", Collector: "k8s", ReadBy: "1.2.0"}}
	var ran []string
	image := clusterImage + ":1.2.0"
	kubectl = func(_ context.Context, args ...string) (string, error) {
		ran = append(ran, strings.Join(args, " "))
		if args[2] == "get" {
			return cronJobJSON(image, "cluster1"), nil
		}
		return "", nil
	}
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	published := digest
	imagePublished = func(context.Context, string) (string, error) { return published, nil }
	sets := func() int {
		n := 0
		for _, r := range ran {
			if strings.Contains(r, " set image ") {
				n++
			}
		}
		return n
	}

	// Without the rule, nothing is looked at.
	dir, c := clusterCharter(t, "")
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now); did || len(ran) != 0 {
		t.Fatalf("without the rule: %v", ran)
	}
	// A build that is no release never names its own image.
	dir, c = clusterCharter(t, "update")
	Version = "1.2.3-dev"
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now); did || len(ran) != 0 {
		t.Fatalf("a build that is no release: %v", ran)
	}
	Version = "1.2.3"
	// A dry run and a round without the internet change nothing.
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, true, now); did || len(ran) != 0 {
		t.Fatalf("dry run: %v", ran)
	}
	if _, did := updateCluster(context.Background(), dir, c, hosts, true, false, now); did || sets() != 0 {
		t.Fatalf("without the internet: %v", ran)
	}
	// An image that is not published is not named.
	published = ""
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now); did || sets() != 0 {
		t.Fatalf("unpublished: %v", ran)
	}
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now.Add(time.Hour)); did || sets() != 0 {
		t.Fatal("still unpublished an hour later, and yet named")
	}
	// When it asks again: the next hourly round after a cluster that was not
	// reached or an image not published yet, six hours after a change that
	// failed, and never after an answer that will not change for this version.
	for _, w := range []struct {
		how   string
		after time.Duration
		want  bool
	}{
		{"unreachable", 40 * time.Minute, false}, {"unreachable", time.Hour, true},
		{"unpublished", 40 * time.Minute, false}, {"unpublished", time.Hour, true},
		{"failed", time.Hour, false}, {"failed", 7 * time.Hour, true},
		{"current", 48 * time.Hour, false}, {"own-image", 48 * time.Hour, false},
	} {
		if do, _ := clusterDue(c, hosts, clusterTried{As: Version, At: now, How: w.how}, now.Add(w.after)); do != w.want {
			t.Fatalf("after %q, %v later: asks again %v, want %v", w.how, w.after, do, w.want)
		}
	}
	// Nor is one for which the registry names something that is no digest:
	// whatever it says, it does not reach the command.
	published = "sha256:0123; rm -rf /"
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now.Add(7*time.Hour)); did || sets() != 0 {
		t.Fatalf("no digest: %v", ran)
	}
	// Published: the one CronJob is moved, by a command of constants, this
	// version and the image's digest, and only once.
	published = digest
	s, did := updateCluster(context.Background(), dir, c, hosts, false, false, now.Add(14*time.Hour))
	want := "-n whitehat-collector set image cronjob/whitehat-collect collect=" + clusterImage + ":1.2.3@" + digest
	if !did || !s.OK || s.Note != "from whitehat 1.2.0 to 1.2.3" || sets() != 1 || ran[len(ran)-1] != want {
		t.Fatalf("update: %+v %v %v", s, did, ran)
	}
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now.Add(48*time.Hour)); did || sets() != 1 {
		t.Fatal("moved twice for the same version")
	}
	// An image the owner built is left alone, and not looked at again.
	dir, c = clusterCharter(t, "update")
	image, ran = "whitehat:local", nil
	if _, did := updateCluster(context.Background(), dir, c, hosts, false, false, now); did || sets() != 0 || len(ran) != 1 {
		t.Fatalf("own image: %v", ran)
	}
	if updateCluster(context.Background(), dir, c, hosts, false, false, now.Add(48*time.Hour)); len(ran) != 1 {
		t.Fatalf("own image looked at again: %v", ran)
	}
	// A cluster that is already read by this version is not looked at.
	dir, c = clusterCharter(t, "update")
	ran = nil
	current := []agent.Host{{Name: "cluster1", Collector: "k8s", ReadBy: "1.2.3"}}
	if updateCluster(context.Background(), dir, c, current, false, false, now); len(ran) != 0 {
		t.Fatalf("current: %v", ran)
	}
	// A change that fails is a step that failed.
	image = clusterImage + ":1.2.0"
	kubectl = func(_ context.Context, args ...string) (string, error) {
		if args[2] == "get" {
			return cronJobJSON(image, "cluster1"), nil
		}
		return "", errors.New("forbidden")
	}
	if s, did := updateCluster(context.Background(), dir, c, hosts, false, false, now); !did || s.OK || !strings.Contains(s.Note, "forbidden") {
		t.Fatalf("failed change: %+v %v", s, did)
	}
}
