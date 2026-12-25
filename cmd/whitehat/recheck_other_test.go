package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/recheck"
	"whitehat/internal/remediate"
	"whitehat/internal/snapshot"
)

// Another host's inventory arrives over the person's SSH access and lands in
// the inventory folder only when it is that host's.
func TestCollectOther(t *testing.T) {
	c, err := charter.Parse("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | |\n| pc2 | windows | high | me@pc2.example |\n| nas | linux | low | me@nas.example |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"pc9": "not one of the hosts", "pc1": "does not say how to reach pc1", "nas": "only when it is a Windows computer"} {
		if _, err := recheckOther(c, name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	h, err := recheckOther(c, "pc2")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	sent := func(host string) string {
		s := &snapshot.Snapshot{Schema: snapshot.Schema, Host: host, CollectedAt: at, Platform: "windows", Tables: map[string]snapshot.Table{}}
		p := filepath.Join(t.TempDir(), "s.json")
		if err := s.Save(p); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		return "whitehat-remote: begin\r\n" + base64.StdEncoding.EncodeToString(b) + "\r\nwhitehat-remote: end\r\n"
	}
	inv := t.TempDir()
	var asked []string
	run := func(answer string) func(context.Context, string, string) (string, error) {
		return func(_ context.Context, command, target string) (string, error) {
			asked = append(asked, target)
			if command != recheck.RemoteScript {
				t.Error("another command than the collection was sent")
			}
			return answer, nil
		}
	}
	if err := collectOther(context.Background(), run(sent("pc1")), h, inv); err == nil || !strings.Contains(err.Error(), `says it is of "pc1", not of pc2`) {
		t.Errorf("an inventory of another host: %v", err)
	}
	if err := collectOther(context.Background(), run("whitehat-remote: not-elevated"), h, inv); err == nil {
		t.Error("a sign-in without administrator rights is accepted")
	}
	slow := func(context.Context, string, string) (string, error) {
		return "", &remediate.TooLongError{Away: true, Most: recheck.RemoteLimit}
	}
	if err := collectOther(context.Background(), slow, h, inv); err == nil || !strings.Contains(err.Error(), "pc2 was reached") ||
		strings.Contains(err.Error(), "could not be reached") || strings.Contains(err.Error(), "password") {
		t.Errorf("a slow computer: %v", err)
	}
	if left, _ := os.ReadDir(inv); len(left) != 0 {
		t.Errorf("a refused inventory left %d files", len(left))
	}
	if err := collectOther(context.Background(), run(sent("pc2")), h, inv); err != nil {
		t.Fatal(err)
	}
	s, err := snapshot.Load(filepath.Join(inv, "pc2-20261209T180000Z.json"))
	if err != nil || s.Host != "pc2" || strings.Join(asked, ",") != "pc2,pc2,pc2" {
		t.Errorf("kept: %v, %v, asked %v", s, err, asked)
	}
}
