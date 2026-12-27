package charter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The charter decides what whitehat may do: whatever is written into it, a
// rule that is taken has one of the values whitehat knows, and a host has a
// name that can be a file name.
func FuzzParse(f *testing.F) {
	if b, err := os.ReadFile(filepath.Join("..", "..", "templates", "CHARTER.md")); err == nil {
		f.Add(string(b))
	}
	f.Add("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| pc1 | windows | high |\n## Rules\n| rule | value |\n|---|---|\n| auto_actions | safe |\n| self_update | alone |\n")
	f.Add("---\nenvironment: t\n")
	f.Add("## Hosts\n|\n|---|\n||")
	in := func(v string, ok ...string) bool {
		for _, o := range ok {
			if v == o {
				return true
			}
		}
		return false
	}
	f.Fuzz(func(t *testing.T, text string) {
		c, err := Parse(text)
		if err != nil {
			if c != nil {
				t.Fatal("a charter with problems was handed on")
			}
			return
		}
		if c.Environment == "" {
			t.Fatal("no environment")
		}
		r := c.Rules
		if !in(r.AutoActions, "none", "approve", "safe") || !in(r.EmergencyIsolation, "off", "allowed", "auto") || !in(r.RemoteFixes, "off", "ssh", "alone") ||
			!in(r.ModelFixes, "off", "approve") || !in(r.SelfRepair, "off", "alone") || !in(r.SelfUpdate, "off", "alone", "follow") ||
			!in(r.FindingFixes, "off", "alone") || !in(r.AutoAnswers, "off", "alike") || !in(r.Containment, "off", "allowed") ||
			!in(r.ScheduledCollection, "off", "daily", "hosts") || !in(r.MCP, "off", "read") || !in(r.DecoyPort, "off", "listen") ||
			!in(r.RemoteView, "off", "tailnet") || !in(r.RemoteAnswers, "off", "questions", "fixes") || !in(r.ClusterCollector, "off", "update") {
			t.Fatalf("a value whitehat does not know was taken: %+v", r)
		}
		if r.LogRetentionDays < 1 {
			t.Fatalf("log_retention_days %d", r.LogRetentionDays)
		}
		for _, h := range c.Hosts {
			if !hostNameRe.MatchString(h.Name) || h.SSH != "" && (!ValidSSH(h.SSH) || strings.HasPrefix(h.SSH, "-") || strings.ContainsAny(h.SSH, " \t\r\n'\"`$;|&<>%[]()")) {
				t.Fatalf("host %+v", h)
			}
		}
	})
}
