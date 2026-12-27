package charter

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func TestTemplatesParse(t *testing.T) {
	root := repoRoot(t)
	for _, p := range []string{
		filepath.Join(root, "templates", "CHARTER.md"),
		filepath.Join(root, "testdata", "env", "CHARTER.md"),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Logf("skip %s: %v", p, err)
			continue
		}
		c, err := Load(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if c.Environment == "" || len(c.Hosts) == 0 || c.SHA256 == "" {
			t.Fatalf("%s: incomplete parse: %+v", p, c)
		}
	}
}

const minimal = `---
environment: test
---
## Hosts
| host | os | criticality |
|---|---|---|
| a | debian | high |
`

func TestErrors(t *testing.T) {
	cases := map[string]struct {
		text string
		want string
	}{
		"no env":       {strings.Replace(minimal, "environment: test", "owner: x", 1), "environment"},
		"bad os":       {strings.Replace(minimal, "debian", "solaris", 1), "os \"solaris\""},
		"bad crit":     {strings.Replace(minimal, "| high |", "| urgent |", 1), "criticality"},
		"no hosts":     {"---\nenvironment: x\n---\n", "Hosts"},
		"unclosed":     {"---\nenvironment: x\n", "not closed"},
		"auto actions": {minimal + "## Rules\n| rule | value |\n|---|---|\n| auto_actions | patch |\n", "auto_actions must be 'none', 'approve' or 'safe'"},
		"secrets":      {minimal + "## Rules\n| rule | value |\n|---|---|\n| read_secret_contents | sometimes |\n", "read_secret_contents"},
		"scheduled":    {minimal + "## Rules\n| rule | value |\n|---|---|\n| scheduled_collection | hourly |\n", "scheduled_collection must be off, daily or hosts"},
		"remote view":  {minimal + "## Rules\n| rule | value |\n|---|---|\n| remote_view | lan |\n", "remote_view must be off or tailnet"},
		"unknown rule": {minimal + "## Rules\n| rule | value |\n|---|---|\n| be_nice | yes |\n", "unknown rule"},
		"cloud":        {minimal + "## Rules\n| rule | value |\n|---|---|\n| cloud_models | groq, gemini |\n", "cloud_models must be off or names from"},
		"jewel host":   {minimal + "## Crown jewels\n| id | host | kind | target |\n|---|---|---|---|\n| k | b | kernel | x |\n", "not in the Hosts table"},
		"jewel kind":   {minimal + "## Crown jewels\n| id | host | kind | target |\n|---|---|---|---|\n| k | a | magic | x |\n", "kind \"magic\""},
		"port":         {minimal + "## Expected listeners\n| host | port | proto |\n|---|---|---|\n| a | 99999 | tcp |\n", "port"},
		"cells":        {minimal + "| b | debian |\n", "cells"},
		"two tables":   {minimal + "\ntext\n| host | os | criticality |\n|---|---|---|\n| c | debian | low |\n", "more than one table"},
		"dup host":     {minimal + "| a | debian | low |\n", "listed twice"},
		"separator":    {"---\nenvironment: x\n---\n## Hosts\n| host | os | criticality |\n| a | debian | high |\n", "separator"},
	}
	for name, tc := range cases {
		_, err := Parse(tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
	c, err := Parse(minimal)
	if err != nil {
		t.Fatal(err)
	}
	if c.Rules.EPSSThreshold != 0.10 || c.Rules.MinOsquery != "5.23.1" || c.Hosts[0].Collector != "osquery" {
		t.Fatalf("defaults not applied: %+v", c.Rules)
	}
	// Unattended collection is off unless the charter turns it on.
	if c.Rules.RemoteView != "off" {
		t.Fatalf("remote_view defaults to %q, want off", c.Rules.RemoteView)
	}
	if c.Rules.ScheduledCollection != "off" {
		t.Errorf("scheduled_collection default = %q", c.Rules.ScheduledCollection)
	}
	if c, err = Parse(minimal + "## Rules\n| rule | value |\n|---|---|\n| scheduled_collection | Daily |\n"); err != nil || c.Rules.ScheduledCollection != "daily" {
		t.Errorf("scheduled_collection daily: %v %+v", err, c)
	}
}

func TestEscapedPipeAndBackticks(t *testing.T) {
	c, err := Parse(minimal + "## Crown jewels\n| id | host | kind | target |\n|---|---|---|---|\n| k | a | service | `a\\|b` |\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Jewels[0].Target != "a|b" {
		t.Fatalf("target = %q", c.Jewels[0].Target)
	}
}

// A model service on the internet is asked only when cloud_models names it.
func TestCloudModels(t *testing.T) {
	c, err := Parse(minimal)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Rules.CloudModels) != 0 || c.Rules.AllowsCloud("groq") {
		t.Fatalf("cloud_models defaults to %v, want none", c.Rules.CloudModels)
	}
	for v, want := range map[string]string{"off": "", "Groq": "groq", "groq, Claude": "groq anthropic", "openai github groq openai": "openai github groq"} {
		c, err := Parse(minimal + "## Rules\n| rule | value |\n|---|---|\n| cloud_models | " + v + " |\n")
		if err != nil {
			t.Fatalf("%q: %v", v, err)
		}
		if got := strings.Join(c.Rules.CloudModels, " "); got != want {
			t.Errorf("cloud_models %q = %q, want %q", v, got, want)
		}
	}
	c, _ = Parse(minimal + "## Rules\n| rule | value |\n|---|---|\n| cloud_models | anthropic |\n")
	if !c.Rules.AllowsCloud("anthropic") || c.Rules.AllowsCloud("groq") {
		t.Errorf("AllowsCloud with anthropic named: %v", c.Rules.CloudModels)
	}
}

// With follow there has to be a computer to follow.
func TestFollowsNobody(t *testing.T) {
	const follow = "## Rules\n| rule | value |\n|---|---|\n| self_update | follow |\n"
	hosts := func(rows string) *Charter {
		c, err := Parse("---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | collector |\n|---|---|---|---|\n" + rows + follow)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const pc, box, phone, lamp, cluster = "| pc | windows | high | |\n", "| box | linux | high | |\n", "| phone | android | low | adb |\n", "| lamp | linux | low | none |\n", "| pods | kubernetes | high | k8s |\n"
	for rows, want := range map[string]bool{pc: true, pc + box: false, pc + phone + lamp + cluster: true, pc + phone + box: false} {
		c := hosts(rows)
		for _, local := range []string{"pc", ""} {
			if got := c.FollowsNobody(local); got != want {
				t.Errorf("%q, local %q: %v", rows, local, got)
			}
		}
		c.Rules.SelfUpdate = "alone"
		if c.FollowsNobody("pc") {
			t.Error("a charter that says alone follows somebody")
		}
	}
}

// The two rules that let whitehat reach other hosts by itself are values the
// owner writes, and acting alone there needs acting alone here.
func TestReachRules(t *testing.T) {
	rules := func(rows string) string { return minimal + "## Rules\n| rule | value |\n|---|---|\n" + rows }
	c, err := Parse(rules("| scheduled_collection | hosts |\n| auto_actions | safe |\n| remote_fixes | alone |\n"))
	if err != nil || !c.Rules.ReadsHosts() || !c.Rules.CollectsAlone() || !c.Rules.RemoteAlone() || !c.Rules.FixesRemote() {
		t.Fatalf("hosts and alone: %v %+v", err, c)
	}
	c, err = Parse(rules("| scheduled_collection | daily |\n| auto_actions | safe |\n| remote_fixes | ssh |\n"))
	if err != nil || c.Rules.ReadsHosts() || !c.Rules.CollectsAlone() || c.Rules.RemoteAlone() || !c.Rules.FixesRemote() {
		t.Fatalf("daily and ssh widen nothing: %v %+v", err, c)
	}
	if c, err = Parse(minimal); err != nil || c.Rules.ReadsHosts() || c.Rules.CollectsAlone() || c.Rules.RemoteAlone() || c.Rules.FixesRemote() {
		t.Fatalf("the defaults reach nothing: %v %+v", err, c)
	}
	if _, err = Parse(rules("| auto_actions | approve |\n| remote_fixes | alone |\n")); err == nil || !strings.Contains(err.Error(), "needs auto_actions: safe") {
		t.Errorf("remote_fixes: alone without auto_actions: safe: %v", err)
	}
	// Keeping itself up to date is about whitehat's own files: it stands on its
	// own, and lets whitehat do nothing else.
	for _, rule := range []string{"alone", "follow"} {
		for _, acts := range []string{"safe", "approve", "none"} {
			if c, err = Parse(rules("| auto_actions | " + acts + " |\n| self_update | " + rule + " |\n")); err != nil || c.Rules.SelfUpdate != rule || c.Rules.AutoActions != acts {
				t.Errorf("self_update: %s with auto_actions: %s: %v", rule, acts, err)
			}
		}
	}
	if _, err = Parse(rules("| scheduled_collection | always |\n")); err == nil {
		t.Error("an unknown value of scheduled_collection was accepted")
	}
}

// The ssh column takes a host by name, by IPv4 and by IPv6 address, and says
// what is wrong with one it does not take.
func TestSSHColumn(t *testing.T) {
	hosts := func(ssh string) error {
		_, err := Parse("---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | " + ssh + " |\n\n" +
			"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n")
		return err
	}
	for _, good := range []string{"", "me@pc1.example", "me@192.0.2.5", "me@2001:db8::5"} {
		if err := hosts(good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
	for _, bad := range []string{"pc1", "2001:db8::5", "me@[2001:db8::5]", "me@fe80::5%eth0"} {
		if err := hosts(bad); err == nil || !strings.Contains(err.Error(), "IPv6 address (without brackets, and without a % part)") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
