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
		"scheduled":    {minimal + "## Rules\n| rule | value |\n|---|---|\n| scheduled_collection | hourly |\n", "scheduled_collection must be off or daily"},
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
