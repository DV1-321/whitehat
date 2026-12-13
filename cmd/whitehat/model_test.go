package main

import (
	"strings"
	"testing"

	"whitehat/internal/charter"
)

// A service on the internet may be asked only when the charter names it.
func TestModelAt(t *testing.T) {
	c := &charter.Charter{}
	c.Rules.CloudModels = []string{"groq"}
	if !modelAt(c, "groq", "m").CloudOK {
		t.Error("groq is named, yet refused")
	}
	if modelAt(c, "openai", "m").CloudOK || modelAt(c, "https://api.openai.com/v1", "m").CloudOK {
		t.Error("openai is not named, yet allowed")
	}
	if modelAt(nil, "groq", "m").CloudOK {
		t.Error("no charter, yet allowed")
	}
	if o := modelIn(t.TempDir(), "groq", "m"); o.CloudOK {
		t.Error("a folder without a charter allowed groq")
	}
	if o := modelAt(c, "http://127.0.0.1:11434", "m"); o.CloudOK || o.Host != "http://127.0.0.1:11434" || o.Model != "m" {
		t.Errorf("local model options: %+v", o)
	}
}

// A list asks each model in turn, each allowed by the charter on its own, and
// only a list with a service in it gathers names to hide.
func TestModelList(t *testing.T) {
	c := &charter.Charter{Owner: "Pat Doe", Environment: "lab-env"}
	c.Rules.CloudModels = []string{"anthropic"}
	c.Hosts = []charter.Host{{Name: "pc-den", SSH: "pat@pc-den.lan"}, {Name: "nas-1"}}
	o := modelAt(c, "http://127.0.0.1:11434", "claude-sonnet-5-5@anthropic, mistral@local, llama-x@groq")
	if o.Host != "anthropic" || o.Model != "claude-sonnet-5-5" || !o.CloudOK || len(o.Backups) != 2 {
		t.Fatalf("first: %+v", o)
	}
	if b := o.Backups[0]; b.Host != "http://127.0.0.1:11434" || b.Model != "mistral" || b.CloudOK {
		t.Errorf("second: %+v", b)
	}
	if b := o.Backups[1]; b.Host != "groq" || b.CloudOK {
		t.Errorf("groq is not named, yet: %+v", b)
	}
	got := strings.Join(append(append(o.Private.Hosts, o.Private.Users...), o.Private.Others...), " ")
	if got != "pc-den pc-den.lan nas-1 pat Pat Doe lab-env" {
		t.Errorf("names to hide: %q", got)
	}
	if l := modelAt(c, "http://127.0.0.1:11434", "mistral"); len(l.Private.Hosts) != 0 || len(l.Backups) != 0 {
		t.Errorf("a local model gathered names: %+v", l)
	}
}
