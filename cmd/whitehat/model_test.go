package main

import (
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
