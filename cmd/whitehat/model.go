package main

import (
	"path/filepath"
	"strings"

	"whitehat/internal/charter"
	"whitehat/internal/llm"
)

// whereHelp is the help text of every -ollama flag.
const whereHelp = "where the model answers: an Ollama address, or a service on the internet asked with your own key (groq, openrouter, openai, github or anthropic), which the charter's cloud_models rule must name"

// modelAt builds the options for asking a model at "where". A service on the
// internet is asked only when the charter's cloud_models rule names it: with
// no charter, or one that does not name it, the request is refused before
// anything is sent (internal/llm).
func modelAt(c *charter.Charter, where, model string) llm.Options {
	opt := llm.Options{Host: where, Model: model}
	if p, ok := llm.ProviderFor(where); ok && c != nil {
		opt.CloudOK = c.Rules.AllowsCloud(p.Name)
	}
	return opt
}

// modelIn is modelAt with the charter of the environment folder env, read
// now, so that a rule changed while the page is open counts at once.
func modelIn(env, where, model string) llm.Options {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		c = nil
	}
	return modelAt(c, where, model)
}

// cloudNames is the rule cloud_models as the charter would write it.
func cloudNames(names []string) string {
	if len(names) == 0 {
		return "off"
	}
	return strings.Join(names, ", ")
}
