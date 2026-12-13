package main

import (
	"path/filepath"
	"strings"
	"time"

	"whitehat/internal/charter"
	"whitehat/internal/llm"
	"whitehat/internal/snapshot"
)

// whereHelp is the help text of every -ollama flag.
const whereHelp = "where the model answers: an Ollama address, or a service on the internet asked with your own key (groq, openrouter, openai, github or anthropic), which the charter's cloud_models rule must name. -model may also list backups, each as name@where: claude-sonnet-5-5@anthropic, mistral@local"

// modelAt builds the options for asking the models in model (llm.Chain) at
// "where". A service on the internet is asked only when the charter's
// cloud_models rule names it: with no charter, or one that does not name
// it, that model is refused before anything is sent (internal/llm) and the
// next in the list is asked.
func modelAt(c *charter.Charter, where, model string) llm.Options {
	return modelFor("", c, where, model)
}

// modelIn is modelAt with the charter of the environment folder env, read
// now, so that a rule changed while the page is open counts at once. The
// names its inventories report are hidden from a service on the internet too.
func modelIn(env, where, model string) llm.Options {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		c = nil
	}
	return modelFor(env, c, where, model)
}

// modelFor is modelAt with the environment folder env ("" for none), whose
// inventories name more computers and accounts to hide.
func modelFor(env string, c *charter.Charter, where, model string) llm.Options {
	chain := llm.Chain(where, model)
	if len(chain) == 0 {
		return llm.Options{Host: where, Model: model}
	}
	cloud := false
	for i := range chain {
		if p, ok := llm.ProviderFor(chain[i].Host); ok {
			cloud = true
			chain[i].CloudOK = c != nil && c.Rules.AllowsCloud(p.Name)
		}
	}
	opt := chain[0]
	opt.Backups = chain[1:]
	if cloud {
		opt.Private = privateNames(env, c)
	}
	return opt
}

// privateNames gathers the names a service on the internet should not see:
// the charter's computers, the accounts it reaches them with, its owner and
// the environment's name, and from the latest inventories each computer's
// own name, its ID and the accounts that have a home folder.
func privateNames(env string, c *charter.Charter) llm.Private {
	var p llm.Private
	if c != nil {
		p.Others = append(p.Others, c.Owner, c.Environment)
		for _, h := range c.Hosts {
			p.Hosts = append(p.Hosts, h.Name)
			if u, host, ok := strings.Cut(h.SSH, "@"); ok {
				p.Users = append(p.Users, u)
				p.Hosts = append(p.Hosts, host)
			}
		}
	}
	if env == "" {
		return p
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), time.Now().UTC())
	for _, s := range snaps {
		p.Hosts = append(p.Hosts, s.Host, s.First("system_info")["hostname"])
		p.Others = append(p.Others, s.First("system_info")["uuid"])
		p.Users = append(p.Users, s.Collector.User)
		for _, row := range s.Tables["users"].Rows {
			home := strings.ToLower(strings.ReplaceAll(row["directory"], `\`, "/"))
			if strings.Contains(home, "/users/") || strings.HasPrefix(home, "/home/") {
				p.Users = append(p.Users, row["username"])
			}
		}
	}
	return p
}

// cloudNames is the rule cloud_models as the charter would write it.
func cloudNames(names []string) string {
	if len(names) == 0 {
		return "off"
	}
	return strings.Join(names, ", ")
}
