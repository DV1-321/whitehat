package llm

import (
	"fmt"
	"os"
	"strings"
)

// DefaultOllama is where a model on this computer answers unless told
// otherwise.
const DefaultOllama = "http://127.0.0.1:11434"

// Chain reads a list of models, best first, each tried when the one before
// it does not answer: "claude-sonnet-5-5@anthropic, mistral@local,
// llama-3.3-70b-versatile@groq". After @ comes where the model answers: a
// service's name, an Ollama address, or local (or ollama) for the Ollama on
// where, or on this computer when where is a service. An entry without @
// answers at where, so a single name works as it always did. A name with an
// @ that is none of these (an Ollama digest, name@sha256:...) is kept whole.
func Chain(where, models string) []Options {
	var out []Options
	for _, e := range strings.Split(models, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		at := where
		if i := strings.LastIndex(e, "@"); i > 0 {
			if w, ok := chainWhere(where, strings.TrimSpace(e[i+1:])); ok {
				e, at = strings.TrimSpace(e[:i]), w
			}
		}
		out = append(out, Options{Host: at, Model: e})
	}
	return out
}

func chainWhere(where, w string) (string, bool) {
	low := strings.ToLower(w)
	switch {
	case low == "local" || low == "ollama":
		if _, cloud := ProviderFor(where); !cloud && where != "" {
			return where, true
		}
		if h := strings.TrimSpace(os.Getenv("OLLAMA_HOST_URL")); h != "" {
			return h, true
		}
		return DefaultOllama, true
	case strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://"):
		return w, true
	}
	if _, ok := ProviderFor(low); ok {
		return low, true
	}
	return "", false
}

// Describe says in words which model answers and which stand behind it:
// "claude-sonnet-5-5, on Anthropic (Claude), on the internet; if it does not
// answer, mistral, on this computer".
func Describe(opt Options) string {
	one := func(o Options) string { return o.Model + ", on " + Where(o.Host) }
	s := one(opt)
	for i, b := range opt.Backups {
		if i == 0 {
			s += "; if it does not answer, " + one(b)
		} else {
			s += "; then " + one(b)
		}
	}
	return s
}

// label names a model and where it answers, for notes.
func label(o Options) string { return fmt.Sprintf("%s (%s)", o.Model, Where(o.Host)) }
