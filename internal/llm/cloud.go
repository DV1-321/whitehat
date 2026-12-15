package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// Provider is a model service on the internet that answers with the
// person's own key. whitehat holds no key of its own: the key is read from
// the person's environment when a request is made, is sent only to that
// service, and is never written down or printed.
//
// What the model reads is drawn from the inventories (programs, settings,
// findings), so using a provider sends that to the provider. Computer names,
// account names and addresses are swapped for stand-ins first (hide.go).
// No provider is used unless the charter's cloud_models rule names it
// (internal/charter), and every run says where the findings went.
type Provider struct {
	Name   string // as written in -ollama and in the charter, e.g. groq
	Title  string // as shown to people, e.g. Groq
	Base   string // the address the paths below are added to
	KeyEnv string // the environment variable that holds the person's key
	// Anthropic marks the Messages API; every other provider speaks the
	// OpenAI chat completions API.
	Anthropic bool
}

// Providers are the services whitehat can ask. The charter package keeps
// the same names (charter.CloudProviders); a test keeps the two in step.
var Providers = []Provider{
	{Name: "groq", Title: "Groq", Base: "https://api.groq.com/openai/v1", KeyEnv: "GROQ_API_KEY"},
	{Name: "openrouter", Title: "OpenRouter", Base: "https://openrouter.ai/api/v1", KeyEnv: "OPENROUTER_API_KEY"},
	{Name: "openai", Title: "OpenAI", Base: "https://api.openai.com/v1", KeyEnv: "OPENAI_API_KEY"},
	{Name: "github", Title: "GitHub Models", Base: "https://models.github.ai/inference", KeyEnv: "GITHUB_TOKEN"},
	{Name: "anthropic", Title: "Anthropic (Claude)", Base: "https://api.anthropic.com/v1", KeyEnv: "ANTHROPIC_API_KEY", Anthropic: true},
}

// ProviderFor reports which provider "where" names: a provider's name
// ("claude" is taken for anthropic), or an address on one of their hosts, so
// that writing the address out does not step around the charter.
func ProviderFor(where string) (Provider, bool) {
	w := strings.ToLower(strings.TrimSpace(where))
	if w == "claude" {
		w = "anthropic"
	}
	host := ""
	if u, err := url.Parse(w); err == nil {
		host = strings.TrimSuffix(u.Hostname(), ".") // "api.example.com." is the same host
	}
	for _, p := range Providers {
		if w == p.Name {
			return p, true
		}
		if pu, _ := url.Parse(p.Base); host != "" && pu != nil && host == pu.Hostname() {
			return p, true
		}
	}
	return Provider{}, false
}

// Where says in words where a model at "where" runs, for the page and for
// messages: "Groq, on the internet", "this computer" or the address.
func Where(where string) string {
	if p, ok := ProviderFor(where); ok {
		return p.Title + ", on the internet"
	}
	if !Away(where) {
		return "this computer"
	}
	return where
}

// cloudKey reads the person's key for p, or says plainly what is missing.
func cloudKey(p Provider) (string, error) {
	k := strings.TrimSpace(os.Getenv(p.KeyEnv))
	if k == "" {
		return "", fmt.Errorf("%s needs your own key, and %s is not set for this account. Get a key from %s, then set it for your account (see whitehat's README, \"Models on the internet\")", p.Title, p.KeyEnv, p.Title)
	}
	return k, nil
}

// cloudChat sends the conversation to p and returns the reply's text. A
// request the service refuses as malformed (HTTP 400) is sent once more
// without the settings some models do not take: a fixed temperature and a
// JSON-only reply. The reply is read the same way either way
// (ParseObject), so the second request loses nothing whitehat relies on.
func cloudChat(ctx context.Context, opt Options, p Provider, msgs []message) (string, error) {
	if !opt.CloudOK {
		return "", fmt.Errorf("asking %s is off. The model would read findings drawn from your inventories, so the charter's cloud_models rule must name %s first", p.Title, p.Name)
	}
	key, err := cloudKey(p)
	if err != nil {
		return "", err
	}
	if opt.Model == "" {
		return "", fmt.Errorf("name the %s model to ask with -model", p.Title)
	}
	warnCloud(p)
	h := newHider(opt.Private, msgs)
	sent := h.hideAll(msgs)
	reply, status, err := cloudOnce(ctx, opt, p, key, sent, true)
	if status == http.StatusBadRequest {
		reply, _, err = cloudOnce(ctx, opt, p, key, sent, false)
	}
	return h.show(reply), err
}

func cloudOnce(ctx context.Context, opt Options, p Provider, key string, msgs []message, tuned bool) (string, int, error) {
	path, payload := "/chat/completions", openAIPayload(opt, msgs, tuned)
	if p.Anthropic {
		path, payload = "/messages", anthropicPayload(opt, msgs, tuned)
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Base+path, bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.Anthropic {
		req.Header.Set("x-api-key", key)
		req.Header.Set("anthropic-version", "2023-06-01")
	} else {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	// A redirect is not followed: the key would go with it, and Go passes a
	// header such as x-api-key on to another host.
	client := *opt.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("%s could not be reached: %w", p.Title, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, cloudRefusal(p, resp.StatusCode, b, key)
	}
	text, err := cloudText(p, b)
	return text, resp.StatusCode, err
}

func openAIPayload(opt Options, msgs []message, tuned bool) map[string]any {
	payload := map[string]any{"model": opt.Model, "messages": msgs, "stream": false}
	if tuned {
		payload["temperature"] = 0
		if opt.JSON {
			payload["response_format"] = map[string]string{"type": "json_object"}
		}
	}
	return payload
}

// anthropicPayload puts the system messages where the Messages API wants
// them and joins turns of the same role, which that API does not accept one
// after another.
func anthropicPayload(opt Options, msgs []message, tuned bool) map[string]any {
	var system []string
	var turns []message
	for _, m := range msgs {
		if m.Role == "system" {
			system = append(system, m.Content)
			continue
		}
		if n := len(turns); n > 0 && turns[n-1].Role == m.Role {
			turns[n-1].Content += "\n\n" + m.Content
			continue
		}
		turns = append(turns, m)
	}
	if len(turns) > 0 && turns[0].Role != "user" {
		turns = append([]message{{"user", "Begin."}}, turns...)
	}
	payload := map[string]any{"model": opt.Model, "max_tokens": 4096, "messages": turns}
	if len(system) > 0 {
		payload["system"] = strings.Join(system, "\n\n")
	}
	if tuned {
		payload["temperature"] = 0
	}
	return payload
}

func cloudText(p Provider, b []byte) (string, error) {
	if p.Anthropic {
		var out struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			return "", fmt.Errorf("%s's answer could not be read", p.Title)
		}
		var sb strings.Builder
		for _, c := range out.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		return sb.String(), nil
	}
	var out struct {
		Choices []struct {
			Message message `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(b, &out); err != nil || len(out.Choices) == 0 {
		return "", fmt.Errorf("%s's answer could not be read", p.Title)
	}
	return out.Choices[0].Message.Content, nil
}

// cloudRefusal says why the service said no, in its own words where it gave
// some. The key never appears, even if a service were to repeat it back.
func cloudRefusal(p Provider, status int, b []byte, key string) error {
	var out struct {
		Error json.RawMessage `json:"error"`
	}
	said := ""
	if json.Unmarshal(b, &out) == nil && len(out.Error) > 0 {
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(out.Error, &e) == nil && e.Message != "" {
			said = e.Message
		} else if json.Unmarshal(out.Error, &said) != nil {
			said = ""
		}
	}
	if said == "" {
		said = string(b)
	}
	said = clip(strings.ReplaceAll(strings.TrimSpace(said), key, "(your key)"), 300)
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%s did not accept the key in %s (HTTP %d): %s", p.Title, p.KeyEnv, status, said)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%s says too many requests for now (HTTP 429); try again later: %s", p.Title, said)
	}
	return fmt.Errorf("%s said no (HTTP %d): %s", p.Title, status, said)
}

// warnCloud says once per provider, per run, where the findings are going.
func warnCloud(p Provider) {
	if _, done := warned.LoadOrStore("cloud:"+p.Name, true); done {
		return
	}
	fmt.Fprintf(Warn, "whitehat: note: the model is at %s, on the internet. Findings drawn from your inventories are sent there under your own key, with computer names, account names and addresses swapped for stand-ins; what %s keeps is set by its terms.\n", p.Title, p.Title)
}
