package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"whitehat/internal/charter"
)

// The charter accepts exactly the services whitehat can ask.
func TestProvidersMatchCharter(t *testing.T) {
	var names []string
	for _, p := range Providers {
		names = append(names, p.Name)
	}
	if strings.Join(names, " ") != strings.Join(charter.CloudProviders, " ") {
		t.Fatalf("llm.Providers %v, charter.CloudProviders %v", names, charter.CloudProviders)
	}
}

func TestProviderFor(t *testing.T) {
	for where, want := range map[string]string{
		"groq": "groq", " Claude ": "anthropic", "anthropic": "anthropic", "github": "github",
		"https://api.groq.com/openai/v1": "groq", "https://api.anthropic.com": "anthropic",
		"http://127.0.0.1:11434": "", "http://192.168.1.20:11434": "", "": "", "gemini": "",
	} {
		p, ok := ProviderFor(where)
		if p.Name != want || ok != (want != "") {
			t.Errorf("ProviderFor(%q) = %q %v, want %q", where, p.Name, ok, want)
		}
	}
	if w := Where("groq"); w != "Groq, on the internet" {
		t.Errorf("Where(groq) = %q", w)
	}
	if w := Where("http://127.0.0.1:11434"); w != "this computer" {
		t.Errorf("Where(local) = %q", w)
	}
}

// fakeProvider points the provider named name at a test server for the
// length of the test.
func fakeProvider(t *testing.T, name string, h http.HandlerFunc) *int32 {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	for i := range Providers {
		if Providers[i].Name == name {
			was := Providers[i].Base
			Providers[i].Base = srv.URL + "/v1"
			t.Cleanup(func() { Providers[i].Base = was })
		}
	}
	var buf bytes.Buffer
	was := Warn
	Warn = &buf
	t.Cleanup(func() { Warn = was })
	warned.Delete("cloud:" + name)
	return &calls
}

func readBody(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	b, _ := io.ReadAll(r.Body)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("request body: %v: %s", err, b)
	}
	return m
}

// Without the charter's word nothing is sent, not even the key.
func TestCloudOffSendsNothing(t *testing.T) {
	calls := fakeProvider(t, "groq", func(w http.ResponseWriter, r *http.Request) {})
	t.Setenv("GROQ_API_KEY", "k-test")
	_, err := Converse(context.Background(), Options{Host: "groq", Model: "m"}, []Turn{{"user", "hi"}})
	if err == nil || !strings.Contains(err.Error(), "cloud_models rule must name groq") {
		t.Fatalf("err = %v", err)
	}
	if *calls != 0 {
		t.Fatalf("%d requests were sent", *calls)
	}
}

func TestCloudNeedsKeyAndModel(t *testing.T) {
	calls := fakeProvider(t, "groq", func(w http.ResponseWriter, r *http.Request) {})
	t.Setenv("GROQ_API_KEY", "")
	_, err := Converse(context.Background(), Options{Host: "groq", Model: "m", CloudOK: true}, []Turn{{"user", "hi"}})
	if err == nil || !strings.Contains(err.Error(), "GROQ_API_KEY is not set") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("GROQ_API_KEY", "k-test")
	if _, err = Converse(context.Background(), Options{Host: "groq", CloudOK: true}, []Turn{{"user", "hi"}}); err == nil || !strings.Contains(err.Error(), "-model") {
		t.Fatalf("err = %v", err)
	}
	if *calls != 0 {
		t.Fatalf("%d requests were sent", *calls)
	}
}

func TestCloudOpenAI(t *testing.T) {
	fakeProvider(t, "groq", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer k-test" {
			t.Errorf("request %s, auth %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		m := readBody(t, r)
		if m["model"] != "llama-x" || m["temperature"] != float64(0) || m["stream"] != false {
			t.Errorf("payload %v", m)
		}
		if rf, _ := m["response_format"].(map[string]any); rf["type"] != "json_object" {
			t.Errorf("response_format %v", m["response_format"])
		}
		if msgs, _ := m["messages"].([]any); len(msgs) != 2 {
			t.Errorf("messages %v", m["messages"])
		}
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"<think>x</think> {\"ok\":1}"}}]}`)
	})
	t.Setenv("GROQ_API_KEY", "k-test")
	got, err := Converse(context.Background(), Options{Host: "groq", Model: "llama-x", JSON: true, CloudOK: true}, []Turn{{"system", "s"}, {"user", "u"}})
	if err != nil || got != `{"ok":1}` {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(Warn.(*bytes.Buffer).String(), "Groq, on the internet") {
		t.Errorf("no note about where the findings went: %q", Warn.(*bytes.Buffer).String())
	}
}

func TestCloudAnthropic(t *testing.T) {
	fakeProvider(t, "anthropic", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("x-api-key") != "k-ant" || r.Header.Get("anthropic-version") == "" || r.Header.Get("Authorization") != "" {
			t.Errorf("request %s, headers %v", r.URL.Path, r.Header)
		}
		m := readBody(t, r)
		if m["system"] != "rules" || m["max_tokens"] == nil {
			t.Errorf("payload %v", m)
		}
		msgs, _ := m["messages"].([]any)
		if len(msgs) != 2 || msgs[0].(map[string]any)["content"] != "a\n\nb" {
			t.Errorf("turns of the same role are not joined: %v", msgs)
		}
		io.WriteString(w, `{"content":[{"type":"text","text":"Hello "},{"type":"text","text":"there"}]}`)
	})
	t.Setenv("ANTHROPIC_API_KEY", "k-ant")
	got, err := Converse(context.Background(), Options{Host: "claude", Model: "c", CloudOK: true},
		[]Turn{{"system", "rules"}, {"user", "a"}, {"user", "b"}, {"assistant", "c"}})
	if err != nil || got != "Hello there" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A model that does not take a fixed temperature or a JSON-only reply is
// asked once more without them.
func TestCloudRetriesPlain(t *testing.T) {
	var n int32
	fakeProvider(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		m := readBody(t, r)
		if atomic.AddInt32(&n, 1) == 1 {
			if m["temperature"] == nil {
				t.Errorf("first request without temperature: %v", m)
			}
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":{"message":"temperature is not supported"}}`)
			return
		}
		if m["temperature"] != nil || m["response_format"] != nil {
			t.Errorf("second request still tuned: %v", m)
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"fine"}}]}`)
	})
	t.Setenv("OPENAI_API_KEY", "k-o")
	got, err := Converse(context.Background(), Options{Host: "openai", Model: "o", JSON: true, CloudOK: true}, []Turn{{"user", "u"}})
	if err != nil || got != "fine" || n != 2 {
		t.Fatalf("got %q, %v after %d requests", got, err, n)
	}
}

// A refusal is told in the service's words, without the key.
func TestCloudRefusalHidesKey(t *testing.T) {
	fakeProvider(t, "openrouter", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":{"message":"bad key k-secret-123"}}`)
	})
	t.Setenv("OPENROUTER_API_KEY", "k-secret-123")
	_, err := Converse(context.Background(), Options{Host: "openrouter", Model: "o", CloudOK: true}, []Turn{{"user", "u"}})
	if err == nil || strings.Contains(err.Error(), "k-secret-123") || !strings.Contains(err.Error(), "OPENROUTER_API_KEY") {
		t.Fatalf("err = %v", err)
	}
}

// A redirect is not followed, so the key never reaches another host.
func TestCloudNoRedirect(t *testing.T) {
	var elsewhere int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&elsewhere, 1) }))
	defer other.Close()
	fakeProvider(t, "anthropic", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	})
	t.Setenv("ANTHROPIC_API_KEY", "k-ant")
	_, err := Converse(context.Background(), Options{Host: "anthropic", Model: "c", CloudOK: true}, []Turn{{"user", "u"}})
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") || elsewhere != 0 {
		t.Fatalf("err = %v, requests elsewhere %d", err, elsewhere)
	}
}
