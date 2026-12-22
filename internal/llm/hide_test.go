package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const hideSample = `Finding on pc-den (pc-den.lan): port 445 open on 192.168.1.20 and 100.101.102.103, ` +
	`reached from 203.0.113.9 and fe80::1c2b:3a4d. Card 3c:22:fb:01:02:03. ` +
	`Profile C:\Users\alice\AppData\Local\Temp, also "C:\\Users\\alice\\Desktop" in JSON. ` +
	`Account S-1-5-21-1111111111-2222222222-3333333333-1001 signed in as bob@example.com; ssh carol@192.168.1.30. ` +
	`Listening on 0.0.0.0:445, 127.0.0.1:11434 and [::1]:8080 and [::]:22.`

func TestHideHidesAndShows(t *testing.T) {
	msgs := []message{{"user", hideSample}}
	h := newHider(Private{Hosts: []string{"pc-den"}}, msgs)
	got := h.hide(hideSample)
	for _, private := range []string{"pc-den", "192.168.1.20", "100.101.102.103", "203.0.113.9", "fe80::1c2b:3a4d",
		"3c:22:fb:01:02:03", "alice", "S-1-5-21-1111111111", "bob@", "carol", "192.168.1.30"} {
		if strings.Contains(got, private) {
			t.Errorf("%q is still in %s", private, got)
		}
	}
	for _, kept := range []string{"0.0.0.0:445", "127.0.0.1:11434", "[::1]:8080", "[::]:22", "port 445", "example.com",
		"host-1", "host-1.lan", "lan-address-1", "tailnet-address-1", "internet-address-1", "lan-address-2", "mac-address-1", "sid-1", "user-1"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q is missing from %s", kept, got)
		}
	}
	if back := h.show(got); back != hideSample {
		t.Errorf("swapped back:\n%s\nwant:\n%s", back, hideSample)
	}
	// A stand-in the model made up is left alone.
	if s := h.show("host-9 and HOST-1"); s != "host-9 and pc-den" {
		t.Errorf("show = %q", s)
	}
}

func TestHideLeavesOrdinaryText(t *testing.T) {
	for _, s := range []string{
		`"installed":"17.0.21.1"`, "version 10.1.2.3", "build 1.2.3.4.5", "Java 8u511 and 3.13.1",
		"https://api.github.com/users/octocat", "com.android.internal.telephony", "host.docker.internal",
		"at 12:30:45 on 2026-12-12", "KB5048667", "C:\\Users\\Public\\Desktop and /home/root",
	} {
		h := newHider(Private{}, []message{{"user", s}})
		if got := h.hide(s); got != s {
			t.Errorf("hide(%q) = %q", s, got)
		}
	}
}

// A stand-in that is already in the text is never made, so swapping back
// cannot change what was there.
func TestHideAvoidsStandInsAlreadyThere(t *testing.T) {
	s := "host-1 is a label here; pc-den is the computer"
	h := newHider(Private{Hosts: []string{"pc-den"}}, []message{{"user", s}})
	got := h.hide(s)
	if !strings.Contains(got, "host-2 is the computer") || h.show(got) != s {
		t.Fatalf("hide = %q, show = %q", got, h.show(got))
	}
}

// What goes to a service carries stand-ins and a note; the reply comes back
// with the real names.
func TestCloudSendsStandIns(t *testing.T) {
	var sent string
	fakeProvider(t, "groq", func(w http.ResponseWriter, r *http.Request) {
		b, _ := json.Marshal(readBody(t, r)["messages"])
		sent = string(b)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"role": "assistant",
			"content": "Close port 445 on host-1 (lan-address-1) and check user-1's folder."}}}})
	})
	t.Setenv("GROQ_API_KEY", "k-test")
	opt := Options{Host: "groq", Model: "m", CloudOK: true, Private: Private{Hosts: []string{"pc-den"}}}
	got, err := Converse(context.Background(), opt, []Turn{{"user", `pc-den at 192.168.1.20 has C:\Users\alice\x open`}})
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"pc-den", "192.168.1.20", "alice"} {
		if strings.Contains(sent, private) {
			t.Errorf("%q was sent: %s", private, sent)
		}
	}
	if !strings.Contains(sent, "stand-ins") {
		t.Errorf("no note about stand-ins was sent: %s", sent)
	}
	if want := "Close port 445 on pc-den (192.168.1.20) and check alice's folder."; got != want {
		t.Errorf("reply = %q, want %q", got, want)
	}
}

func TestChain(t *testing.T) {
	t.Setenv("OLLAMA_HOST_URL", "")
	c := Chain("http://10.0.0.5:11434", "claude-sonnet-5-5@anthropic, mistral@local, llama-x@Groq, phi@http://10.0.0.6:11434, qwen, m@sha256:abc")
	var got []string
	for _, o := range c {
		got = append(got, o.Model+"|"+o.Host)
	}
	want := "claude-sonnet-5-5|anthropic mistral|http://10.0.0.5:11434 llama-x|groq phi|http://10.0.0.6:11434 qwen|http://10.0.0.5:11434 m@sha256:abc|http://10.0.0.5:11434"
	if strings.Join(got, " ") != want {
		t.Fatalf("Chain = %v\nwant    %s", got, want)
	}
	if c := Chain("groq", "mistral@local"); c[0].Host != DefaultOllama {
		t.Fatalf("local beside a service = %q", c[0].Host)
	}
	if len(Chain("x", " , ")) != 0 {
		t.Fatal("an empty list made models")
	}
	o := c[0]
	o.Backups = c[1:3]
	if d := Describe(o); d != "claude-sonnet-5-5, on Anthropic (Claude), on the internet; if it does not answer, mistral, on http://10.0.0.5:11434; then llama-x, on Groq, on the internet" {
		t.Fatalf("Describe = %q", d)
	}
}

// When the first model does not answer, the next is asked, and the person is
// told; when none answers, every reason is given.
func TestBackups(t *testing.T) {
	// Groq is refused before anything is sent (no cloud_models), so it needs
	// no test server; one would share 127.0.0.1 with the local model's.
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"role": "assistant", "content": "from the local model"}})
	}))
	defer local.Close()
	var warned strings.Builder
	was := Warn
	Warn = &warned
	t.Cleanup(func() { Warn = was })
	opt := Options{Host: "groq", Model: "g", Backups: []Options{{Host: local.URL, Model: "mistral"}}}
	got, err := Converse(context.Background(), opt, []Turn{{"user", "hi"}})
	if err != nil || got != "from the local model" {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(warned.String(), "g (Groq, on the internet) did not answer") || !strings.Contains(warned.String(), "asking mistral") {
		t.Fatalf("note %q", warned.String())
	}
	opt.Backups = []Options{{Host: "http://127.0.0.1:1", Model: "gone"}}
	if _, err := Converse(context.Background(), opt, []Turn{{"user", "hi"}}); err == nil ||
		!strings.Contains(err.Error(), "no model answered") || !strings.Contains(err.Error(), "cloud_models") || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("err = %v", err)
	}
}

// An address of a home network is hidden whatever word stands before it.
func TestHideAddressAfterVersionWord(t *testing.T) {
	for _, s := range []string{"update 192.168.1.20", "latest 100.100.1.2", "patch 172.16.4.4"} {
		h := newHider(Private{}, []message{{"user", s}})
		if got := h.hide(s); got == s {
			t.Errorf("hide(%q) left the address in", s)
		}
	}
}

// A number that stands as an address in one place is not sent as a version
// in another, whichever comes first and whichever message it is in.
func TestHideAddressKnownFromElsewhere(t *testing.T) {
	msgs := []message{
		{"user", "latest: 203.0.113.9 was seen again"},
		{"user", "the router answered from 203.0.113.9 twice"},
		{"user", "installed version 4.8.9.0 of the driver"},
	}
	h := newHider(Private{}, msgs)
	for _, m := range msgs[:2] {
		if got := h.hide(m.Content); strings.Contains(got, "203.0.113.9") {
			t.Errorf("hide(%q) = %q: the address is still there", m.Content, got)
		}
	}
	if got := h.hide(msgs[2].Content); got != msgs[2].Content {
		t.Errorf("a version that stands nowhere as an address was changed: %q", got)
	}
}

// A name of two letters is hidden; a word of two letters is not a name.
func TestHideShortNames(t *testing.T) {
	s := `The account jo signed in to it from the PC; C:\Users\jo\file and /home/me/x`
	h := newHider(Private{Hosts: []string{"pc"}, Users: []string{"jo", "me"}}, []message{{"user", s}})
	got := h.hide(s)
	if strings.Contains(got, "jo") {
		t.Errorf("the account of two letters is still there: %q", got)
	}
	if !strings.Contains(got, "to it from the PC") || !strings.Contains(got, "/home/me/x") {
		t.Errorf("ordinary words were hidden: %q", got)
	}
	if back := h.show(got); back != s {
		t.Errorf("show did not give the text back:\n%q\n%q", back, s)
	}
}
