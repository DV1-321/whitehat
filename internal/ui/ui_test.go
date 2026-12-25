package ui

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/auth"
	"whitehat/internal/decide"
	"whitehat/internal/fix"
	"whitehat/internal/isolate"
	"whitehat/internal/recheck"
	"whitehat/internal/testutil"
)

const host = "127.0.0.1:4999"

// noSignin answers the first-run question for a test that is about something
// else: use the page without sign-in. signin_test.go covers the question.
func noSignin(s *Server) {
	if st, err := auth.Load(s.Env); err == nil && !st.Decided() {
		auth.Skip(s.Env)
	}
}

// keyPath is the path as the browser asks for it: with the page's key, except
// the address that hands the token in.
func keyPath(s *Server, path string) string {
	if strings.HasPrefix(path, "/?t=") {
		return path
	}
	return s.pre() + path
}

// plain takes the key out of a page, so a test reads the links as the
// templates wrote them. TestPageKey looks at the key itself.
func plain(s *Server, page string) string { return strings.ReplaceAll(page, s.pre(), "") }

func plainHeader(s *Server, h http.Header) http.Header {
	for _, k := range []string{"Location", "Refresh"} {
		if v := h.Get(k); v != "" {
			h.Set(k, plain(s, v))
		}
	}
	return h
}

func do(t *testing.T, s *Server, method, path string, change func(r *http.Request)) (int, string, http.Header) {
	t.Helper()
	noSignin(s)
	r := httptest.NewRequest(method, "http://"+host+keyPath(s, path), nil)
	r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: s.pass()})
	if method == http.MethodPost {
		r.Header.Set("Origin", "http://"+host)
	}
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Code, plain(s, string(b)), plainHeader(s, w.Result().Header)
}

func TestUI(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	os.WriteFile(filepath.Join(env, "reports", "a-report.md"), []byte("# hello\n"), 0o640)
	os.WriteFile(filepath.Join(env, "secret.md"), []byte("outside reports\n"), 0o640)
	var ran [][]string
	stopped := make(chan bool, 1)
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run: func(_ context.Context, args []string) (string, error) {
			ran = append(ran, args)
			return "<b>out</b>", nil
		},
		Stop: func() { stopped <- true }}

	// Without the token there is nothing to see or press.
	noCookie := func(r *http.Request) { r.Header.Del("Cookie") }
	if code, _, _ := do(t, s, "GET", "/", noCookie); code != http.StatusForbidden {
		t.Errorf("no cookie: %d", code)
	}
	if code, _, _ := do(t, s, "GET", "/?t=wrong", noCookie); code != http.StatusForbidden {
		t.Errorf("wrong token: %d", code)
	}
	code, _, hdr := do(t, s, "GET", "/?t=tok", noCookie)
	if code != http.StatusSeeOther || !strings.Contains(hdr.Get("Set-Cookie"), "SameSite=Strict") {
		t.Errorf("token exchange: %d %q", code, hdr.Get("Set-Cookie"))
	}
	// A request that names another host (DNS rebinding) is refused.
	if code, _, _ := do(t, s, "GET", "/", func(r *http.Request) { r.Host = "evil.example:4999" }); code != http.StatusForbidden {
		t.Errorf("foreign host: %d", code)
	}

	// The page works before any assessment exists, and offers every button.
	code, page, hdr := do(t, s, "GET", "/", nil)
	if code != 200 || !strings.Contains(page, "No assessment yet") || !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("page: %d", code)
	}
	// Browsers send "Origin: null" on a form post under a no-referrer policy,
	// which would make every button fail the Origin check.
	if hdr.Get("Referrer-Policy") != "same-origin" || !strings.Contains(page, `name="referrer" content="same-origin"`) {
		t.Error("the live page must use the same-origin referrer policy")
	}
	for _, a := range Actions() {
		if !strings.Contains(page, `action="/run/`+a.ID+`#tools"`) {
			t.Errorf("no button for %s", a.ID)
		}
	}
	if strings.Count(page, "<script") != 1 || !strings.Contains(page, `<script src="/live.js" data-stamp="`) {
		t.Error("the live page has a script other than its own")
	}

	// A button press must come from this page.
	for _, origin := range []string{"", "http://evil.example", "null"} {
		code, _, _ := do(t, s, "POST", "/run/doctor", func(r *http.Request) { r.Header.Set("Origin", origin) })
		if code != http.StatusForbidden {
			t.Errorf("origin %q: %d", origin, code)
		}
	}
	if len(ran) != 0 {
		t.Fatalf("a refused request ran %v", ran)
	}
	code, page, _ = do(t, s, "POST", "/run/doctor", nil)
	if code != 200 || len(ran) != 1 || strings.Join(ran[0], " ") != "doctor -env "+env+" -data D" {
		t.Fatalf("doctor: %d %v", code, ran)
	}
	if !strings.Contains(page, "&lt;b&gt;out&lt;/b&gt;") || strings.Contains(page, "<b>out</b>") {
		t.Error("command output was not escaped")
	}
	// Only the compiled-in actions exist, and none of them collects or scans.
	if code, _, _ := do(t, s, "POST", "/run/collect", nil); code != http.StatusNotFound {
		t.Errorf("unknown action: %d", code)
	}
	if code, _, _ := do(t, s, "GET", "/run/doctor", nil); code != http.StatusNotFound {
		t.Errorf("GET must not run an action: %d", code)
	}
	for _, a := range actions {
		if a.args == nil {
			continue
		}
		if cmd := a.args(s)[0]; cmd == "collect" || cmd == "scan" || cmd == "init" {
			t.Errorf("button %s runs %s", a.ID, cmd)
		}
	}
	if code, page, _ := do(t, s, "POST", "/run/collect-help", nil); code != 200 || !strings.Contains(page, "whitehat collect") || len(ran) != 1 {
		t.Errorf("collect-help: %d ran=%d", code, len(ran))
	}

	// Reports are served as plain text; nothing outside reports/ is.
	if code, body, hdr := do(t, s, "GET", "/a-report.md", nil); code != 200 || body != "# hello\n" || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") {
		t.Errorf("report file: %d %q", code, body)
	}
	for _, p := range []string{"/..%2Fsecret.md", "/../secret.md", "/secret.md", "/a-report.html", "/CHARTER.md"} {
		if code, body, _ := do(t, s, "GET", p, nil); code == 200 && strings.Contains(body, "outside") {
			t.Errorf("%s was served", p)
		}
	}

	// Emergency stop: refused unless the charter allows it; then it takes a
	// second press before anything is started elevated.
	var elevated [][]string
	s.Elevate = func(args []string) error { elevated = append(elevated, args); return nil }
	rules := func(extra string) {
		b, err := os.ReadFile(filepath.Join(testutil.Root(), "testdata", "env", "CHARTER.md"))
		if err != nil {
			t.Fatal(err)
		}
		const row = "| auto_actions | none |\n"
		os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(strings.Replace(string(b), row, row+extra, 1)), 0o640)
	}
	oManual := manual
	defer func() { manual = oManual }()
	manual = func() error { return nil }
	rules("")
	for _, id := range []string{"emergency", "emergency-confirm"} {
		if _, page, _ := do(t, s, "POST", "/run/"+id, nil); !strings.Contains(page, "switched off for this environment") || len(elevated) != 0 {
			t.Fatalf("%s without the charter rule: elevated=%v", id, elevated)
		}
	}
	// Fix protections follows the charter's auto_actions rule the same way.
	for _, id := range []string{"protect-fix", "protect-fix-confirm"} {
		if _, page, _ := do(t, s, "POST", "/run/"+id, nil); !strings.Contains(page, "may only report on this computer") || len(elevated) != 0 {
			t.Fatalf("%s under auto_actions none: elevated=%v", id, elevated)
		}
	}
	b, _ := os.ReadFile(filepath.Join(env, "CHARTER.md"))
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(strings.Replace(string(b), "| auto_actions | none |", "| auto_actions | approve |", 1)), 0o640)
	if _, page, _ := do(t, s, "POST", "/run/protect-fix", nil); !strings.Contains(page, `action="/run/protect-fix-confirm"`) || len(elevated) != 0 {
		t.Fatalf("first press must only ask: elevated=%v", elevated)
	}
	do(t, s, "POST", "/run/protect-fix-confirm", nil)
	if len(elevated) != 1 || strings.Join(elevated[0], " ") != "remediate -apply -yes -env "+env+" -pause" {
		t.Fatalf("fix confirm: %v", elevated)
	}
	elevated = nil

	rules("| emergency_isolation | allowed |\n")
	if _, page, _ := do(t, s, "POST", "/run/emergency", nil); !strings.Contains(page, `action="/run/emergency-confirm"`) || len(elevated) != 0 {
		t.Fatalf("first press must only ask: elevated=%v", elevated)
	}
	if strings.Contains(page, `action="/run/emergency-confirm"`) {
		t.Error("the confirm step must not be a standing button")
	}
	// Where whitehat cannot do it, it says at once what to do by hand.
	manual = func() error { return errors.New("pull the cable yourself") }
	for _, id := range []string{"emergency", "emergency-confirm"} {
		if _, page, _ := do(t, s, "POST", "/run/"+id, nil); !strings.Contains(page, "pull the cable yourself") || len(elevated) != 0 {
			t.Fatalf("%s where it cannot be done: elevated=%v", id, elevated)
		}
	}
	manual = func() error { return nil }
	do(t, s, "POST", "/run/emergency-confirm", nil)
	if len(elevated) != 1 || strings.Join(elevated[0], " ") != "isolate -yes -env "+env+" -pause" {
		t.Fatalf("confirm: %v", elevated)
	}
	if _, page, _ := do(t, s, "POST", "/run/reconnect", nil); !strings.Contains(page, "nothing to undo") || len(elevated) != 1 {
		t.Errorf("reconnect with no isolation recorded: %v", elevated)
	}
	defer isolate.KeepIn(env)()
	os.WriteFile(filepath.Join(env, "isolation.json"), []byte(`{"active":true,"at":"2026-12-01T12:00:00Z","adapters":[5]}`), 0o640)
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, "cut off the network by an emergency stop") {
		t.Error("an active isolation is not shown")
	}
	// The record may be out of date, so it does not refuse the next stop.
	if _, page, _ := do(t, s, "POST", "/run/emergency", nil); !strings.Contains(page, `action="/run/emergency-confirm"`) || !strings.Contains(page, "To undo that, use Reconnect") || len(elevated) != 1 {
		t.Errorf("the stop under an active record: elevated=%v", elevated)
	}
	do(t, s, "POST", "/run/reconnect", nil)
	if len(elevated) != 2 || elevated[1][1] != "-undo" {
		t.Errorf("reconnect: %v", elevated)
	}

	// An adapter that was not plugged in at the last undo can be reconnected.
	os.WriteFile(filepath.Join(env, "isolation.json"), []byte(`{"active":false,"at":"2026-12-01T12:00:00Z","missing":[{"index":5,"name":"Dock"}]}`), 0o640)
	do(t, s, "POST", "/run/reconnect", nil)
	if len(elevated) != 3 || elevated[2][1] != "-undo" {
		t.Errorf("reconnect for a missing adapter: %v", elevated)
	}

	if code, _, _ := do(t, s, "POST", "/run/stop", nil); code != 200 || !<-stopped {
		t.Error("stop did not stop")
	}
}

func TestFixButtons(t *testing.T) {
	env := t.TempDir()
	os.MkdirAll(filepath.Join(env, "reports"), 0o750)
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | ssh |\n|---|---|---|---|\n| here | windows | high | |\n| there | windows | high | me@100.64.0.9 |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n| auto_actions | approve |\n| remote_fixes | ssh |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	findings := `{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[` +
		`{"key":"events/there/service-path","host":"there","severity":"high","title":"odd service","fixes":[{"kind":"service-disable","target":"Odd Service"}]},` +
		`{"key":"banner/there","host":"there","severity":"info","title":"no banner"}]}`
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(findings), 0o640)
	var ran, elevated [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run: func(_ context.Context, args []string) (string, error) {
			ran = append(ran, args)
			return "[fixed] x", nil
		},
		Elevate: func(args []string) error { elevated = append(elevated, args); return nil },
		Async:   func(f func()) { f() }}

	// A finding with a built-in fix gets the button; without a model the
	// other one gets none.
	_, page, _ := do(t, s, "GET", "/", nil)
	if !strings.Contains(page, `action="/run/fix/events/there/service-path#findings"`) || strings.Contains(page, "/run/propose/") {
		t.Fatal("the Fix button is missing, or a Draft button is shown without a model")
	}
	var code int
	// One press starts "whitehat fix" with a fixed argument list: the fix
	// only disables, and can be undone. The host is not this computer, so it
	// runs here (over SSH), not elevated, in the background; the browser is
	// sent to the page, which shows how it went.
	if code, _, hdr := do(t, s, "POST", "/run/fix/events/there/service-path", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/" ||
		len(elevated) != 0 || len(ran) != 1 || strings.Join(ran[0], " ") != "fix -env "+env+" -key events/there/service-path -yes -progress" {
		t.Errorf("apply: %d ran %v elevated %v", code, ran, elevated)
	}
	if _, page, _ := do(t, s, "GET", "/", nil); !strings.Contains(page, `<progress max="100" value="100">`) || !strings.Contains(page, "[fixed] x") ||
		!strings.Contains(page, `action="/run/progress-close"`) || strings.Contains(page, `http-equiv="refresh"`) {
		t.Errorf("the page does not show how the fix ended")
	}
	// Nothing but a finding's key gets that far, and a press from another
	// site gets nowhere.
	for _, path := range []string{"/run/fix-go/..%2F..%2Fx", "/run/fix-go/events/there/x;calc", "/run/fix-go/", "/run/propose-go/0000000000000000", "/run/other/thing"} {
		if code, _, _ := do(t, s, "POST", path, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _, _ := do(t, s, "POST", "/run/fix-go/events/there/service-path", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }); code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", code)
	}
	if code, page, _ := do(t, s, "POST", "/run/propose/banner/there", nil); code != 200 || !strings.Contains(page, "No local model") {
		t.Errorf("draft without a model: %d", code)
	}
	if len(ran) != 1 {
		t.Errorf("more ran than was approved: %v", ran)
	}

	// Investigate: no button and no action without a model.
	if strings.Contains(page, "/run/investigate/") {
		t.Error("an Investigate button is shown without a model")
	}
	if code, page, _ := do(t, s, "POST", "/run/investigate/banner/there", nil); code != 200 || !strings.Contains(page, "No local model") {
		t.Errorf("investigate without a model: %d", code)
	}
	// With one, every finding gets the button. Pressing it shows the text and
	// runs nothing; a fix the model chose needs a second press, which starts
	// "whitehat fix" with the proposal's ID and hash and nothing else.
	var asked []string
	choice := &fix.Proposal{ID: "00000000000000aa", Key: "banner/there", Host: "there", Kind: "signin-notice", Target: "default", SHA256: "abc"}
	s.Investigate = func(_ context.Context, key, _ string) (string, *fix.Proposal, *fix.Plan, error) {
		asked = append(asked, key)
		p, err := fix.For(env, key, "")
		if key != "banner/there" {
			return "<i>looked</i> into it", nil, p, err
		}
		return "looked into it", choice, p, err
	}
	_, page, _ = do(t, s, "GET", "/", nil)
	if strings.Count(page, `action="/run/investigate/`) != 2 {
		t.Error("not every finding has an Investigate button")
	}
	if code, page, _ := do(t, s, "POST", "/run/investigate/events/there/service-path", nil); code != 200 || !strings.Contains(page, "&lt;i&gt;looked&lt;/i&gt; into it") || strings.Contains(page, "/run/propose-go/") {
		t.Errorf("investigate: %d", code)
	}
	if code, page, _ := do(t, s, "POST", "/run/investigate/banner/there", nil); code != 200 || !strings.Contains(page, `action="/run/propose-go/00000000000000aa"`) || !strings.Contains(page, "Apply this built-in fix on there") {
		t.Errorf("investigate with a choice: %d", code)
	}
	if len(ran) != 1 || len(asked) != 2 {
		t.Errorf("investigating ran something: %v, asked %v", ran, asked)
	}
	if code, _, _ := do(t, s, "POST", "/run/propose-go/00000000000000aa", nil); code != http.StatusSeeOther || len(ran) != 2 ||
		strings.Join(ran[1], " ") != "fix -env "+env+" -proposal 00000000000000aa -sha abc -yes -progress" {
		t.Errorf("apply a choice: %d ran %v", code, ran)
	}
	// One approval, one run.
	if code, _, _ := do(t, s, "POST", "/run/propose-go/00000000000000aa", nil); code != http.StatusNotFound || len(ran) != 2 {
		t.Errorf("a choice ran twice: %d %v", code, ran)
	}
	for _, path := range []string{"/run/investigate/..%2F..%2Fx", "/run/investigate/a;b", "/run/investigate/"} {
		if code, _, _ := do(t, s, "POST", path, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}

	// The person's own answer: one press records it, the page then shows it,
	// and nothing runs. Words that are not an answer or a key get nowhere.
	if strings.Count(page, `action="/run/decide/expected/`) != 2 || strings.Count(page, `formaction="/run/decide/unexpected/`) != 2 {
		t.Error("not every finding has the two answer buttons")
	}
	note := func(text string) func(*http.Request) {
		return func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader("note=" + url.QueryEscape(text)))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	code, page, _ = do(t, s, "POST", "/run/decide/unexpected/banner/there", note("<b>who</b> set this?"))
	if code != 200 || !strings.Contains(page, "you do not expect this on there") || !strings.Contains(page, "You marked this <b>not expected</b>") ||
		!strings.Contains(page, "&lt;b&gt;who&lt;/b&gt; set this?") || strings.Contains(page, "<b>who</b>") {
		t.Errorf("decide: %d", code)
	}
	if code, page, _ := do(t, s, "POST", "/run/decide/expected/banner/there", nil); code != 200 || !strings.Contains(page, "You said you expect these") ||
		!strings.Contains(page, "no longer counted as open") || !strings.Contains(page, "I do not expect this after all") {
		t.Errorf("a changed answer: %d", code)
	}
	if ds, _ := decide.Load(env); len(ds) != 2 || ds[0].Note != "<b>who</b> set this?" || ds[1].Verdict != "expected" {
		t.Errorf("decisions: %+v", ds)
	}
	for _, path := range []string{"/run/decide/fine/banner/there", "/run/decide/expected/..%2Fx", "/run/decide/expected/", "/run/decide/expected/a;b"} {
		if code, _, _ := do(t, s, "POST", path, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _, _ := do(t, s, "POST", "/run/decide/expected/banner/there", note(strings.Repeat("x", 9<<10))); code != http.StatusBadRequest {
		t.Errorf("a note that is too long: %d", code)
	}
	if code, page, _ := do(t, s, "POST", "/run/decide/expected/banner/gone", nil); code != 200 || !strings.Contains(page, "no finding") {
		t.Errorf("a decision about no finding: %d", code)
	}
	if code, _, _ := do(t, s, "POST", "/run/decide/expected/banner/there", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }); code != http.StatusForbidden {
		t.Errorf("foreign origin: %d", code)
	}
	if ds, _ := decide.Load(env); len(ds) != 2 || len(ran) != 2 {
		t.Errorf("more was recorded or run than was pressed: %d decisions, ran %v", len(ds), ran)
	}
}

// The history page is served to the signed-in page only, and changes nothing.
func TestHistoryPage(t *testing.T) {
	env := t.TempDir()
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host}
	code, body, hdr := do(t, s, "GET", "/history", nil)
	if code != http.StatusOK || !strings.Contains(body, "No assessment has been saved yet") {
		t.Errorf("history: %d %q", code, body)
	}
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("policy: %q", hdr.Get("Content-Security-Policy"))
	}
	if code, _, _ := do(t, s, "GET", "/history", func(r *http.Request) { r.Header.Del("Cookie") }); code != http.StatusForbidden {
		t.Errorf("without the token: %d", code)
	}
	if code, _, _ := do(t, s, "POST", "/history", nil); code != http.StatusNotFound {
		t.Errorf("post: %d", code)
	}
}

// "Read <host> again now" starts "whitehat recheck -host" for another Windows
// host the charter reaches over SSH, and for nothing else.
func TestRereadButton(t *testing.T) {
	env := t.TempDir()
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality | collector | ssh |\n|---|---|---|---|---|\n| here | windows | high | osquery | |\n| there | windows | high | osquery | me@100.64.0.9 |\n| tux | linux | high | osquery | me@100.64.0.8 |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	var ran [][]string
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run:   func(_ context.Context, args []string) (string, error) { ran = append(ran, args); return "", nil },
		Async: func(f func()) { f() }}
	if code, _, hdr := do(t, s, "POST", "/run/reread/there", nil); code != http.StatusSeeOther || hdr.Get("Location") != "/" ||
		len(ran) != 1 || strings.Join(ran[0], " ") != "recheck -env "+env+" -data D -host there" {
		t.Fatalf("reread: %d ran %v", code, ran)
	}
	// The program here said nothing, so the note is ended and says so.
	if st, ok := recheck.Load(env); !ok || st.Host != "there" || st.Ended.IsZero() || st.Error == "" {
		t.Errorf("the note of a reading that broke off: %+v", st)
	}
	for path, want := range map[string]string{"/run/reread/tux": "only when it is a Windows computer", "/run/reread/nobody": "not one of the hosts"} {
		if code, page, _ := do(t, s, "POST", path, nil); code != 200 || !strings.Contains(page, want) {
			t.Errorf("%s: %d, page lacks %q", path, code, want)
		}
	}
	if code, _, _ := do(t, s, "POST", "/run/reread/a;b", nil); code != http.StatusNotFound {
		t.Errorf("a name that is no host's: %d", code)
	}
	if len(ran) != 1 {
		t.Errorf("more ran than was asked: %v", ran)
	}
}

// A cookie reaches every port of this computer's name, so by itself it opens
// nothing: the key in the path is needed too, and the cookies are limited to
// that path.
func TestPageKey(t *testing.T) {
	ran := 0
	s := &Server{Env: t.TempDir(), Data: "D", Token: "tok", Host: host,
		Run: func(context.Context, []string) (string, error) { ran++; return "", nil }}
	noSignin(s)
	ask := func(method, path, cookie string) (int, string, http.Header) {
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		r.AddCookie(&http.Cookie{Name: s.cookie(cookieName), Value: cookie})
		r.Header.Set("Origin", "http://"+host)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String(), w.Result().Header
	}
	// The token's address gives the cookie for the keyed path only, and leads there.
	_, _, hdr := ask("GET", "/?t=tok", "")
	if c := hdr.Get("Set-Cookie"); hdr.Get("Location") != s.pre()+"/" || !strings.Contains(c, "Path="+s.pre()+"/") || strings.Contains(c, "tok") {
		t.Errorf("token exchange: %q %q", hdr.Get("Location"), c)
	}
	// With the cookie and no key: nothing, and the refusal does not tell the key.
	for _, p := range []string{"/", "/settings", "/k/", "/k/" + strings.Repeat("0", 32) + "/", s.pre()} {
		code, body, hdr := ask("GET", p, s.pass())
		if code != http.StatusForbidden || strings.Contains(body+hdr.Get("Location"), s.pre()) {
			t.Errorf("GET %s without the key: %d", p, code)
		}
	}
	if code, _, _ := ask("POST", "/run/doctor", s.pass()); code != http.StatusForbidden || ran != 0 {
		t.Errorf("a press without the key: %d, ran %d", code, ran)
	}
	// The cookie's value is neither the token nor the key, and the token is
	// not a cookie.
	if s.pass() == s.Token || strings.Contains(s.pre(), s.pass()) {
		t.Error("the cookie gives the token or the key away")
	}
	if code, _, _ := ask("GET", s.pre()+"/", s.Token); code != http.StatusForbidden {
		t.Errorf("the token as cookie: %d", code)
	}
	// With both, the page comes and each of its links carries the key.
	code, page, _ := ask("GET", s.pre()+"/", s.pass())
	if code != 200 || !strings.Contains(page, `action="`+s.pre()+`/run/doctor#tools"`) || !strings.Contains(page, `href="`+s.pre()+`/settings"`) {
		t.Fatalf("keyed page: %d", code)
	}
	if strings.Contains(strings.ReplaceAll(page, `="`+s.pre()+"/", ""), `="/`) {
		t.Error("a link without the key is left on the page")
	}
	if code, _, _ := ask("POST", s.pre()+"/run/doctor", s.pass()); code != 200 || ran != 1 {
		t.Errorf("a press with the key: %d, ran %d", code, ran)
	}
	code, _, hdr = ask("POST", s.pre()+"/signout", s.pass())
	if code != http.StatusSeeOther || hdr.Get("Location") != s.pre()+"/" {
		t.Errorf("redirect: %d %q", code, hdr.Get("Location"))
	}
}
