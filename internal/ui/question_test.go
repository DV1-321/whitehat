package ui

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/decide"
)

// A finding a briefing left unsettled becomes a question on the page. One
// press answers it, the answer is kept with the question, and it is not asked
// again.
func TestQuestionOnThePage(t *testing.T) {
	env := t.TempDir()
	for _, d := range []string{"reports", "briefings"} {
		os.MkdirAll(filepath.Join(env, d), 0o750)
	}
	charter := "---\nenvironment: lab\nowner: Test\nversion: 1\n---\n\n## Hosts\n\n| host | os | criticality |\n|---|---|---|\n| there | windows | high |\n\n" +
		"## Rules\n\n| rule | value |\n|---|---|\n| read_secret_contents | never |\n"
	os.WriteFile(filepath.Join(env, "CHARTER.md"), []byte(charter), 0o640)
	findings := `{"environment":"lab","generated_at":"2026-12-02T12:00:00Z","findings":[` +
		`{"key":"events/there/service-path","host":"there","severity":"high","title":"odd <i>service</i>","evidence":["Odd Service"]},` +
		`{"key":"firewall/there","host":"there","severity":"medium","title":"firewall off","evidence":["off"]},` +
		`{"key":"change/there/users","host":"there","severity":"medium","title":"a new account","evidence":["bob"]}]}`
	os.WriteFile(filepath.Join(env, "reports", "2026-12-02T1200Z-findings.json"), []byte(findings), 0o640)
	// The models disagree about the first, agree about the second, and looked
	// at the third when it rested on other evidence.
	briefing := `{"id":"0011223344556677","at":"2026-12-02T12:05:00Z","assessment":"2026-12-02T12:00:00Z","models":["m1","m2"],"items":[` +
		`{"finding":"events/there/service-path","title":"odd","host":"there","severity":"high","evidence":["Odd Service"],"group":"look","opinions":[` +
		`{"model":"m1","verdict":"expected","why":"It is signed.","investigation":"a","lookups":1},{"model":"m2","verdict":"suspicious","why":"Odd path.","investigation":"b","lookups":1}]},` +
		`{"finding":"firewall/there","title":"fw","host":"there","severity":"medium","evidence":["off"],"group":"look","opinions":[` +
		`{"model":"m1","verdict":"suspicious","why":"Off.","investigation":"c","lookups":1},{"model":"m2","verdict":"suspicious","why":"Off.","investigation":"d","lookups":1}]},` +
		`{"finding":"change/there/users","title":"acct","host":"there","severity":"medium","evidence":["alice"],"group":"open","opinions":[` +
		`{"model":"m1","verdict":"unsure","why":"x","investigation":"e","lookups":1}]}]}`
	os.WriteFile(filepath.Join(env, "briefings", "2026-12-02T1205Z-0011223344556677.json"), []byte(briefing), 0o640)

	ran := 0
	s := &Server{Env: env, Data: "D", Token: "tok", Host: host,
		Run: func(context.Context, []string) (string, error) { ran++; return "", nil }}
	_, page, _ := do(t, s, "GET", "/", nil)
	for _, want := range []string{"Questions for you", "Did you install this service on there yourself?", "The models disagree: m1 says probably expected, m2 says suspicious.",
		`action="/run/decide/expected/events/there/service-path"`, `formaction="/run/decide/unexpected/events/there/service-path"`, "odd &lt;i&gt;service&lt;/i&gt;"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Count(page, `class="card ask"`) != 1 || strings.Contains(page, "<i>service</i>") {
		t.Error("a settled or outdated finding is asked about, or a host's text is shown unescaped")
	}

	code, page, _ := do(t, s, "POST", "/run/decide/unexpected/events/there/service-path", nil)
	if code != 200 || !strings.Contains(page, "question: Did you install this service on there yourself?") || strings.Contains(page, "Questions for you") {
		t.Errorf("answer: %d", code)
	}
	ds, _ := decide.Load(env)
	if len(ds) != 1 || ds[0].Verdict != "unexpected" || ds[0].Asked != "Did you install this service on there yourself?" || ran != 0 {
		t.Errorf("decisions: %+v, ran %d", ds, ran)
	}
	// An answer nobody asked for carries no question.
	do(t, s, "POST", "/run/decide/expected/firewall/there", nil)
	if ds, _ = decide.Load(env); len(ds) != 2 || ds[1].Asked != "" {
		t.Errorf("decisions: %+v", ds)
	}
}
