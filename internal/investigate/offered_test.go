package investigate

import (
	"context"
	"strings"
	"testing"

	"whitehat/internal/assess"
)

// A model is shown, and may make, only the lookups that fit the finding: a
// finding about a drive is not answered from the listening ports.
func TestOfferedLookups(t *testing.T) {
	ids := func(key string) string {
		var out []string
		for _, l := range Offered(key) {
			out = append(out, l.ID)
		}
		return " " + strings.Join(out, " ") + " "
	}
	for key, want := range map[string][2]string{
		"encryption/here/store":  {" security owner-decisions system ", " port usual-port expected-listeners firewall-rule phone-app "},
		"exposure/here/445":      {" port usual-port expected-listeners security ", " phone-app phone-system "},
		"android/phone/sideload": {" phone-app phone-rights owner-decisions ", " port service security accounts "},
		"change/here/apps":       {" phone-app port installed ", ""},
	} {
		got := ids(key)
		for _, id := range strings.Fields(want[0]) {
			if !strings.Contains(got, " "+id+" ") {
				t.Errorf("%s: %s is not offered", key, id)
			}
		}
		for _, id := range strings.Fields(want[1]) {
			if strings.Contains(got, " "+id+" ") {
				t.Errorf("%s: %s is offered", key, id)
			}
		}
	}

	c, err := Load(environment(t), "change/here/listeners", now)
	if err != nil {
		t.Fatal(err)
	}
	c.Finding = assess.Finding{Key: "encryption/here/store", Host: "here", Severity: "low", Category: "encryption", Title: "S: was not mounted on here"}
	ask, seen := script(
		`{"lookup": "usual-port", "arg": "445"}`,
		`{"lookup": "system"}`,
		`{"verdict": "unsure", "why": "The system lookup does not show whether S: is encrypted.", "fix": {"kind": "signin-notice", "target": "default"}}`)
	rep := Run(context.Background(), c, "m", true, ask, now)
	if len(rep.Steps) != 1 || rep.Steps[0].Lookup != "system" || len(rep.Refused) != 1 || rep.Why == "" || rep.Fix != nil {
		t.Errorf("report: %+v", rep)
	}
	if sys := (*seen)[0].Content; strings.Contains(sys, "usual-port") || !strings.Contains(sys, "security:") {
		t.Errorf("the system message lists lookups that do not fit the finding: %s", sys)
	}
}
