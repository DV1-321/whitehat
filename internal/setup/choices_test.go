package setup

import (
	"bufio"
	"strings"
	"testing"
)

func TestAsk(t *testing.T) {
	all := func(d, s Do, taskbar bool) Choice { return Choice{Desktop: d, Start: s, Taskbar: taskbar} }
	fresh := Present{}
	update := Present{Installed: true, Desktop: true, Start: StartsPowerOn}
	for name, c := range map[string]struct {
		now              Present
		typed            string
		desktop, startup string
		want             Choice
		said, notSaid    string
	}{
		"first install, Enter for all": {fresh, "\n\n\n", "", "", all(Add, Add, false), "switched on?", ""},
		"first install, no to all":     {fresh, "n\nn\nN\n", "", "", all(Leave, Leave, false), "", ""},
		"first install, yes to all":    {fresh, "y\r\nYES\r\ny\r\n", "", "", all(Add, Add, true), "", ""},
		// An update keeps what is there when only Enter is pressed.
		"update, Enter for all":          {update, "\n\n\n", "", "", all(Leave, Leave, false), "Keep it so?", ""},
		"update, the shield was deleted": {Present{Installed: true, Start: StartsPowerOn}, "\n\n\n", "", "", all(Leave, Leave, false), "desktop that opens whitehat? [y/N]", ""},
		"update, never started alone":    {Present{Installed: true, Desktop: true}, "\n\nn\n", "", "", all(Leave, Leave, false), "", ""},
		"update, no to all":              {update, "n\nn\nn\n", "", "", all(Remove, Remove, false), "", ""},
		"update, starts at sign-in":      {Present{Installed: true, Desktop: true, Start: StartsSignIn}, "\n\n\n", "", "", all(Leave, Add, false), "only once you have signed in", ""},
		"and is to stay so":              {Present{Installed: true, Desktop: true, Start: StartsSignIn}, "\n\nn\n", "", "", all(Leave, Leave, false), "", ""},
		"switched off by its owner":      {Present{Installed: true, Desktop: true, Start: StartsOff}, "\n\n\n", "", "", all(Leave, Leave, false), "switched off in Task Scheduler", ""},
		"another account approved":       {Present{Other: `PC1\sam`}, "\n\n\n", "", "", all(Add, Leave, false), `(PC1\sam)`, "switched on?"},
		// Something else typed is asked again, and then left as it is.
		"typing errors":     {fresh, "maybe\ny\n\n\n", "", "", all(Add, Add, false), "Please type y or n", ""},
		"nothing but words": {fresh, "a\nb\nc\n\n\n", "", "", all(Leave, Add, false), "", ""},
		// The input ends: nobody is there.
		"no input at all":       {fresh, "", "", "", all(Leave, Leave, false), "", "taskbar"},
		"it ends in the middle": {fresh, "y\n", "", "", all(Add, Leave, false), "", ""},
		// What a switch says is not asked.
		"the shield by switch": {fresh, "\n\n", "no", "", all(Remove, Add, false), "", "desktop that opens"},
		"both by switch":       {update, "n\nn\nn\n", "yes", "no", all(Add, Remove, false), "", "choices"},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			got, err := Ask(bufio.NewReader(strings.NewReader(c.typed)), &out, c.now, c.desktop, c.startup)
			if err != nil || got != c.want {
				t.Errorf("%+v, %v; want %+v\n%s", got, err, c.want, out.String())
			}
			if !strings.Contains(out.String(), c.said) || c.notSaid != "" && strings.Contains(out.String(), c.notSaid) {
				t.Errorf("said:\n%s", out.String())
			}
		})
	}
	// Nobody to ask, as in an update that whitehat does by itself: nothing is
	// added and nothing taken away.
	for _, now := range []Present{fresh, update, {Installed: true, Start: StartsSignIn}} {
		if got, err := Ask(nil, nil, now, "", ""); err != nil || got != (Choice{}) {
			t.Errorf("unattended: %+v, %v", got, err)
		}
	}
	if got, err := Ask(nil, nil, fresh, "yes", "YES"); err != nil || got != all(Add, Add, false) {
		t.Errorf("unattended, with switches: %+v, %v", got, err)
	}
	if _, err := Ask(nil, nil, fresh, "perhaps", ""); err == nil {
		t.Error("a switch that says neither was taken")
	}
}
