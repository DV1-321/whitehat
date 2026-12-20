package setup

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/seal"
)

func TestAsk(t *testing.T) {
	all := func(d, s Do, taskbar bool) Choice { return Choice{Desktop: d, Start: s, Taskbar: taskbar} }
	with := func(c Choice, u Do) Choice { c.Updates = u; return c }
	and := func(c Choice, a Do) Choice { c.Alone = a; return c }
	fresh := Present{}
	update := Present{Installed: true, Desktop: true, Start: StartsPowerOn, Updates: UpdatesOn, Alone: AloneOn}
	asked := func(a Alone) Present { p := update; p.Alone = a; return p }
	older := Present{Installed: true, Desktop: true, Start: StartsPowerOn} // from before this was asked
	off := Present{Installed: true, Desktop: true, Start: StartsPowerOn, Updates: UpdatesOff}
	waits := Present{Installed: true, Desktop: true, Start: StartsPowerOn, Updates: UpdatesWaits}
	bare := Present{Bare: true}
	for name, c := range map[string]struct {
		now              Present
		typed            string
		desktop, startup string
		want             Choice
		said, notSaid    string
	}{
		"first install, Enter for all": {fresh, "\n\n\n\n\n", "", "", and(with(all(Add, Add, false), Add), Add), "safe things by itself?\nIt switches", ""},
		"first install, not alone":     {fresh, "\n\n\n\nn\n", "", "", and(with(all(Add, Add, false), Add), Remove), "up to date by itself?", ""},
		"first install, no to all":     {fresh, "n\nn\nN\n", "", "", all(Leave, Leave, false), "", "up to date"},
		"first install, but not that":  {fresh, "\n\n\nn\n", "", "", with(all(Add, Add, false), Remove), "", ""},
		"first install, yes to all":    {fresh, "y\r\nYES\r\ny\r\ny\r\ny\r\n", "", "", and(with(all(Add, Add, true), Add), Add), "", ""},
		// An update keeps what is there when only Enter is pressed.
		"update, Enter for all":          {update, "\n\n\n\n\n", "", "", all(Leave, Leave, false), "whitehat keeps itself up to date. Keep it so?", ""},
		"update, never asked before":     {older, "\n\n\n\n\n", "", "", and(with(all(Leave, Leave, false), Add), Add), "up to date by itself?", ""},
		"update, the safe things stay":   {update, "\n\n\n\n\n", "", "", all(Leave, Leave, false), "takes care of the safe things by itself. Keep it so? [Y/n]", ""},
		"update, no longer alone":        {update, "\n\n\n\nn\n", "", "", and(all(Leave, Leave, false), Remove), "", ""},
		"update, first time alone":       {asked(AloneUndecided), "\n\n\n\n\n", "", "", and(all(Leave, Leave, false), Add), "safe things by itself?\nIt switches", ""},
		"update, said no before":         {asked(AloneOff), "\n\n\n\n\n", "", "", all(Leave, Leave, false), "does not take care of the safe things by itself. Let it?", "Settings. [Y/n]"},
		"update, and now yes":            {asked(AloneOff), "\n\n\n\ny\n", "", "", and(all(Leave, Leave, false), Add), "", ""},
		"update, some of them":           {asked(AloneSome), "\n\n\n\n\n", "", "", all(Leave, Leave, false), "some of the safe things by itself", ""},
		"update, all of them now":        {asked(AloneSome), "\n\n\n\ny\n", "", "", and(all(Leave, Leave, false), Add), "", ""},
		"update, unreadable charter":     {asked(AloneUnknown), "\n\n\n\n\n", "", "", all(Leave, Leave, false), "", "safe things"},
		"update, and it stays off":       {off, "\n\n\n\n", "", "", all(Leave, Leave, false), "goes back to the version before if it does not work here. [y/N]", ""},
		"update, nobody to wait for":     {waits, "\n\n\n\n", "", "", with(all(Leave, Leave, false), Add), "waits for another computer", ""},
		"update, the charter is broken":  {Present{Installed: true, Desktop: true, Start: StartsPowerOn, Updates: UpdatesUnknown, Alone: AloneUnknown}, "\n\n\n\n", "", "", all(Leave, Leave, false), "", "safe things"},
		"Linux or a Mac":                 {bare, "\n\n\n", "", "", and(with(all(Leave, Add, false), Add), Add), "safe things by itself?", "taskbar"},
		"update, the shield was deleted": {Present{Installed: true, Start: StartsPowerOn}, "\n\n\n", "", "", all(Leave, Leave, false), "desktop that opens whitehat? [y/N]", ""},
		"update, never started alone":    {Present{Installed: true, Desktop: true}, "\n\nn\n", "", "", all(Leave, Leave, false), "", ""},
		"update, no to all":              {update, "n\nn\nn\n", "", "", all(Remove, Remove, false), "", "up to date"},
		"update, no longer by itself":    {update, "\n\n\nn\n", "", "", with(all(Leave, Leave, false), Remove), "", ""},
		"update, starts at sign-in":      {Present{Installed: true, Desktop: true, Start: StartsSignIn}, "\n\n\n", "", "", all(Leave, Add, false), "only once you have signed in", ""},
		"and is to stay so":              {Present{Installed: true, Desktop: true, Start: StartsSignIn}, "\n\nn\n", "", "", all(Leave, Leave, false), "", ""},
		"switched off by its owner":      {Present{Installed: true, Desktop: true, Start: StartsOff}, "\n\n\n", "", "", all(Leave, Leave, false), "live watch is switched off", ""},
		"another account approved":       {Present{Other: `PC1\sam`}, "\n\n\n", "", "", all(Add, Leave, false), `(PC1\sam)`, "safe things"},
		// Something else typed is asked again, and then left as it is.
		"typing errors":     {fresh, "maybe\ny\n\n\n", "", "", all(Add, Add, false), "Please type y or n", ""},
		"nothing but words": {fresh, "a\nb\nc\n\n\n", "", "", all(Leave, Add, false), "", ""},
		// The input ends: nobody is there.
		"no input at all":       {fresh, "", "", "", all(Leave, Leave, false), "", "taskbar"},
		"it ends in the middle": {fresh, "y\n", "", "", all(Add, Leave, false), "", ""},
		// What a switch says is not asked.
		"the shield by switch": {fresh, "\n\n", "no", "", all(Remove, Add, false), "", "desktop that opens"},
		"both by switch":       {update, "n\nn\nn\n", "yes", "no", all(Add, Remove, false), "", "taskbar"},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			got, err := Ask(bufio.NewReader(strings.NewReader(c.typed)), &out, c.now, Switches{Desktop: c.desktop, Startup: c.startup})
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
		if got, err := Ask(nil, nil, now, Switches{}); err != nil || got != (Choice{}) {
			t.Errorf("unattended: %+v, %v", got, err)
		}
	}
	if got, err := Ask(nil, nil, fresh, Switches{"yes", "YES", "no", "yes"}); err != nil || got != and(with(all(Add, Add, false), Remove), Add) {
		t.Errorf("unattended, with switches: %+v, %v", got, err)
	}
	for _, bad := range []Switches{{Desktop: "perhaps"}, {Startup: "perhaps"}, {Updates: "perhaps"}, {Alone: "perhaps"}} {
		if _, err := Ask(nil, nil, fresh, bad); err == nil {
			t.Errorf("a switch that says neither was taken: %+v", bad)
		}
	}
	// With every switch given there is nothing left to ask.
	var out strings.Builder
	if got, err := Ask(bufio.NewReader(strings.NewReader("n\n")), &out, fresh, Switches{"no", "yes", "yes", "no"}); err != nil || got != and(with(all(Remove, Add, false), Add), Remove) || out.Len() > 0 {
		t.Errorf("%+v, %v, %q", got, err, out.String())
	}
}

// What the charter says about the safe things decides which question is put.
func TestAloneIn(t *testing.T) {
	seal.PinDir = t.TempDir()
	defer func() { seal.PinDir = "" }()
	for name, c := range map[string]struct {
		rows string
		want Alone
	}{
		"a new charter": {"| auto_actions | none |\n", AloneUndecided},
		"Fix this only": {"| auto_actions | approve |\n", AloneUndecided},
		"all of them":   {"| auto_actions | safe |\n| self_repair | alone |\n| live_drill | weekly |\n| containment | auto |\n| unused_ports | close |\n", AloneOn},
		"said no":       {"| auto_actions | none |\n| self_repair | off |\n| live_drill | off |\n| unused_ports | off |\n", AloneOff},
		"acts alone":    {"| auto_actions | safe |\n", AloneSome},
		"repairs only":  {"| auto_actions | approve |\n| self_repair | alone |\n", AloneSome},
		"a mistake":     {"| auto_actions | none |\n| self_repair | perhaps |\n", AloneUnknown},
	} {
		env := t.TempDir()
		text := "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n| pc1 | windows | high |\n## Rules\n| rule | value |\n|---|---|\n" + c.rows
		path := filepath.Join(env, "CHARTER.md")
		os.WriteFile(path, []byte(text), 0o600)
		if got := AloneIn(env); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		if name != "all of them" {
			continue
		}
		if _, err := seal.Make(env, "a long enough passphrase", false, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := AloneIn(env); got != AloneOn {
			t.Errorf("sealed: %v", got)
		}
		os.WriteFile(path, []byte(text+"\n"), 0o600)
		if got := AloneIn(env); got != AloneUnknown {
			t.Errorf("a broken seal: %v", got)
		}
	}
	if AloneIn("") != AloneUndecided || AloneIn(t.TempDir()) != AloneUndecided {
		t.Error("a computer without an environment")
	}
}

// What the charter says decides which question is put.
func TestUpdatesIn(t *testing.T) {
	seal.PinDir = t.TempDir()
	defer func() { seal.PinDir = "" }()
	const pc, box = "| pc1 | windows | high |\n", "| box | linux | high |\n"
	for name, c := range map[string]struct {
		hosts, row string
		want       Updates
	}{
		"no row": {pc, "", UpdatesUndecided}, "off": {pc, "off", UpdatesOff}, "alone": {pc, "alone", UpdatesOn},
		"follow": {pc + box, "follow", UpdatesOn}, "follow nobody": {pc, "follow", UpdatesWaits}, "a mistake": {pc, "perhaps", UpdatesUnknown},
	} {
		env := t.TempDir()
		text := "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality |\n|---|---|---|\n" + c.hosts + "## Rules\n| rule | value |\n|---|---|\n| auto_actions | none |\n"
		if c.row != "" {
			text += "| self_update | " + c.row + " |\n"
		}
		path := filepath.Join(env, "CHARTER.md")
		os.WriteFile(path, []byte(text), 0o600)
		if got := UpdatesIn(env); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
		if name != "alone" {
			continue
		}
		if _, err := seal.Make(env, "a long enough passphrase", false, time.Now()); err != nil {
			t.Fatal(err)
		}
		if got := UpdatesIn(env); got != UpdatesOn {
			t.Errorf("sealed: %v", got)
		}
		os.WriteFile(path, []byte(text+"\n"), 0o600)
		if got := UpdatesIn(env); got != UpdatesUnknown {
			t.Errorf("a broken seal: %v", got)
		}
	}
	if UpdatesIn("") != UpdatesUndecided || UpdatesIn(t.TempDir()) != UpdatesUndecided {
		t.Error("a computer without an environment")
	}
}
