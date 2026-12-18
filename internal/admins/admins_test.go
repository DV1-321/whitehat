package admins

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// These tests run on every system: the Windows commands are read as text
// and answered from recorded output, and nothing is ever run for real.

var ctx = context.Background()

func TestNameRe(t *testing.T) {
	for _, ok := range []string{"alice", "a", "A1", "bob.smith", "svc_backup", "x-1", "9lives", strings.Repeat("a", 64), "S-1-5-21-1-2-3-1107"} {
		if !NameRe.MatchString(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "-alice", ".alice", "_alice", "--help", "al ice", "alice\n", "alice\r", "alice$", `WINBOX\alice`, "alice@example", "alice;x", "älice", strings.Repeat("a", 65), "a/b", "a:b", "a,b"} {
		if NameRe.MatchString(bad) {
			t.Errorf("%q let through", bad)
		}
	}
}

func TestCheck(t *testing.T) {
	linux := regexp.MustCompile(`^(sudo|wheel|admin)$`)
	if err := check(linux, "sudo", "alice"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ group, name, want string }{
		{"sudo", "-alice", "not an account name"},
		{"sudo", "", "not an account name"},
		{"root", "alice", "not an administrators group"},
		{"Sudo", "alice", "not an administrators group"},
		{"sudo ", "alice", "not an administrators group"},
		{"sudo\n", "alice", "not an administrators group"},
		{"", "alice", "not an administrators group"},
	} {
		if err := check(linux, c.group, c.name); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("check(%q, %q) = %v", c.group, c.name, err)
		}
	}
}

// The public functions refuse a bad name or group before anything runs,
// whatever this system is. aGroup is a group GroupRe lets through here
// (each system's own test file).
func TestPublicRefusals(t *testing.T) {
	for _, c := range []struct{ group, name string }{{aGroup, "-x"}, {aGroup, "a b"}, {aGroup, ""}, {"users", "alice"}, {"", "alice"}} {
		for what, f := range map[string]func(context.Context, string, string) error{"Remove": Remove, "Add": Add} {
			err := f(ctx, c.group, c.name)
			if err == nil {
				t.Errorf("%s(%q, %q) passed", what, c.group, c.name)
			} else if local() != nil && !strings.Contains(err.Error(), "nothing was changed") {
				t.Errorf("%s(%q, %q) = %v", what, c.group, c.name, err)
			} else if local() == nil && !errors.Is(err, ErrManual) {
				t.Errorf("%s(%q, %q) = %v; want ErrManual", what, c.group, c.name, err)
			}
		}
	}
	if !GroupRe.MatchString(aGroup) {
		t.Errorf("GroupRe %s does not let %q through", GroupRe, aGroup)
	}
}

// ---- Windows ----

const (
	winAdministrator = `member|S-1-5-21-1111-2222-3333-500|Local|User|False|WINBOX\Administrator`
	winAlice         = `member|S-1-5-21-1111-2222-3333-1001|Local|User|True|WINBOX\alice`
	winBob           = `member|S-1-5-21-1111-2222-3333-1002|MicrosoftAccount|User|True|WINBOX\bob`
	winDave          = `member|S-1-5-21-1111-2222-3333-1003|Local|User|False|WINBOX\dave`
	winErin          = `member|S-1-5-21-1111-2222-3333-1004|Local|User|True|WINBOX\erin`
	winCarol         = `member|S-1-12-1-1111-2222-3333-4444|AzureAD|User||AzureAD\carol`
	winDomainAdmins  = `member|S-1-5-21-5555-6666-7777-512|ActiveDirectory|Group||EXAMPLE\Domain Admins`
	winOrphan        = `member|S-1-5-21-1111-2222-3333-1107|Unknown|User||S-1-5-21-1111-2222-3333-1107`
	winAliceEntra    = `member|S-1-12-1-9999-8888-7777-6666|AzureAD|User||AzureAD\alice`
)

// winAnswer is psMembers' answer with these members, as PowerShell prints it.
func winAnswer(lines ...string) string {
	return strings.Join(append(append([]string{}, lines...), "via|cmdlet", "done"), "\r\n") + "\r\n"
}

func TestParseWinMembers(t *testing.T) {
	es, err := parseWinMembers(winAnswer(winAdministrator, winAlice, winBob, winDave, winCarol, winDomainAdmins, winOrphan))
	if err != nil {
		t.Fatal(err)
	}
	want := []Member{
		{Name: "Administrator", Group: "administrators", Enabled: false, Builtin: true, Local: true},
		{Name: "alice", Group: "administrators", Enabled: true, Local: true},
		{Name: "bob", Group: "administrators", Enabled: true, Local: true},
		{Name: "dave", Group: "administrators", Enabled: false, Local: true},
		{Name: "carol", Group: "administrators", Enabled: true},
		{Name: "Domain Admins", Group: "administrators", Enabled: true},
		{Name: "S-1-5-21-1111-2222-3333-1107", Group: "administrators", Enabled: true},
	}
	if len(es) != len(want) {
		t.Fatalf("%d members, want %d: %+v", len(es), len(want), es)
	}
	for i, e := range es {
		if e.Member != want[i] {
			t.Errorf("member %d = %+v, want %+v", i, e.Member, want[i])
		}
	}
	if es[0].id != "S-1-5-21-1111-2222-3333-500" || es[6].id != es[6].Name {
		t.Errorf("ids %q %q", es[0].id, es[6].id)
	}
	// Who counts as an administrator that is left: not the disabled, not the
	// built-in one, not a SID nothing resolves.
	var c []string
	for _, e := range es {
		if counts(e) {
			c = append(c, e.Name)
		}
	}
	if fmt.Sprint(c) != "[alice bob carol Domain Admins]" {
		t.Errorf("counting: %v", c)
	}
	// The ADSI reading prints the name alone.
	if es, err := parseWinMembers(winAnswer(`member|S-1-5-21-1111-2222-3333-1001|Local|User|True|alice`)); err != nil || es[0].Name != "alice" {
		t.Errorf("adsi line: %+v %v", es, err)
	}

	for _, bad := range []string{
		winAlice + "\r\n",                          // cut short
		"member|S-1-5-21-1|Local|User|True\ndone",  // a field missing
		"member|alice|Local|User|True|alice\ndone", // not a SID
		"member|S-1-5-21-1111-2222-3333-1001;x|Local|User|True|alice\ndone",
	} {
		if es, err := parseWinMembers(bad); err == nil {
			t.Errorf("parseWinMembers(%q) passed: %+v", bad, es)
		}
	}
	if es, err := parseWinMembers("via|cmdlet\r\ndone\r\n"); err != nil || len(es) != 0 {
		t.Errorf("empty group: %+v %v", es, err)
	}
}

// fakePS answers the fixed commands from recorded output.
type fakePS struct {
	calls   []string            // the command's name and its environment
	answers map[string][]string // command name → answers in order; the last repeats
	fail    map[string]bool
}

func newFakePS() *fakePS { return &fakePS{answers: map[string][]string{}, fail: map[string]bool{}} }

func (f *fakePS) ps(_ context.Context, command string, env ...string) (string, error) {
	name := "unknown command"
	for n, s := range winScripts {
		if s == command {
			name = n
		}
	}
	f.calls = append(f.calls, strings.TrimSpace(name+" "+strings.Join(env, " ")))
	if f.fail[name] {
		return "", errors.New("exit status 1: Access denied.")
	}
	out := ""
	if a := f.answers[name]; len(a) > 0 {
		out = a[0]
		if len(a) > 1 {
			f.answers[name] = a[1:]
		}
	}
	return out, nil
}

func wantCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestWinRemove(t *testing.T) {
	// bob goes; alice is left.
	f := newFakePS()
	f.answers["members"] = []string{winAnswer(winAdministrator, winAlice, winBob), winAnswer(winAdministrator, winAlice)}
	s := winSys{ps: f.ps}
	if err := remove(ctx, s, "administrators", "BOB"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "members", "remove WHITEHAT_ADMINS_SID=S-1-5-21-1111-2222-3333-1002", "members")

	// Not a member: nothing to do.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAdministrator, winAlice, winBob)}
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "zed"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "members")

	// The last one that counts stays.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAdministrator, winAlice, winDave, winOrphan)}
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "alice"); err == nil || !strings.Contains(err.Error(), "last administrator") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("last administrator: %v", err)
	}
	wantCalls(t, f.calls, "members")

	// An Entra account that is left counts.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAdministrator, winAlice, winCarol), winAnswer(winAdministrator, winCarol)}
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "alice"); err != nil {
		t.Fatal(err)
	}

	// Two accounts of the name: whitehat cannot tell which.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAdministrator, winAlice, winAliceEntra, winBob)}
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "alice"); err == nil || !strings.Contains(err.Error(), "2 accounts named alice") {
		t.Fatalf("two of a name: %v", err)
	}
	wantCalls(t, f.calls, "members")

	// A SID nothing resolves is taken out by itself.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAlice, winOrphan), winAnswer(winAlice)}
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "S-1-5-21-1111-2222-3333-1107"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "members", "remove WHITEHAT_ADMINS_SID=S-1-5-21-1111-2222-3333-1107", "members")

	// The command said nothing wrong, but the account is still there.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAlice, winBob)}
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "bob"); err == nil || !strings.Contains(err.Error(), "still in") {
		t.Fatalf("still there: %v", err)
	}

	// Without administrator rights.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAlice, winBob)}
	f.fail["remove"] = true
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "bob"); err == nil || !strings.Contains(err.Error(), winNeedAdmin) {
		t.Fatalf("not elevated: %v", err)
	}

	// The group cannot be read: nothing is changed.
	f = newFakePS()
	f.fail["members"] = true
	if err := remove(ctx, winSys{ps: f.ps}, "administrators", "bob"); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("unread group: %v", err)
	}
	wantCalls(t, f.calls, "members")

	// Next to the command, only a SID of an account, and only this group.
	f = newFakePS()
	for _, e := range []entry{{id: "alice"}, {id: "S-1-5-32-544"}, {id: "S-1-5-21-1-2-3-1001;x"}, {id: ""}} {
		if err := (winSys{ps: f.ps}).remove(ctx, "administrators", e); err == nil {
			t.Errorf("remove %q passed", e.id)
		}
	}
	if err := (winSys{ps: f.ps}).remove(ctx, "sudo", entry{id: "S-1-5-21-1-2-3-1001"}); err == nil {
		t.Error("another group passed")
	}
	if err := (winSys{ps: f.ps}).add(ctx, "administrators", "-x"); err == nil {
		t.Error("a bad name passed")
	}
	wantCalls(t, f.calls)
}

func TestWinAdd(t *testing.T) {
	f := newFakePS()
	f.answers["members"] = []string{winAnswer(winAlice), winAnswer(winAlice, winErin)}
	if err := add(ctx, winSys{ps: f.ps}, "administrators", "erin"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "members", "add WHITEHAT_ADMINS_NAME=erin", "members")

	// There already.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAlice, winErin)}
	if err := add(ctx, winSys{ps: f.ps}, "administrators", "Erin"); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, f.calls, "members")

	// The command said nothing wrong, but the account is not there.
	f = newFakePS()
	f.answers["members"] = []string{winAnswer(winAlice)}
	if err := add(ctx, winSys{ps: f.ps}, "administrators", "erin"); err == nil || !strings.Contains(err.Error(), "is not in") {
		t.Fatalf("not there: %v", err)
	}
}

// The commands may hold only what they need. This fails when someone adds a
// cmdlet, lets a value into the text, or reaches another group.
func TestWinScriptShapes(t *testing.T) {
	allowed := map[string][]string{
		"members": {"ForEach-Object", "Format-WhitehatMember", "Get-LocalGroupMember", "Get-LocalUser", "New-Object"},
		"remove":  {"New-Object", "Remove-LocalGroupMember"},
		"add":     {"Add-LocalGroupMember"},
	}
	if len(winScripts) != len(allowed) {
		t.Fatalf("the package has %d commands; this test knows %d", len(winScripts), len(allowed))
	}
	cmdlet := regexp.MustCompile(`\b[A-Z][A-Za-z]+-[A-Z][A-Za-z]+\b`)
	forbidden := regexp.MustCompile("(?i)" + `"|` + "`" + `|&|\$\(|;|>|<|%|\b(iex|cmd|netsh|powershell|pwsh|wmic)\b|Invoke-|Expression|ScriptBlock|EncodedCommand|Add-Type|Start-|Stop-|Set-|Disable-|Enable-|Import-|Rename-|New-Local|Remove-LocalUser|Remove-LocalGroup |-ErrorAction|-Group\b|-Name\b`)
	envs := map[string]string{"members": "", "remove": "$env:" + envSID, "add": "$env:" + envName}
	for name, s := range winScripts {
		got := map[string]bool{}
		for _, c := range cmdlet.FindAllString(s, -1) {
			got[c] = true
		}
		var list []string
		for c := range got {
			list = append(list, c)
		}
		sort.Strings(list)
		if fmt.Sprint(list) != fmt.Sprint(allowed[name]) {
			t.Errorf("%s uses %v; it may use exactly %v", name, list, allowed[name])
		}
		if m := forbidden.FindString(s); m != "" {
			t.Errorf("%s contains %q", name, m)
		}
		for _, v := range regexp.MustCompile(`\$env:[A-Za-z_]+`).FindAllString(s, -1) {
			if v != envs[name] {
				t.Errorf("%s reads %s", name, v)
			}
		}
		if !strings.HasPrefix(s, "$ErrorActionPreference = 'Stop'\n") || !strings.HasSuffix(s, "\n'done'") {
			t.Errorf("%s must stop at the first error and say when it finished", name)
		}
		// Every group cmdlet names the group by its SID, never by a name.
		if n := strings.Count(s, "LocalGroupMember"); n != strings.Count(s, "LocalGroupMember -SID 'S-1-5-32-544'")+strings.Count(s, "Remove-LocalGroupMember said") {
			t.Errorf("%s names a group other than by S-1-5-32-544", name)
		}
		// ADSI reaches only the group S-1-5-32-544 translates to.
		if strings.Count(s, "[ADSI]") != strings.Count(s, "[ADSI]('WinNT://./' + $group + ',group')") ||
			strings.Count(s, "$group =") != strings.Count(s, "$group = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]\n") {
			t.Errorf("%s reaches a group through ADSI other than S-1-5-32-544", name)
		}
	}
	if strings.Contains(psMembers, "Remove") || strings.Contains(psMembers, "Add-") || strings.Contains(psMembers, "$env:") {
		t.Error("the reading command must change nothing and take no value")
	}
	// The values are checked in the script as Go checks them.
	nameCheck := "if ($name -cnotmatch '" + strings.TrimSuffix(NameRe.String(), "$") + "\\z') { throw 'refused: not an account name' }\n"
	if !strings.Contains(psAdd, "$name = $env:"+envName+"\n"+nameCheck+"try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $name }") {
		t.Error("the add command must check the name before it uses it")
	}
	sidCheck := "if ($sid -cnotmatch '" + strings.TrimSuffix(sidRe.String(), "$") + "\\z' -or $sid -ceq 'S-1-5-32-544') { throw 'refused: not the SID of an account' }\n"
	if !strings.Contains(psRemove, "$sid = $env:"+envSID+"\n"+sidCheck+"try { Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member $sid }") ||
		strings.Count(psRemove, ".Remove(") != 1 || !strings.Contains(psRemove, ".Remove('WinNT://' + $sid)") {
		t.Error("the remove command must check the SID before it uses it, and remove only that SID")
	}
}
