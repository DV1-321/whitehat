package remediate

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Where a policy of an organization sets Windows Firewall, the checks say so
// and whitehat does not try: its own setting would not take.
func TestFirewallPolicyIsRead(t *testing.T) {
	for id, value := range map[string]string{"firewall-on": "EnableFirewall", "firewall-inbound": "DefaultInboundAction"} {
		c := control(t, id)
		for _, want := range []string{
			// The state in force, not the computer's own settings alone.
			"Get-NetFirewallProfile -PolicyStore ActiveStore",
			// Group Policy, and a device management service.
			`'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\'`, `'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\Mdm\'`,
			// The one key Group Policy's template writes for private and
			// public networks together.
			`if ($n -ne 'Domain') { $k += 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\StandardProfile' }`,
			"-Name " + value + " -ErrorAction SilentlyContinue",
			"$mine = @(", "$pol -notcontains $_",
			"'skip:a policy of your organization ", "and whitehat cannot change what a policy sets'",
		} {
			if !strings.Contains(c.Check, want) {
				t.Errorf("%s: the check lacks %q", id, want)
			}
		}
		// Another firewall is said before a policy, and "bad" names only
		// what whitehat can change (the undo reads those names back).
		other, policy, bad := strings.Index(c.Check, "'skip:another firewall"), strings.Index(c.Check, "'skip:a policy of your organization"), strings.Index(c.Check, "'bad:")
		if other < 0 || policy < other || bad < policy || !strings.Contains(c.Check[bad:], "($mine -join ', ')") {
			t.Errorf("%s: the check's answers are not in the order another firewall, policy, bad", id)
		}
		// The policy is only read; the fix and the undo are what they were,
		// and the control is as safe as it was.
		for _, cmd := range []string{c.Check, c.Fix, c.Undo} {
			for _, not := range []string{"Set-ItemProperty", "Remove-ItemProperty", "New-ItemProperty", "-PolicyStore ActiveStore -Enabled", "gpupdate"} {
				if strings.Contains(cmd, not) {
					t.Errorf("%s uses %q", id, not)
				}
			}
		}
		if strings.Contains(c.Fix, "Policies") || strings.Contains(c.Undo, "Policies") || !strings.HasPrefix(c.Fix, "Set-NetFirewallProfile -All ") || !c.Safe || !c.RestSkip || c.Also || c.Manual {
			t.Errorf("%s: %+v", id, c)
		}
	}
	// No other control answers "skip" for a part of itself.
	for _, c := range Controls {
		if c.RestSkip && c.ID != "firewall-on" && c.ID != "firewall-inbound" {
			t.Errorf("%s is marked RestSkip", c.ID)
		}
	}
}

// fwRun answers the firewall-on check with "before", then, after the fix,
// with "after", and counts the fixes.
func fwRun(t *testing.T, dir, before, after string, alone bool) (Result, int) {
	t.Helper()
	c := control(t, "firewall-on")
	fixes := 0
	run := func(_ context.Context, command, _ string) (string, error) {
		switch command {
		case c.Check:
			if fixes > 0 {
				return after, nil
			}
			return before, nil
		case c.Fix:
			fixes++
			return "", nil
		}
		return "ok", nil
	}
	opt := Options{LogDir: dir, Mode: "asked", Only: []string{c.ID}, Now: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	if alone {
		opt.Only, opt.Mode, opt.Alone, opt.Where = nil, ModeAlone, true, "here"
	}
	for _, r := range Apply(context.Background(), run, opt) {
		if r.ID == c.ID {
			return r, fixes
		}
	}
	t.Fatal("firewall-on was not looked at")
	return Result{}, 0
}

func TestFirewallSetByPolicy(t *testing.T) {
	const policy = "skip:a policy of your organization keeps Windows Firewall off for Public on this computer, and whitehat cannot change what a policy sets"
	// A policy keeps it off: nothing is tried, asked or alone, and it is
	// neither a failure nor "fixed".
	for _, alone := range []bool{false, true} {
		r, fixes := fwRun(t, t.TempDir(), policy, policy, alone)
		if fixes != 0 || r.State != "skip" || r.Detail != "a policy of your organization keeps Windows Firewall off for Public on this computer, and whitehat cannot change what a policy sets" {
			t.Errorf("alone %v: %d fixes, %s %q", alone, fixes, r.State, r.Detail)
		}
	}
	// Off for one network type by the computer's own setting and for another
	// by a policy: whitehat switches on what it can, and says what is left.
	dir := t.TempDir()
	r, fixes := fwRun(t, dir, "bad:off for Private", policy, false)
	if want := "was: off for Private; what is left: a policy of your organization keeps Windows Firewall off for Public on this computer, and whitehat cannot change what a policy sets"; fixes != 1 || r.State != "fixed" || r.Detail != want {
		t.Errorf("part by policy: %d fixes, %s %q", fixes, r.State, r.Detail)
	}
	// The log keeps what was off before, for the undo, without the policy's part.
	if was := lastWas(dir, "firewall-on", ""); was != "off for Private" {
		t.Errorf("the undo would be for %q", was)
	}
	// Without a policy: as it always was.
	if r, fixes := fwRun(t, t.TempDir(), "bad:off for Public", "ok", false); fixes != 1 || r.State != "fixed" || r.Detail != "was: off for Public" {
		t.Errorf("fixed: %d fixes, %s %q", fixes, r.State, r.Detail)
	}
	// A fix that did not take and no policy to explain it is a failure, said
	// as one: never a false "fixed".
	if r, _ := fwRun(t, t.TempDir(), "bad:off for Public", "bad:off for Public", false); r.State != "failed" || !strings.Contains(r.Detail, "the fix ran but the check still says: off for Public") {
		t.Errorf("did not take: %s %q", r.State, r.Detail)
	}
	// A control that is not marked so gets no "fixed" from a "skip".
	c := control(t, "defender-realtime")
	n := 0
	run := func(_ context.Context, command, _ string) (string, error) {
		if command == c.Check {
			if n++; n > 1 {
				return "skip:Microsoft Defender is not the active antivirus on this computer", nil
			}
			return "bad:real-time protection is off", nil
		}
		return "ok", nil
	}
	for _, r := range Apply(context.Background(), run, Options{LogDir: t.TempDir(), Mode: "asked", Only: []string{c.ID}, Now: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}) {
		if r.ID == c.ID && r.State != "failed" {
			t.Errorf("%s: %s %q", c.ID, r.State, r.Detail)
		}
	}
}
