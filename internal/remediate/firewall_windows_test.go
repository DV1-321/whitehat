package remediate

import (
	"context"
	"strings"
	"testing"
)

// fwCheck runs a firewall check in Windows PowerShell with the firewall's
// state, the policy and the other firewalls all given here: off and allow
// name the network types that are off, or allow by default; pol those a
// policy sets; other a firewall of another maker.
func fwCheck(t *testing.T, id, value, off, allow, pol, other string) string {
	t.Helper()
	c := control(t, id)
	s := c.Check
	for old, repl := range map[string]string{
		otherFirewall: "$o = @(" + other + "); ",
		fwNow: "$fp = @('Domain', 'Private', 'Public' | ForEach-Object { [pscustomobject]@{ Name = $_; Enabled = (@(" + off + ") -notcontains $_); " +
			"DefaultInboundAction = $(if (@(" + allow + ") -contains $_) { 'Allow' } else { 'Block' }) } }); ",
		fwPolicy(value): "$pol = @(" + pol + "); ",
	} {
		if !strings.Contains(s, old) {
			t.Fatalf("the %s check is not built as this test expects", id)
		}
		s = strings.Replace(s, old, repl, 1)
	}
	out, err := Local(context.Background(), s, "")
	if err != nil {
		t.Fatalf("%s: %v %s", id, err, out)
	}
	return strings.TrimSpace(out)
}

// The two firewall checks, run for real against each state a computer can
// be in.
func TestFirewallChecksWithPolicy(t *testing.T) {
	const set = ", and whitehat cannot change what a policy sets"
	for _, c := range []struct{ off, pol, other, want string }{
		{"", "", "", "ok"},
		{"", "'Public'", "", "ok"}, // a policy that keeps it on
		{"'Public'", "", "", "bad:off for Public"},
		{"'Private', 'Public'", "", "", "bad:off for Private, Public"},
		{"'Public'", "'Public'", "", "skip:a policy of your organization keeps Windows Firewall off for Public on this computer" + set},
		{"'Domain', 'Private', 'Public'", "'Domain', 'Private', 'Public'", "", "skip:a policy of your organization keeps Windows Firewall off for Domain, Private, Public on this computer" + set},
		// Part by policy: "bad" names only what whitehat can change.
		{"'Private', 'Public'", "'Public'", "", "bad:off for Private"},
		{"'Public'", "'Domain'", "", "bad:off for Public"},
		// Another firewall is said first, as before.
		{"'Public'", "'Public'", "'Other Firewall'", "skip:another firewall is switched on here (Other Firewall) and does this work, so whitehat leaves Windows Firewall as that program set it"},
		{"'Public'", "", "'Other Firewall'", "skip:another firewall is switched on here (Other Firewall) and does this work, so whitehat leaves Windows Firewall as that program set it"},
	} {
		if got := fwCheck(t, "firewall-on", "EnableFirewall", c.off, "", c.pol, c.other); got != c.want {
			t.Errorf("off %s, policy %s, other %s: firewall-on said %q, want %q", c.off, c.pol, c.other, got, c.want)
		}
	}
	for _, c := range []struct{ allow, pol, want string }{
		{"", "", "ok"},
		{"'Public'", "", "bad:allowed by default on Public"},
		{"'Private', 'Public'", "'Private'", "bad:allowed by default on Public"},
		{"'Private', 'Public'", "'Private', 'Public'", "skip:a policy of your organization has Windows Firewall allow incoming connections by default on Private, Public on this computer" + set},
	} {
		if got := fwCheck(t, "firewall-inbound", "DefaultInboundAction", "", c.allow, c.pol, ""); got != c.want {
			t.Errorf("allow %s, policy %s: firewall-inbound said %q, want %q", c.allow, c.pol, got, c.want)
		}
	}
}

// Which policy keys count for which network types, with a stand-in for the
// registry: only the keys named here hold the value.
func TestFirewallPolicyKeys(t *testing.T) {
	for _, c := range []struct{ keys, want string }{
		{"", ""},
		{"'" + fwGroupKey + "DomainProfile'", "Domain"},
		{"'" + fwGroupKey + "PublicProfile'", "Public"},
		{"'" + fwGroupKey + "StandardProfile'", "Private,Public"},
		{"'" + fwMdmKey + "PrivateProfile'", "Private"},
		{"'" + fwGroupKey + "StandardProfile', '" + fwGroupKey + "DomainProfile'", "Domain,Private,Public"},
	} {
		out, err := Local(context.Background(), "function Get-ItemProperty { [CmdletBinding()] param($LiteralPath, $Name) if (@("+c.keys+") -contains $LiteralPath) { 0 } }; "+
			fwPolicy("EnableFirewall")+"'set:' + ($pol -join ',')", "")
		if got := lastLine(out); err != nil || got != "set:"+c.want {
			t.Errorf("keys %s: %q %v, want %q", c.keys, got, err, c.want)
		}
	}
}

// Undo, and the fix of only some network types, run in Windows PowerShell
// with a stand-in for the command that changes the firewall: each changes just
// the types it is given, and nothing when it is given none.
func TestFirewallPartsRun(t *testing.T) {
	const standIn = "function Set-NetFirewallProfile { [CmdletBinding()] param([string[]]$Name, [switch]$All, $Enabled, $DefaultInboundAction) \"set:$($All.IsPresent) $($Name -join ',') $Enabled$DefaultInboundAction\" }; "
	on, in := control(t, "firewall-on"), control(t, "firewall-inbound")
	for _, c := range []struct{ command, target, want string }{
		{on.FixPart, "Public", "set:False Public True"},
		{on.FixPart, "Domain, Public", "set:False Domain,Public True"},
		{in.FixPart, "Private", "set:False Private Block"},
		{on.Undo, "off for Private, Public", "set:False Private,Public False"},
		{in.Undo, "allowed by default on Public", "set:False Public Allow"},
		{on.FixPart, "", ""},
		{on.FixPart, "Public'; calc", ""},
	} {
		out, err := Local(context.Background(), standIn+c.command, c.target)
		if c.want == "" {
			if err == nil || strings.Contains(out, "set:") {
				t.Errorf("given %q it ran: %q %v", c.target, out, err)
			}
			continue
		}
		if got := lastLine(out); err != nil || got != c.want {
			t.Errorf("given %q: %q %v, want %q", c.target, got, err, c.want)
		}
	}
}

// The parts that read this computer run here as they are, and only read:
// the firewall's state in force has the three network types, and the policy
// is a list of none to three of them.
func TestFirewallReadHere(t *testing.T) {
	out, err := Local(context.Background(), fwNow+fwPolicy("EnableFirewall")+"$e = $pol; "+fwPolicy("DefaultInboundAction")+
		"'types:' + ((@($fp | ForEach-Object { \"$($_.Name)\" }) | Sort-Object) -join ',') + ' policy:' + ($e.Count -le 3 -and $pol.Count -le 3)", "")
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if got := lastLine(out); got != "types:Domain,Private,Public policy:True" {
		t.Errorf("read here: %q", got)
	}
}
