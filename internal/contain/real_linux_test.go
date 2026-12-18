//go:build linux

package contain

import (
	"strings"
	"testing"
)

// TestRealFirewall blocks a documentation address at this computer's real
// firewall, the way whitehat picks (nft when it is installed), and takes it
// off again. Only when asked to: see realTrial.
func TestRealFirewall(t *testing.T) {
	realTrial(t)
	sendsFreely(t)
	trialBlock(t, local{}, refusedAtOnce)
	sendsFreely(t)
	if bin, _ := firstBinary(nftPaths); bin != "" {
		if out, _, err := execRun(ctx, "", bin, "-j", "list", "tables"); err != nil || strings.Contains(out, nftTable) {
			t.Fatalf("whitehat's table is still there after the last undo: %v\n%s", err, out)
		}
	}
}

// TestRealFirewallIptables does the same through iptables, when it is
// installed, whichever whitehat would pick.
func TestRealFirewallIptables(t *testing.T) {
	realTrial(t)
	bin, err := firstBinary(iptPaths)
	if err != nil || bin == "" {
		t.Skipf("no iptables here: %v", err)
	}
	sendsFreely(t)
	sys := unixSystem{fw: iptFirewall{bin: bin, run: execRun}, root: isRoot, own: ownPrefixes, gateways: procGateways}
	trialBlock(t, sys, refusedAtOnce)
	sendsFreely(t)
	if out, _, err := execRun(ctx, "", bin, "-w", "-S"); err != nil || strings.Contains(out, iptChain) {
		t.Fatalf("whitehat's chain is still there after the last undo: %v\n%s", err, out)
	}
}

// sendsFreely: without a block, a packet to the address leaves.
func sendsFreely(t *testing.T) {
	t.Helper()
	if refused, err := sendRefused(); refused {
		t.Fatalf("a packet to %s is refused without whitehat's block: %v", trialAddr, err)
	}
}

// refusedAtOnce: while the block is on, a packet to the address does not leave.
func refusedAtOnce(t *testing.T) {
	t.Helper()
	if refused, err := sendRefused(); !refused {
		t.Errorf("a packet to %s was not refused by the firewall: %v", trialAddr, err)
	}
}
