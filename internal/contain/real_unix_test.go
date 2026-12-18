//go:build linux || darwin

package contain

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// trialAddr is a documentation address (RFC 5737): nothing real is behind it,
// so blocking it for a moment takes nothing away.
const trialAddr = "203.0.113.7"

// realTrial asks for the real firewall: it changes it, so it runs only when
// asked to, as root.
//
//	sudo WHITEHAT_CONTAIN_REAL=1 go test -run TestRealFirewall -v ./internal/contain/
func realTrial(t *testing.T) {
	t.Helper()
	if os.Getenv("WHITEHAT_CONTAIN_REAL") != "1" {
		t.Skip("changes this computer's firewall for a moment; set WHITEHAT_CONTAIN_REAL=1 and run as root to try it")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

// trialBlock blocks trialAddr with sys, checks the firewall says so, runs
// whileOn (when not nil) while the block is on, and takes the block off
// again. It returns the State of the block.
func trialBlock(t *testing.T, sys System, whileOn func(t *testing.T)) State {
	t.Helper()
	env, a := t.TempDir(), ip(trialAddr)
	before, err := sys.Look(ctx)
	if err != nil {
		t.Fatalf("look: %v", err)
	}
	if index(before).has("in", a) || index(before).has("out", a) {
		t.Skipf("%s is blocked already; this trial does not touch a block it did not make", a)
	}
	t.Cleanup(func() {
		if f, err := sys.Look(ctx); err == nil && (index(f).has("in", a) || index(f).has("out", a)) {
			t.Errorf("the trial left a rule for %s behind; taking it off", a)
			sys.Remove(ctx, []string{ruleName("in", a), ruleName("out", a)})
		}
	})

	st, err := Block(ctx, env, a, Options{Sys: sys}, time.Now().UTC())
	if err != nil || len(st.Blocks) != 1 || !st.Blocks[0].Confirmed {
		t.Fatalf("block: %v %+v", err, st)
	}
	t.Logf("blocked: %+v", st)
	if st, err := Status(ctx, env, sys); err != nil || !st.Blocks[0].Confirmed || len(st.Unrecorded) != 0 {
		t.Fatalf("status: %v %+v", err, st)
	}
	if st, err := Block(ctx, env, a, Options{Sys: sys}, time.Now().UTC()); err != nil || !st.Already {
		t.Fatalf("block again: %v %+v", err, st)
	}
	blocked := st
	if whileOn != nil {
		whileOn(t)
	}

	if st, err := Undo(ctx, env, &a, sys, time.Now().UTC()); err != nil || len(st.Blocks) != 0 {
		t.Fatalf("undo: %v %+v", err, st)
	}
	after, err := sys.Look(ctx)
	if err != nil || index(after).has("in", a) || index(after).has("out", a) || len(after.Rules) != len(before.Rules) {
		t.Fatalf("after undo: %v %+v", err, after)
	}
	return blocked
}

// sendRefused says whether this computer refuses to send a UDP packet to
// trialAddr: Linux fails the send at once ("operation not permitted") when an
// output rule drops it. TCP would not tell: a dropped SYN is retried until the
// connection times out, as it does for an address nothing answers.
func sendRefused() (bool, error) {
	c, err := net.Dial("udp", trialAddr+":9")
	if err != nil {
		return errors.Is(err, syscall.EPERM), err
	}
	defer c.Close()
	_, err = c.Write([]byte{0})
	return errors.Is(err, syscall.EPERM), err
}
