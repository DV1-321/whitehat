package fix

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"whitehat/internal/admins"
	"whitehat/internal/assess"
)

// fakePorts stands in for the firewall rules of closed ports.
type fakePorts struct{ closed []int }

func (f *fakePorts) install(t *testing.T) {
	t.Helper()
	oldC, oldO, oldL, oldSeal, oldEv := portClose, portOpen, portsClosed, sealProblem, writeEvidence
	t.Cleanup(func() {
		portClose, portOpen, portsClosed, sealProblem, writeEvidence = oldC, oldO, oldL, oldSeal, oldEv
	})
	portClose = func(_ context.Context, port int) (bool, error) {
		if slices.Contains(f.closed, port) {
			return true, nil
		}
		f.closed = append(f.closed, port)
		return false, nil
	}
	portOpen = func(_ context.Context, port int) error {
		f.closed = slices.DeleteFunc(f.closed, func(p int) bool { return p == port })
		return nil
	}
	portsClosed = func(context.Context) ([]int, error) { return append([]int(nil), f.closed...), nil }
	sealProblem = func(string) string { return "" }
	writeEvidence = func(string, string, map[string]string, time.Time) {}
}

func unusedPort(host string, port string) assess.Finding {
	return assess.Finding{Key: "unused/" + host + "/port-tcp-" + port, Host: host, Severity: "medium", Title: "nobody used port " + port,
		Fixes: []assess.Fix{{Kind: "port-close", Target: "tcp/" + port}}}
}

func TestPortCloseFix(t *testing.T) {
	fw := &fakePorts{}
	fw.install(t)
	all := []assess.Finding{unusedPort("here", "445"), unusedPort("tux", "22"), unusedPort("there", "445"), unusedPort("here", "3389")}
	env := environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", all...)

	p, err := For(env, "unused/here/port-tcp-445", "here")
	if err != nil || p.Blocked != "" || len(p.Steps) != 1 || !p.AsksFirst() || p.MayAlone() || p.AsYou {
		t.Fatalf("plan: %v %+v", err, p)
	}
	// Linux too, but only on the computer itself.
	if p, _ := For(env, "unused/tux/port-tcp-22", "tux"); p.Blocked != "" {
		t.Errorf("on Linux: %q", p.Blocked)
	}
	if p, _ := For(env, "unused/there/port-tcp-445", "here"); !strings.Contains(p.Blocked, "on there itself") {
		t.Errorf("another host: %q", p.Blocked)
	}
	if b, _ := All(env, "here", nil); len(b.Do) != 0 || len(b.Left) == 0 || !strings.Contains(b.Left[0].Why, "unused_ports: close") {
		t.Errorf("batch: %+v", b)
	}

	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if err != nil || len(res) != 1 || res[0].State != "fixed" || !slices.Equal(fw.closed, []int{445}) {
		t.Fatalf("apply: %v %+v %v", err, res, fw.closed)
	}
	if res, _ := p.Apply(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); res[0].State != "ok" {
		t.Errorf("again: %+v", res)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(2 * time.Minute)}); len(lines) != 1 || !strings.HasPrefix(lines[0], "[undone]") || len(fw.closed) != 0 {
		t.Errorf("undo: %v %v", lines, fw.closed)
	}

	// Alone only with unused_ports: close and auto_actions: safe.
	env = environment(t, "| auto_actions | approve |\n| unused_ports | close |\n", all...)
	if p, _ := For(env, "unused/here/port-tcp-445", "here"); p.MayAlone() {
		t.Error("alone under auto_actions: approve")
	}
	env = environment(t, "| auto_actions | safe |\n| unused_ports | close |\n", all...)
	if p, _ := For(env, "unused/here/port-tcp-445", "here"); !p.MayAlone() {
		t.Errorf("not alone: %+v", p)
	}
	// Never alone: the ways people reach a computer from another one.
	if p, _ := For(env, "unused/here/port-tcp-3389", "here"); p.MayAlone() || p.Blocked != "" {
		t.Errorf("Remote Desktop alone: %+v", p)
	}

	for _, bad := range []string{"tcp/0", "tcp/65536", "udp/53", "tcp/22;x", "TCP/22", "tcp/022"} {
		if portTargetRe.MatchString(bad) {
			t.Errorf("%q passes", bad)
		}
	}
}

func TestAdminRemoveFix(t *testing.T) {
	members := []admins.Member{
		{Name: "Administrator", Group: "administrators", Builtin: true, Local: true},
		{Name: "alice", Group: "administrators", Enabled: true, Local: true},
		{Name: "olduser", Group: "administrators", Enabled: true, Local: true},
	}
	var calls []string
	oldM, oldR, oldA, oldW, oldSeal, oldEv := adminMembers, adminRemove, adminAdd, whoRuns, sealProblem, writeEvidence
	t.Cleanup(func() {
		adminMembers, adminRemove, adminAdd, whoRuns, sealProblem, writeEvidence = oldM, oldR, oldA, oldW, oldSeal, oldEv
	})
	adminMembers = func(context.Context) ([]admins.Member, error) { return append([]admins.Member(nil), members...), nil }
	adminRemove = func(_ context.Context, group, name string) error {
		calls = append(calls, "remove "+group+" "+name)
		members = slices.DeleteFunc(members, func(m admins.Member) bool { return m.Name == name && m.Group == group })
		return nil
	}
	adminAdd = func(_ context.Context, group, name string) error {
		calls = append(calls, "add "+group+" "+name)
		members = append(members, admins.Member{Name: name, Group: group, Enabled: true, Local: true})
		return nil
	}
	whoRuns = func() []string { return []string{"alice"} }
	sealProblem = func(string) string { return "" }
	writeEvidence = func(string, string, map[string]string, time.Time) {}

	f := assess.Finding{Key: "unused/here/admin-olduser", Host: "here", Severity: "medium", Title: "olduser unused",
		Fixes: []assess.Fix{{Kind: "admin-remove", Target: "olduser"}}}
	env := environment(t, "| auto_actions | safe |\n| unused_ports | close |\n", f)
	p, err := For(env, f.Key, "here")
	if err != nil || p.Blocked != "" || !p.AsksFirst() || p.MayAlone() {
		t.Fatalf("plan: %v %+v", err, p)
	}
	res, err := p.Apply(context.Background(), Options{LogDir: env, Now: now})
	if err != nil || res[0].State != "fixed" || strings.Join(calls, ",") != "remove administrators olduser" {
		t.Fatalf("apply: %v %+v %v", err, res, calls)
	}
	if lines := p.Undo(context.Background(), Options{LogDir: env, Now: now.Add(time.Minute)}); !strings.HasPrefix(lines[0], "[undone]") || calls[1] != "add administrators olduser" {
		t.Errorf("undo: %v %v", lines, calls)
	}

	for _, c := range []struct {
		target, state string
		list          []admins.Member
	}{
		{"alice", "skip", members},         // the account whitehat runs for
		{"Administrator", "skip", members}, // built in
		{"nobody", "ok", members},          // not an administrator
		{"olduser", "skip", []admins.Member{ // the last other one, and that one is disabled
			{Name: "olduser", Group: "administrators", Enabled: true, Local: true},
			{Name: "bob", Group: "administrators", Enabled: false, Local: true},
		}},
	} {
		if got, why := adminCheck(c.list, c.target, []string{"alice"}); got != c.state {
			t.Errorf("%s: %s (%s), want %s", c.target, got, why, c.state)
		}
	}
	if bareName(`PC\alice`) != "alice" || bareName("alice") != "alice" {
		t.Error("bareName")
	}
}
