package fix

import (
	"path/filepath"
	"strings"
	"testing"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
)

// one is a finding with one built-in fix that Undo reverses.
func one(host, name, service string) assess.Finding {
	return assess.Finding{Key: "events/" + host + "/" + name, Host: host, Severity: "high", Title: name + " on " + host,
		Fixes: []assess.Fix{{Kind: "service-disable", Target: service}}}
}

// "Fix everything" plans what one press may start and nothing else: the
// charter's rules hold for each finding as they do for Fix this.
func TestAll(t *testing.T) {
	bare := assess.Finding{Key: "banner/here", Host: "here", Severity: "info", Title: "no banner"}
	decoys := assess.Finding{Key: "decoy/here/list-review", Host: "here", Severity: "medium", Title: "the decoy list waits"}
	gone := one("here", "expected", "Mine")
	all := []assess.Finding{one("there", "b", "Odd B"), one("nossh", "c", "Odd C"), one("tux", "d", "Odd D"), bare, decoys, gone,
		one("here", "a", "Odd A"), one("here", "again", "Odd A")}
	notOpen := func(f assess.Finding) string {
		if f.Key == gone.Key {
			return "you said you expect this"
		}
		return ""
	}

	// auto_actions none: nothing is planned, and every finding says why.
	b, err := All(environment(t, "| auto_actions | none |\n", all...), "here", notOpen)
	if err != nil || len(b.Do) != 0 {
		t.Fatalf("none: %v %+v", err, b)
	}

	env := environment(t, "| auto_actions | approve |\n| remote_fixes | ssh |\n", all...)
	b, err = All(env, "here", notOpen)
	if err != nil {
		t.Fatal(err)
	}
	var do []string
	for _, p := range b.Do {
		do = append(do, p.Finding.Key)
	}
	// This computer first, then the other host.
	if got := strings.Join(do, " "); got != "events/here/a events/here/again events/there/b" {
		t.Errorf("planned: %s", got)
	}
	left := map[string]string{}
	for _, l := range b.Left {
		left[l.Finding.Key] = l.Why
	}
	for key, want := range map[string]string{"events/nossh/c": "ssh", "events/tux/d": "Windows", "banner/here": "no fix", "decoy/here/list-review": "decoy list"} {
		if !strings.Contains(left[key], want) {
			t.Errorf("left %s: %q, want it to say %q", key, left[key], want)
		}
	}
	if _, ok := left[gone.Key]; ok || len(b.Left) != 4 {
		t.Errorf("a finding that is not open was listed: %v", left)
	}
	if a, h := b.Admin(), b.Here(); len(a) != 2 || len(h) != 1 || h[0].Host.Name != "there" {
		t.Errorf("parts: %d admin, %d here", len(a), len(h))
	}
	if hosts := Hosts(b.Do); strings.Join(hosts, " ") != "here there" {
		t.Errorf("hosts: %v", hosts)
	}

	// Two findings that name the same fix have it run once.
	ran := map[string]bool{}
	if q := b.Do[0].Fresh(ran); len(q.Steps) != 1 {
		t.Errorf("first: %+v", q.Steps)
	}
	if q := b.Do[1].Fresh(ran); len(q.Steps) != 0 || len(b.Do[1].Steps) != 1 {
		t.Errorf("the same fix would run twice: %+v", q.Steps)
	}
	if q := b.Do[2].Fresh(ran); len(q.Steps) != 1 {
		t.Errorf("another host's fix was taken for the same: %+v", q.Steps)
	}
}

// Controlled folder access is turned on by presses only. Its first step, which
// stops nothing, may be part of "Fix all"; turning it fully on can stop a
// program the owner uses, so that waits for Fix this on its own finding. And
// whitehat never takes either step by itself, whatever the charter says and
// however severe the finding is on a critical host.
func TestControlledFolderAccessNeedsAPress(t *testing.T) {
	cfa := func(name, control string) assess.Finding {
		return assess.Finding{Key: "ransomware/here/" + name, Host: "here", Severity: "critical", Title: name, Fixes: []assess.Fix{{Kind: "control", Target: control}}}
	}
	env := environment(t, "| auto_actions | safe |\n| finding_fixes | alone |\n", cfa("cfa-off", "cfa-audit"), cfa("cfa-audit", "cfa-on"), one("here", "a", "Odd A"))
	b, err := All(env, "here", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Do) != 2 || len(b.Left) != 1 || b.Left[0].Finding.Key != "ransomware/here/cfa-audit" || !strings.Contains(b.Left[0].Why, "press Fix this on it") {
		t.Errorf("Fix all: %d to do, left %+v", len(b.Do), b.Left)
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		t.Fatal(err)
	}
	if alone := b.Alone(c); len(alone) != 1 || alone[0].Finding.Key != "events/here/a" {
		t.Errorf("by itself: %+v", alone)
	}
	// Fix this on the finding still turns it fully on.
	if p, err := For(env, "ransomware/here/cfa-audit", "here"); err != nil || p.Blocked != "" || len(p.Steps) != 1 {
		t.Errorf("Fix this: %v %+v", err, p)
	}
}

// What whitehat applies by itself under finding_fixes: alone: findings of
// medium severity or worse, the most severe first; not a plan whose every step
// is a protection the run alone keeps; another host's only with
// remote_fixes: alone.
func TestBatchAlone(t *testing.T) {
	plan := func(host, sev string, local bool, steps ...Step) *Plan {
		return &Plan{Finding: assess.Finding{Key: "k/" + host + "/" + sev, Host: host, Severity: sev}, Host: charter.Host{Name: host}, Local: local, Steps: steps}
	}
	svc := Step{Kind: "service-disable", Target: "Odd"}
	b := &Batch{Do: []*Plan{
		plan("here", "medium", true, svc),
		plan("here", "low", true, svc),
		plan("here", "critical", true, svc),
		plan("here", "high", true, Step{Kind: "control", Target: "firewall-on"}),
		plan("here", "high", true, Step{Kind: "control", Target: "smb1-off"}),
		plan("there", "high", false, svc),
	}}
	got := func(c *charter.Charter) string {
		var out []string
		for _, p := range b.Alone(c) {
			out = append(out, p.Finding.Key+"|"+p.Steps[0].Target)
		}
		return strings.Join(out, " ")
	}
	c := &charter.Charter{}
	if s := got(c); s != "k/here/critical|Odd k/here/high|smb1-off k/here/medium|Odd" {
		t.Errorf("alone: %s", s)
	}
	c.Rules.AutoAlso = []string{"smb1-off"}
	if s := got(c); s != "k/here/critical|Odd k/here/medium|Odd" {
		t.Errorf("a protection the run alone keeps was taken: %s", s)
	}
	c.Rules.RemoteFixes, c.Rules.AutoActions = "alone", "safe"
	if s := got(c); s != "k/here/critical|Odd k/there/high|Odd k/here/medium|Odd" {
		t.Errorf("with remote_fixes: alone: %s", s)
	}
	if (&Plan{}).KeptAlone(nil) {
		t.Error("a plan without steps is kept by the run alone")
	}
}
