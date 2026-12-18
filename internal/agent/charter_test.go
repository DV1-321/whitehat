package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whitehat/internal/charter"
)

const charterText = "---\nenvironment: t\n---\n## Hosts\n| host | os | criticality | ssh |\n|---|---|---|---|\n| pc1 | windows | high | |\n| pc2 | linux | high | me@pc2 |\n\n## Rules\n| rule | value |\n|---|---|\n| auto_actions | approve |\n"

// A round notes the rules once, and says what changed until the owner accepts.
func TestCharterChanges(t *testing.T) {
	env := t.TempDir()
	p := filepath.Join(env, "CHARTER.md")
	load := func(text string) *charter.Charter {
		t.Helper()
		os.WriteFile(p, []byte(text), 0o640)
		c, err := charter.Load(p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := load(charterText)
	if _, ok := SeenCharter(env); ok {
		t.Fatal("a record before any round")
	}
	if err := AcceptCharter(env, c, now); err != nil {
		t.Fatal(err)
	}
	seen, ok := SeenCharter(env)
	if !ok || len(CharterChanges(seen.Terms, TermsOf(c))) != 0 {
		t.Fatal("the charter differs from itself")
	}
	// A comment or a new listener is not a change of the rules.
	c = load(charterText + "\nSome words of the owner.\n")
	if ch := CharterChanges(seen.Terms, TermsOf(c)); len(ch) != 0 {
		t.Errorf("prose counted as a change: %v", ch)
	}
	wide := strings.Replace(charterText, "| auto_actions | approve |", "| auto_actions | safe |\n| auto_actions_also | smb1-off |\n| remote_fixes | ssh |\n| log_retention_days | 7 |", 1)
	wide = strings.Replace(wide, "| pc2 | linux | high | me@pc2 |", "| pc2 | linux | high | root@elsewhere |\n| pc3 | linux | low | |", 1)
	c = load(wide)
	got := strings.Join(CharterChanges(seen.Terms, TermsOf(c)), "; ")
	for _, want := range []string{"auto_actions went from approve to safe", "auto_actions_also went from none to smb1-off", "remote_fixes went from off to ssh",
		"log_retention_days went from 30 to 7", "the hosts were pc1,pc2 and are now pc1,pc2,pc3", "where fixes can be sent was pc2=me@pc2 and is now pc2=root@elsewhere"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in: %s", want, got)
		}
	}
	// The Settings page accepts its one rule and no other.
	shared := load(strings.Replace(wide, "| remote_fixes | ssh |", "| remote_fixes | ssh |\n| share_decisions | pool |", 1))
	if err := AcceptRule(env, "share_decisions", shared); err != nil {
		t.Fatal(err)
	}
	seen, _ = SeenCharter(env)
	got = strings.Join(CharterChanges(seen.Terms, TermsOf(shared)), "; ")
	if strings.Contains(got, "share_decisions") || !strings.Contains(got, "auto_actions went from approve to safe") {
		t.Errorf("after accepting one rule: %s", got)
	}
	// A record of before a rule existed says nothing about it, except for the
	// one that lets whitehat change its own programs.
	delete(seen.Terms, "self_update")
	delete(seen.Terms, "mcp")
	updates := load(strings.Replace(wide, "| remote_fixes | ssh |", "| remote_fixes | ssh |\n| self_update | alone |\n| mcp | read |", 1))
	if got := strings.Join(CharterChanges(seen.Terms, TermsOf(updates)), "; "); !strings.Contains(got, "self_update went from off to alone") || strings.Contains(got, "mcp") {
		t.Errorf("a record without the newest rule: %s", got)
	}
	if got := strings.Join(CharterChanges(seen.Terms, TermsOf(shared)), "; "); strings.Contains(got, "self_update") {
		t.Errorf("a rule that is off was reported: %s", got)
	}
	// The same for the alarm test and closing unused ports; containment is
	// told only when it becomes auto.
	for _, k := range []string{"live_drill", "unused_ports", "containment"} {
		delete(seen.Terms, k)
	}
	alone := load(strings.Replace(wide, "| remote_fixes | ssh |", "| remote_fixes | ssh |\n| live_drill | weekly |\n| unused_ports | close |\n| containment | allowed |", 1))
	got = strings.Join(CharterChanges(seen.Terms, TermsOf(alone)), "; ")
	if !strings.Contains(got, "live_drill went from off to weekly") || !strings.Contains(got, "unused_ports went from off to close") || strings.Contains(got, "containment") {
		t.Errorf("new rules: %s", got)
	}
	auto := load(strings.Replace(wide, "| remote_fixes | ssh |", "| remote_fixes | ssh |\n| containment | auto |", 1))
	if got := strings.Join(CharterChanges(seen.Terms, TermsOf(auto)), "; "); !strings.Contains(got, "block a known attacker address by itself") {
		t.Errorf("containment auto: %s", got)
	}
	// The record is a file others can write: what it says is not printed as it is.
	seen.Terms["auto_actions"] = "none\x1b[2J; run this: `x`"
	if got := CharterChanges(seen.Terms, TermsOf(shared))[0]; strings.ContainsAny(got, "\x1b`;[") {
		t.Errorf("text from the record was printed: %q", got)
	}
	if err := AcceptCharter(env, shared, now); err != nil {
		t.Fatal(err)
	}
	seen, _ = SeenCharter(env)
	if len(CharterChanges(seen.Terms, TermsOf(shared))) != 0 {
		t.Error("changes remain after accepting")
	}
}

// The new items of the list, their order, and what a message box is for.
func TestNeedsUrgent(t *testing.T) {
	s := State{Now: now, Env: "home", Likely: []string{"pc1", "pc2"}, Questions: 1,
		Cases:    []CaseNote{{ID: "20261203T1100Z-pc1", Host: "pc1", Opened: now, Done: 2, Total: 6, Next: "Go through every sign."}},
		Isolated: now, Charter: []string{"auto_actions went from approve to safe"}, CharterSince: now,
		Warned:    []Warn{{Host: "pc1", Count: 3, Signs: []string{"an event log was cleared"}}, {Host: "pc3", Count: 1, Signs: []string{"an event log was cleared"}}},
		WatchHost: "pc3", WatchLast: now, WatchStopped: true,
	}
	got := Needs(s, true)
	var kinds []string
	for _, n := range got {
		kinds = append(kinds, n.Kind+":"+n.Host)
	}
	// pc1 has a case, so its compromise and its warnings are said there.
	want := "case:pc1 isolated: compromise:pc2 charter: watch-warn:pc3 question: watch:pc3"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("needs:\n got %s\nwant %s", strings.Join(kinds, " "), want)
	}
	if !strings.Contains(got[0].Text, "2 of 6 steps are marked done. Next: Go through every sign.") || !strings.Contains(got[0].How, "case -env home -show 20261203T1100Z-pc1") {
		t.Errorf("case: %+v", got[0])
	}
	if !strings.Contains(got[3].How, "charter -env home -accept") {
		t.Errorf("charter: %+v", got[3])
	}
	if n := Urgent(nil, got); n != 5 {
		t.Errorf("urgent with no round before: %d", n)
	}
	if n := Urgent(got, got); n != 0 {
		t.Errorf("urgent with nothing new: %d", n)
	}
	before := []Need{{Kind: "case", Host: "pc1"}, {Kind: "question"}, {Kind: "watch-warn", Host: "pc1"}}
	if n := Urgent(before, got); n != 4 {
		t.Errorf("urgent: %d", n)
	}
}

// A live watch that ran no check for a while is on the list, not urgent, and
// not when the watch has stopped altogether (that item says more).
func TestWatchGap(t *testing.T) {
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	s := State{WatchGapHost: "pc3", WatchGaps: []Span{{From: now.Add(-3 * time.Hour), To: now.Add(-170 * time.Minute)}, {From: now.Add(-time.Hour), To: now.Add(-35 * time.Minute)}}}
	var found string
	for _, n := range Needs(s, true) {
		if n.Kind == "watch-gap" {
			found = n.Text
		}
	}
	if !strings.Contains(found, "2 times") || !strings.Contains(found, "35 minutes in all") || !strings.Contains(found, "11:00 UTC to 2026-03-04 11:25 UTC") {
		t.Fatalf("gap item: %q", found)
	}
	s.WatchStopped = true
	for _, n := range Needs(s, true) {
		if n.Kind == "watch-gap" {
			t.Fatal("gap named beside a stopped watch")
		}
	}
}

func TestLooks(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	none := func(string, string) (time.Time, []map[string]string, bool) { return time.Time{}, nil, false }
	want := []Want{{Host: "pc1", Look: "scripts", Why: "728 sign-ins"}}
	if a, b, err := SyncLooks(env, want, none, now); err != nil || a != 1 || b != 0 {
		t.Fatalf("first: %d %d %v", a, b, err)
	}
	// Asked once, not again while it waits; it is on the list.
	if a, _, _ := SyncLooks(env, want, none, now.Add(time.Hour)); a != 0 || len(AskedLooks(env)) != 1 {
		t.Fatalf("asked twice")
	}
	needs := Needs(State{Now: now, Looks: AskedLooks(env)}, true)
	if len(needs) != 1 || needs[0].Kind != "look" || !strings.Contains(needs[0].How, "whitehat collect -look scripts") || !strings.Contains(needs[0].Text, "728 sign-ins") {
		t.Fatalf("needs: %+v", needs)
	}
	// An inventory older than the request does not answer it; a newer one does.
	old := func(string, string) (time.Time, []map[string]string, bool) {
		return now.Add(-time.Hour), []map[string]string{{"name": "x"}}, true
	}
	if _, b, _ := SyncLooks(env, want, old, now.Add(2*time.Hour)); b != 0 {
		t.Fatalf("an older inventory answered")
	}
	fresh := func(string, string) (time.Time, []map[string]string, bool) {
		return now.Add(3 * time.Hour), []map[string]string{{"name": "scp.exe"}}, true
	}
	if a, b, _ := SyncLooks(env, want, fresh, now.Add(4*time.Hour)); a != 0 || b != 1 {
		t.Fatalf("answer: %d %d", a, b)
	}
	got := AskedLooks(env)
	if len(got) != 1 || got[0].Answered.IsZero() || got[0].Rows[0]["name"] != "scp.exe" {
		t.Fatalf("kept: %+v", got)
	}
	// Answered: not asked again for 30 days, then asked again.
	if a, _, _ := SyncLooks(env, want, none, now.Add(48*time.Hour)); a != 0 {
		t.Fatalf("asked again after an answer")
	}
	if a, _, _ := SyncLooks(env, want, none, now.Add(31*24*time.Hour)); a != 1 || len(AskedLooks(env)) != 1 {
		t.Fatalf("not asked again after 30 days")
	}
	// The answer to "power" words the watch's gap.
	s := State{Now: now, WatchGapHost: "pc3", WatchGaps: []Span{{From: now.Add(-time.Hour), To: now.Add(-50 * time.Minute)}}, Slept: 4, SleptAt: now}
	if n := Needs(s, true); len(n) != 1 || !strings.Contains(n[0].Text, "went to sleep 4 times") {
		t.Fatalf("slept: %+v", n)
	}
}
