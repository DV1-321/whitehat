package agent

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func TestSteps(t *testing.T) {
	h := time.Hour
	for _, c := range []struct {
		name                  string
		s                     State
		feeds, assess, briefs bool
	}{
		{"nothing collected", State{Now: now, FeedsAt: now.Add(-h)}, false, false, false},
		{"no feeds, first inventory", State{Now: now, Inventory: now.Add(-h)}, true, true, false},
		{"all current", State{Now: now, FeedsAt: now.Add(-h), Inventory: now.Add(-5 * h), Assessed: now.Add(-2 * h), Due: 3}, false, false, true},
		{"new inventory", State{Now: now, FeedsAt: now.Add(-30 * h), Inventory: now.Add(-h), Assessed: now.Add(-2 * h)}, true, true, false},
		{"old assessment", State{Now: now, FeedsAt: now.Add(-h), Inventory: now.Add(-90 * h), Assessed: now.Add(-25 * h)}, false, true, false},
	} {
		f, _ := NeedFeeds(c.s)
		a, _ := NeedAssess(c.s)
		b, _ := NeedBrief(c.s, true)
		if f != c.feeds || a != c.assess || b != c.briefs {
			t.Errorf("%s: feeds %v assess %v brief %v", c.name, f, a, b)
		}
		if b, _ := NeedBrief(c.s, false); b {
			t.Errorf("%s: a briefing without a model", c.name)
		}
	}
}

// The list is in a fixed order, and says only what the state holds.
func TestNeeds(t *testing.T) {
	day := 24 * time.Hour
	s := State{Now: now, Env: "home", MaxAge: 7, Assessed: now, Likely: []string{"pc1"}, Questions: 2, Fixable: 1, Due: 4, Drafts: 1, AloneOn: true,
		Hosts: []Host{{Name: "pc1", Collector: "osquery", Collected: now.Add(-day)}, {Name: "pc2", Collector: "osquery", Collected: now.Add(-9 * day)},
			{Name: "phone1", OS: "android", Collector: "adb"}, {Name: "tv", Collector: "none"}},
		Follow: []Follow{{Host: "pc1", Title: "Firewall on", State: "back", Key: "firewall/pc1/off"}, {Host: "pc1", Title: "UAC on", State: "waiting"},
			{Host: "pc2", Title: "UAC on", State: "waiting"}, {Host: "pc1", Title: "Guest off", State: "held"}},
	}
	got := Needs(s, false)
	var kinds []string
	for _, n := range got {
		kinds = append(kinds, n.Kind+":"+n.Host)
	}
	want := "compromise:pc1 fix-back:pc1 question: collect:pc2 collect:phone1 fix: confirm:pc1 draft: alone: model:"
	if strings.Join(kinds, " ") != want {
		t.Errorf("needs:\n got %s\nwant %s", strings.Join(kinds, " "), want)
	}
	for _, n := range got {
		if n.Kind == "collect" && n.Host == "phone1" && !strings.Contains(n.How, "collect-android -env home -host phone1") {
			t.Errorf("phone: %q", n.How)
		}
		if n.Kind == "collect" && n.Host == "pc2" && !strings.Contains(n.Text, "9 days old; the charter allows 7") {
			t.Errorf("stale: %q", n.Text)
		}
	}
	if n := Needs(State{Now: now, Hosts: []Host{{Name: "pc1", Collector: "osquery", Collected: now}}}, true); len(n) != 0 {
		t.Errorf("a quiet environment needs: %+v", n)
	}
}

func TestRoundRecord(t *testing.T) {
	env := t.TempDir()
	if _, ok := Last(env); ok {
		t.Fatal("a round before any was made")
	}
	old := &Round{At: now.Add(-40 * 24 * time.Hour), Steps: []Step{{ID: "assess", Why: "x", OK: true}}}
	if err := old.Save(env); err != nil {
		t.Fatal(err)
	}
	r := &Round{At: now, Model: "m", Steps: []Step{{ID: "feeds", Why: "there is no threat data yet", OK: false, Note: "offline"}}, Needs: []Need{{Kind: "question", Text: "Answer."}}}
	if err := r.Save(env); err != nil {
		t.Fatal(err)
	}
	got, ok := Last(env)
	if !ok || !got.At.Equal(now) || len(got.Needs) != 1 || got.Steps[0].Did() != "tried and failed: fetched the public threat data" {
		t.Fatalf("last: %+v", got)
	}
	if txt := got.Text(); !strings.Contains(txt, "1. Answer.") || !strings.Contains(txt, "(offline)") {
		t.Errorf("text:\n%s", txt)
	}
}

// Lines of inquiry: one that ended "suspicious" is asked about, one still
// followed is said and asks for nothing.
func TestInquiryNotes(t *testing.T) {
	at := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	s := State{Now: at, Env: "E", Inquiries: []InquiryNote{
		{ID: "aa11", Host: "here", Title: "here has 1 new listening port", Kind: "suspicious", Looks: 2, Opened: at.Add(-72 * time.Hour)},
		{ID: "bb22", Host: "there", Title: "there has a new service", Kind: "following", Looks: 1, Opened: at.Add(-24 * time.Hour)},
	}}
	var got []Need
	for _, n := range Needs(s, true) {
		if n.Kind == "inquiry" {
			got = append(got, n)
		}
	}
	if len(got) != 1 || got[0].Rank <= urgentRank || got[0].Host != "here" || !strings.Contains(got[0].Text, "over 2 looks") ||
		!strings.Contains(got[0].Text, "no proof") || !strings.Contains(got[0].How, "whitehat inquiries -env E -show aa11") {
		t.Errorf("needs: %+v", got)
	}
	f := Following(s)
	if len(f) != 1 || !strings.Contains(f[0], "there has a new service") || !strings.Contains(f[0], "looked again 1 time") || !strings.Contains(f[0], "bb22") {
		t.Errorf("following: %v", f)
	}
}
