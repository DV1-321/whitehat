package agent

import (
	"strings"
	"testing"
	"time"
)

func TestParsePower(t *testing.T) {
	p, ok := ParsePower("ev 1074 2026-03-04T07:05:25Z\r\nev 6006 2026-03-04T07:05:37Z\r\nev x y\r\nnoise\r\nac-sleep 0\r\ndone\r\n")
	if !ok || len(p.Events) != 2 || p.Events[0].ID != 1074 || p.ACSleep != 0 {
		t.Fatalf("parsed: %+v %v", p, ok)
	}
	// An answer that did not reach its end, or that says the log could not be
	// read, concludes nothing.
	if _, ok := ParsePower("ev 6005 2026-03-04T07:05:25Z\n"); ok {
		t.Fatal("an answer without its end was taken")
	}
	if _, ok := ParsePower("failed\ndone\n"); ok {
		t.Fatal("a log that could not be read was taken")
	}
	if p, _ := ParsePower("done\n"); p.ACSleep != -1 {
		t.Fatalf("sleep setting not read is not known: %d", p.ACSleep)
	}
}

func TestExplain(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 3, 4, h, m, 0, 0, time.UTC) }
	g := Span{From: at(7, 4), To: at(14, 32)}
	ev := func(id, h, m int) PowerEvent { return PowerEvent{ID: id, At: at(h, m)} }
	for _, c := range []struct {
		want   string
		events []PowerEvent
	}{
		{"off", []PowerEvent{ev(1074, 7, 5), ev(6006, 7, 5), ev(6005, 14, 31)}},
		{"off", []PowerEvent{ev(6005, 14, 33)}}, // the start is noted a little after the watch's first check
		{"crash", []PowerEvent{ev(6005, 14, 31), ev(6008, 14, 31)}},
		{"crash", []PowerEvent{ev(41, 14, 31), ev(6005, 14, 31)}},
		{"sleep", []PowerEvent{ev(42, 7, 3), ev(1, 14, 31)}},
		{"awake", []PowerEvent{ev(6005, 3, 0), ev(42, 20, 0)}}, // records of other times say nothing about this stretch
		{"awake", nil},
	} {
		if got := Explain(g, Power{Events: c.events}); got != c.want {
			t.Errorf("%v: %s, want %s", c.events, got, c.want)
		}
	}
}

func TestNoteCauses(t *testing.T) {
	env := t.TempDir()
	now := time.Date(2026, 3, 4, 16, 0, 0, 0, time.UTC)
	g := Span{From: now.Add(-9 * time.Hour), To: now.Add(-2 * time.Hour)}
	p := Power{Events: []PowerEvent{{ID: 6005, At: now.Add(-2*time.Hour - time.Minute)}}, ACSleep: 0}
	fresh, err := NoteCauses(env, []Span{g}, p, now)
	if err != nil || len(fresh) != 1 || fresh[0].Cause != "off" || !strings.Contains(fresh[0].Said(), "switched off or restarted") {
		t.Fatalf("first note: %+v %v", fresh, err)
	}
	// The same stretch is explained once.
	if fresh, _ := NoteCauses(env, []Span{g}, Power{}, now); len(fresh) != 0 {
		t.Fatalf("explained twice: %+v", fresh)
	}
	gaps := []Span{g, {From: now.Add(-time.Hour), To: now.Add(-30 * time.Minute)}}
	if off := FillCauses(env, gaps); !off || gaps[0].Cause != "off" || gaps[1].Cause != "" {
		t.Fatalf("filled: %+v %v", gaps, off)
	}
	// A stretch the watch has since made longer is a new one.
	g.To = g.To.Add(time.Hour)
	if fresh, _ := NoteCauses(env, []Span{g}, p, now); len(fresh) != 1 {
		t.Fatal("a stretch that grew kept its old cause")
	}
}

// What the list says about a stretch depends on what a round found.
func TestWatchGapCauses(t *testing.T) {
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	gap := func(cause string) Span {
		return Span{From: now.Add(-3 * time.Hour), To: now.Add(-time.Hour), Cause: cause}
	}
	item := func(s State) (string, string) {
		for _, n := range Needs(s, true) {
			if n.Kind == "watch-gap" {
				return n.Text, n.How
			}
		}
		return "", ""
	}
	if text, _ := item(State{WatchGapHost: "pc3", WatchGaps: []Span{gap("off")}}); text != "" {
		t.Fatalf("a computer that was switched off is on the list: %q", text)
	}
	text, how := item(State{WatchGapHost: "pc3", WatchGaps: []Span{gap("off"), gap("crash")}})
	if !strings.Contains(text, "1 time") || !strings.Contains(text, "lost power or crashed") || !strings.Contains(how, "perfmon") {
		t.Fatalf("crash: %q / %q", text, how)
	}
	text, how = item(State{Env: "e", WatchGapHost: "pc3", WatchGaps: []Span{gap("awake"), gap("sleep")}})
	if !strings.Contains(text, "held up") || !strings.Contains(how, "whitehat doctor -env e") {
		t.Fatalf("awake: %q / %q", text, how)
	}
	text, how = item(State{WatchGapHost: "pc3", WatchGaps: []Span{gap("sleep")}, SleepOff: true})
	if !strings.Contains(text, "already set never to sleep") || strings.Contains(how, "powercfg") {
		t.Fatalf("sleep with sleep off: %q / %q", text, how)
	}
	if _, how = item(State{WatchGapHost: "pc3", WatchGaps: []Span{gap("sleep")}}); !strings.Contains(how, "powercfg") {
		t.Fatalf("sleep: %q", how)
	}
	// One stretch nobody looked up keeps the older words for all.
	if text, _ = item(State{WatchGapHost: "pc3", WatchGaps: []Span{gap("crash"), gap("")}}); !strings.Contains(text, "asleep or off, or the watch was held up") {
		t.Fatalf("unknown: %q", text)
	}
}
