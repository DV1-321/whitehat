// Package agent is whitehat's standing round: the one place that looks at the
// whole environment folder, decides what whitehat should do next by itself,
// and says what it needs from the owner.
//
// "whitehat agent" makes one round. A scheduled task (or the page, while it
// runs) starts it once an hour. The standing check for news starts one
// sooner, when the threat data changed, the live watch wrote a warning, the
// charter was written or an inventory arrived: those say when a round runs,
// never what it does. No finding, feed, inventory or model words a step.
//
// What a round may do by itself is this list and no more:
//   - fetch the public threat data, when the local copy is older than a day;
//   - assess, when an inventory has arrived since the last assessment or that
//     assessment is older than a day;
//   - have the local model write a briefing, when a model was named and there
//     are findings the owner has not been briefed on;
//   - have that model draft one check from an answer "I do not expect this"
//     (internal/rules). A draft checks nothing until the owner approves it;
//   - open a case file for a host that shows the signs of a likely compromise,
//     and mark the steps of an open case that the folder shows were done
//     (internal/incident);
//   - follow a question from round to round: have that model look again at
//     a finding it could not settle, when a newer inventory of the host has
//     arrived (internal/inquiry). A look reads this folder and nothing else;
//   - write down a closer look it asks a host for, by name from a fixed
//     list, and keep the answer an inventory brings (looks.go);
//   - note the charter's rules the first time, so a later round can say that
//     they changed (charter.go);
//   - look up, in Windows' own log on the computer it runs on, why the live
//     watch ran no check for a while (gaps.go);
//   - rewrite the overview.
//
// Each of these reads the environment folder (and the public feeds) and
// writes into it. Three more go further, and each is the owner's to allow
// (reach.go): read another host again over SSH when its inventory is a day
// old, put right there what whitehat may put right alone here, and start one
// of whitehat's own scheduled tasks that has stopped. A round approves
// nothing. Everything else it puts on a list for the owner, in whitehat's own
// words, most urgent first.
//
// The order of that list is a fixed rule in this file. No model ranks, adds
// or words an item.
package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"whitehat/internal/safefile"
	"whitehat/internal/wording"
)

const (
	// Dir is the folder of the environment that keeps the rounds.
	Dir = "agent"
	// Day is how old threat data or an assessment may be before a round
	// renews it.
	Day = 24 * time.Hour
	// Quiet is how long after its last round the overview says that the agent
	// has stopped making rounds.
	Quiet = 26 * time.Hour
	// keep is how long the record of a round is kept.
	keep  = 30 * 24 * time.Hour
	last  = "last-round.json"
	lines = "rounds.jsonl"
)

// startAll has the owner register whitehat's own scheduled tasks, or register
// them again, on the computer they sit at.
var startAll = wording.In("press \"Start with this computer\" on whitehat's page (Windows asks once), or run: whitehat tasks -register")

// Host is what a round knows about one host of the charter.
type Host struct {
	Name      string
	OS        string
	Collector string    // osquery, adb or none
	Collected time.Time // its newest inventory; zero when there is none
	Local     bool      // the computer whitehat runs on
	// Reads: the charter lets a round read this host again by itself, over
	// SSH (scheduled_collection: hosts), and it is a host that can be read so.
	// Fixes: the charter lets whitehat act alone there (remote_fixes: alone).
	Reads, Fixes bool
	Reach        Reached // what was last tried there (reach.go)
	// Unconfirmed is when the newest fix there was made that no inventory has
	// confirmed yet; zero when there is none. Confirms: this is the computer
	// whitehat runs on, and its own task reads it again after a fix.
	Unconfirmed time.Time
	Confirms    bool
	// ReadBy is the version of the whitehat that made its newest inventory.
	// Behind: that is older than this whitehat, and no read was tried since
	// this whitehat was installed here (the round sets it; reach.go).
	ReadBy string
	Behind bool
	// Lead: this whitehat waits to install a newer release until another
	// computer of the charter has run it (self_update: follow), and this host
	// runs whitehat, so it can be that computer (the round sets it; reach.go).
	Lead bool
}

// Follow is one fix whitehat is following (see internal/report, follow.go).
type Follow struct {
	Host, Title, State, Key string
}

// State is everything a round looks at. internal/report fills it from the
// environment folder.
type State struct {
	Now     time.Time
	Env     string // as the owner would type it, for the commands in the list
	MaxAge  int    // the charter's max_snapshot_age_days
	Hosts   []Host
	FeedsAt time.Time // when the oldest of the threat-data sources was fetched; zero: never
	// FeedsNew is when a download of threat data last brought something
	// different; zero when that was never noted.
	FeedsNew time.Time
	Assessed time.Time // the newest assessment; zero: none
	// Inventory is when the newest inventory file arrived.
	Inventory time.Time
	Likely    []string // hosts the newest assessment calls a likely compromise
	Due       int      // open findings the owner has not been briefed on
	Questions int      // questions waiting for the owner's answer
	Fixable   int      // open findings of medium severity or worse that name a built-in fix
	Follow    []Follow
	// FixesAlone: the charter says finding_fixes: alone, so whitehat applies
	// those fixes by itself. Fixable is then what it applies at its next
	// chance, and Later what did not take and waits for its next try. Stuck
	// are the findings it tried to fix alone as often as it tries and that are
	// still open; Tried is how often.
	FixesAlone bool
	Later      int
	// Waiting: with finding_fixes: alone, the open findings of medium
	// severity or worse with a built-in fix that whitehat leaves for the
	// owner (it removes something for good, or the charter does not let it
	// reach the host alone).
	Waiting int
	Stuck   []Follow
	Tried   int
	// Alike are the findings whitehat set aside by itself, the way the owner
	// answered them before (auto_answers: alike).
	Alike []Follow
	// Drafts is how many checks a model has drafted that wait for the owner
	// to read them (see internal/rules).
	Drafts int
	// AloneOn: the charter says auto_actions: safe. AloneRun is the last run
	// alone on this computer; zero when none is recorded.
	AloneOn  bool
	AloneRun time.Time
	// Cases are the open case files (internal/incident).
	Cases []CaseNote
	// Isolated is when this computer was cut off the network, if it still is.
	Isolated time.Time
	// Warned is what the live watch warned about in the last day, by host.
	Warned []Warn
	// Exposed are the ports of a host that addresses on lists of known
	// attacker addresses reached from the internet in the last day, by the
	// live watch there, while that is no more than ExposedFor old.
	Exposed []Exposure
	// WatchHost is the host the live watch last ran on, and WatchLast its
	// last check. WatchStopped: it ran as a standing watch and no longer does.
	WatchHost    string
	WatchLast    time.Time
	WatchStopped bool
	// WatchGaps are the times in the last day when the live watch on
	// WatchGapHost ran no check for much longer than its interval.
	WatchGapHost string
	WatchGaps    []Span
	// Slept is how often, by its own log, WatchGapHost went to sleep in the 7
	// days before SleptAt: the answer to the closer look "power". SleptAt is
	// zero when there is no answer.
	Slept   int
	SleptAt time.Time
	// SleepOff: by what a round read there, that computer is set never to sleep
	// by itself on mains power (gaps.go).
	SleepOff bool
	// Looks are the closer looks a round asked for that no inventory has
	// answered yet (looks.go).
	Looks []AskedLook
	// Habits are the changes in what happens regularly between hosts that a
	// round noted in the last 7 days (habits.go), in whitehat's own words.
	Habits []string
	// Charter is what differs between the charter a round last knew and the
	// one there is now, in whitehat's words; CharterSince is when it knew it.
	Charter      []string
	CharterSince time.Time
	// Exploited are open weaknesses that became known as used in attacks
	// within the last week (exploited.go).
	Exploited []Exploit
	// Update says, in whitehat's words, that an update of itself on this
	// computer was taken back or did not go through; empty when all is well.
	Update string
	// DrillFailed names the parts that did not do their part in
	// the last drill, at DrillAt; empty when it passed or none was run.
	DrillFailed []string
	DrillAt     time.Time
	// Alone is what the record of acting alone shows that a person should
	// look at, on this computer and on every other host whose own whitehat
	// reports it in its inventory. A round reaches none of them: each host
	// acts on itself, and this is the round reading what they said.
	Alone []AloneNote
	// NotifyOn: the charter says notifications: urgent. NotifySet: the owner
	// has set an address. NotifyFailed is when the last message failed; zero
	// when it went or none was sent.
	NotifyOn     bool
	NotifySet    bool
	NotifyFailed time.Time
	// Inquiries are the lines of inquiry a round follows, and those that
	// ended lately with the opinion "suspicious" (internal/inquiry).
	Inquiries []InquiryNote
	// Self is what is wrong with whitehat itself, per computer: scheduled
	// tasks that start another copy or end with an error, a round or a live
	// watch that went silent (internal/health).
	Self []SelfNote
}

// SelfNote is what is wrong with whitehat's own tasks on one computer.
type SelfNote struct {
	Host  string    // "": this computer
	Lines []string  // each thing, in whitehat's words
	AsOf  time.Time // the inventory this was read from; zero: read just now, here
	// Weak: every line is about a task that still runs and should only be
	// registered again (health.Weak), so nothing is missing and it can wait.
	Weak bool
	// Escalates: one of them is a task that a program running as the person
	// could use to gain administrator rights (health.Escalates).
	Escalates bool
}

// InquiryNote is one line of inquiry, as the list shows it.
type InquiryNote struct {
	ID, Host, Title string
	Kind            string // following, suspicious
	Looks           int
	Opened          time.Time
}

// titleOn is a finding's title with its host, which most titles already name.
func titleOn(title, host string) string {
	if strings.Contains(title, host) {
		return "\"" + title + "\""
	}
	return "\"" + title + "\" on " + host
}

// Following says, in whitehat's words, which questions it keeps looking
// into by itself. These are not things it needs from the owner.
func Following(s State) []string {
	var out []string
	for _, q := range s.Inquiries {
		if q.Kind != "following" {
			continue
		}
		looked := "it looks again when a newer inventory of " + q.Host + " arrives"
		if q.Looks > 0 {
			looked = "it has looked again " + plural(q.Looks, "time", "times") + " and looks once more when a newer inventory arrives"
		}
		out = append(out, titleOn(q.Title, q.Host)+", since "+q.Opened.UTC().Format("2006-01-02")+": "+looked+" (whitehat inquiries -show "+q.ID+")")
	}
	return out
}

// AloneNote is one thing the record of acting alone on a host shows.
type AloneNote struct {
	Host string
	// Kind is again (a protection had to be switched back on twice within a
	// day), failed (switching it back on did not take), update-failed (an
	// updater the owner ticked did not finish), update-down (an update
	// restarted a program that has not started again) or silent (the charter
	// there allows acting alone and no run is recorded near its inventory).
	Kind   string
	Titles []string  // the protections, in the catalogue's own words
	AsOf   time.Time // the inventory this was read from; zero: this computer's own record
}

// CaseNote is one open case, as the list shows it.
type CaseNote struct {
	ID, Host    string
	Opened      time.Time
	Done, Total int
	Next        string // the next step, in whitehat's fixed words; "" when all are marked
}

// Warn is the live watch's warnings about one host in the last day.
type Warn struct {
	Host  string
	Count int
	Signs []string // whitehat's fixed words for each kind of sign
}

// Exposure is the ports of one host that the internet reached.
type Exposure struct {
	Host  string
	Ports []OpenPort
}

// OpenPort is one port: the program behind it ("" when unknown), how many
// listed addresses reached it in the last day, and since when it is reached.
type OpenPort struct {
	Port    int
	Program string
	Count   int
	Since   time.Time
}

// ExposedFor is how long a port reached from the internet stays on the list
// of needs: long enough to be seen, and a port meant to be open leaves it.
const ExposedFor = 7 * Day

// urgentRank is the last rank that calls for the owner now: a case, a cut
// network, a changed charter, a fix that did not hold, a weakness newly used
// in attacks, a warning of the live watch, a failed drill.
const urgentRank = 3

// Pressing reports whether a need calls for the owner now (urgentRank).
func (n Need) Pressing() bool { return n.Rank <= urgentRank }

// NeedFeeds says whether a round should fetch the threat data, and why.
func NeedFeeds(s State) (bool, string) {
	switch {
	case s.FeedsAt.IsZero():
		return true, "there is no threat data yet"
	case s.Now.Sub(s.FeedsAt) > Day:
		return true, "the threat data is from " + s.FeedsAt.UTC().Format("2006-01-02 15:04 UTC") + ", more than a day ago"
	}
	return false, ""
}

// NeedAssess says whether a round should assess, and why.
func NeedAssess(s State) (bool, string) {
	switch {
	case s.Inventory.IsZero():
		return false, "" // nothing to assess
	case s.Assessed.IsZero():
		return true, "there is an inventory and no assessment yet"
	case s.Inventory.After(s.Assessed):
		return true, "an inventory has arrived since the assessment of " + s.Assessed.UTC().Format("2006-01-02 15:04 UTC")
	case s.FeedsNew.After(s.Assessed):
		return true, "the threat data changed at " + s.FeedsNew.UTC().Format("2006-01-02 15:04 UTC") + ", after the last assessment"
	case s.Now.Sub(s.Assessed) > Day:
		return true, "the last assessment is more than a day old, and the threat data has moved on since"
	}
	return false, ""
}

// NeedBrief says whether a round should have the model write a briefing.
func NeedBrief(s State, model bool) (bool, string) {
	if !model || s.Due == 0 || s.Assessed.IsZero() {
		return false, ""
	}
	return true, plural(s.Due, "open finding has", "open findings have") + " not been in a briefing"
}

// Need is one thing only the owner can do.
type Need struct {
	Rank int    `json:"rank"` // lower is more urgent
	Kind string `json:"kind"` // inquiry, case, isolated, compromise, charter, fix-back, exploited, watch-warn, exposed, drill, question, collect, reach, reach-fix, fix, fix-wait, fix-stuck, alike, confirm, draft, look, alone, alone-again, alone-failed, alone-update, alone-down, alone-host, notify, watch, watch-gap, model, habit, whitehat
	Host string `json:"host,omitempty"`
	Text string `json:"text"`
	How  string `json:"how,omitempty"` // a command or a place on the page
}

// Needs lists what the owner has to do, most urgent first. model says whether
// a local model is set up for this round.
func Needs(s State, model bool) []Need {
	var out []Need
	add := func(rank int, kind, host, text, how string) {
		out = append(out, Need{Rank: rank, Kind: kind, Host: host, Text: text, How: how})
	}
	env := s.Env
	if env == "" {
		env = "<folder>"
	}
	const stamp = "2006-01-02 15:04 UTC"
	hasCase := map[string]bool{}
	for _, c := range s.Cases {
		hasCase[c.Host] = true
		text := fmt.Sprintf("A case is open on %s since %s: %d of %d steps are marked done.", c.Host, c.Opened.UTC().Format(stamp), c.Done, c.Total)
		if c.Next != "" {
			text += " Next: " + c.Next
		} else {
			text += " Every step is marked. Close it with a note that says how it ended."
		}
		add(0, "case", c.Host, text, "whitehat case -env "+wording.Arg(env)+" -show "+c.ID)
	}
	if !s.Isolated.IsZero() {
		add(0, "isolated", "", "This computer has been cut off the network since "+s.Isolated.UTC().Format(stamp)+". Programs that were running on it are still running.",
			"When it is safe: whitehat isolate -env "+wording.Arg(env)+" -undo")
	}
	if len(s.Charter) > 0 {
		add(1, "charter", "", "CHARTER.md is not as whitehat knew it on "+s.CharterSince.UTC().Format(stamp)+": "+strings.Join(s.Charter, "; ")+
			". The charter binds whitehat as it is written now. If you made this change, say so. If you did not, something else changed your rules: put them back.",
			"Read it with: whitehat charter -env "+wording.Arg(env)+"   then accept it with: whitehat charter -env "+wording.Arg(env)+" -accept")
	}
	for _, n := range s.Self {
		if len(n.Lines) == 0 {
			continue
		}
		fix := startAll + ". Then: whitehat doctor"
		if wording.OS == "windows" {
			fix = startAll + ". Only a daily collection has a script of its own: scripts\\Schedule-Collect.ps1, from a PowerShell window opened as administrator (in the zip of the release). Then: whitehat doctor"
		}
		if n.Weak {
			where, how := "this computer", fix
			if n.Host != "" {
				where, how = n.Host+" (as of its inventory of "+n.AsOf.UTC().Format(stamp)+")", "On "+n.Host+": "+fix
			}
			risk := "."
			if n.Escalates {
				risk = ". Until then, a program running as your account could use them to gain administrator rights."
			}
			add(6, "whitehat", n.Host, "whitehat's own scheduled tasks on "+where+" run, but should be registered again: "+strings.Join(n.Lines, "; ")+risk, how)
			continue
		}
		if n.Host == "" {
			add(3, "whitehat", "", "whitehat's own scheduled tasks on this computer are not as they should be: "+strings.Join(n.Lines, "; ")+
				". Until that is put right, part of what whitehat does by itself here does not happen, and it cannot tell you.", fix)
			continue
		}
		add(3, "whitehat", n.Host, "On "+n.Host+" (as of its inventory of "+n.AsOf.UTC().Format(stamp)+"), whitehat's own scheduled tasks are not as they should be: "+strings.Join(n.Lines, "; ")+
			". Until that is put right, part of what whitehat does by itself there does not happen, and that computer cannot tell you.", "On "+n.Host+": "+fix)
	}
	for _, w := range s.Warned {
		if hasCase[w.Host] {
			continue // the case says it, with the steps
		}
		add(3, "watch-warn", w.Host, "The live watch on "+w.Host+" warned "+plural(w.Count, "time", "times")+" in the last day: "+strings.Join(w.Signs, "; ")+
			". One sign alone often has an innocent cause. Two different ones within half an hour are treated as an attack.",
			"whitehat watch -env "+wording.Arg(env)+" -status")
	}
	for _, e := range s.Exposed {
		var ports []string
		first := s.Now
		for _, p := range e.Ports {
			where := fmt.Sprintf("%d on port %d", p.Count, p.Port)
			if p.Program != "" {
				where += " (" + p.Program + ")"
			}
			ports = append(ports, where)
			if p.Since.Before(first) {
				first = p.Since
			}
		}
		if len(ports) == 0 {
			continue
		}
		it := map[bool]string{true: "that port is", false: "those ports are"}[len(ports) == 1]
		add(6, "exposed", e.Host, "Since "+first.UTC().Format(stamp)+", addresses on lists of known attacker addresses have reached "+e.Host+" from the internet, in the last day "+strings.Join(ports, ", ")+
			". So "+it+" open to the internet. A computer that offers something on the internet is reached like this every day, so the live watch counts it as no sign and blocks nothing for it. If you did not mean to offer it to the internet, close it: stop the program behind it, or take the port forward off your router. If you meant it, nothing more is needed: this leaves the list 7 days after it was first seen.",
			"whitehat watch -env "+wording.Arg(env)+" -status")
	}
	for _, e := range s.Exploited {
		add(2, "exploited", e.Host, plural(len(e.CVEs), "weakness", "weaknesses")+" on "+e.Host+" "+map[bool]string{true: "is", false: "are"}[len(e.CVEs) == 1]+
			" on CISA's list of weaknesses used in real attacks, and "+map[bool]string{true: "was", false: "were"}[len(e.CVEs) == 1]+" not when whitehat looked before "+e.Since.UTC().Format(stamp)+": "+listCVEs(e.CVEs)+
			". Either the list grew or a new inventory showed it. Attackers are using "+map[bool]string{true: "it", false: "these"}[len(e.CVEs) == 1]+" now, so the update for it comes before the other findings.",
			"The finding that names it is under Findings on the overview, with the update to install.")
	}
	if s.Update != "" {
		add(3, "update", "", s.Update, "To see where it stands, or to try it yourself from a PowerShell window opened as administrator: whitehat update -env "+wording.Arg(env))
	}
	if len(s.DrillFailed) > 0 {
		add(3, "drill", "", "The drill of "+s.DrillAt.UTC().Format(stamp)+" failed: given a made-up attack, this did not do its part: "+strings.Join(s.DrillFailed, ", ")+
			". Until a drill passes, do not rely on whitehat to warn you.",
			"whitehat drill -env "+wording.Arg(env))
	}
	if s.WatchStopped {
		add(9, "watch", s.WatchHost, "The live watch on "+s.WatchHost+" has stopped: its last check was "+s.WatchLast.UTC().Format(stamp)+". Until it runs again, nothing looks at that computer between collections.",
			startAll+". Only now, in a PowerShell window opened as administrator: whitehat watch -env "+wording.Arg(env))
	}
	// A stretch in which the computer was switched off or restarted properly
	// is not said: nothing is wrong, and nothing is the owner's to do.
	var gaps []Span
	for _, g := range s.WatchGaps {
		if g.Cause != "off" {
			gaps = append(gaps, g)
		}
	}
	if n := len(gaps); n > 0 && !s.WatchStopped {
		var all time.Duration
		long := gaps[0]
		// The cause that is said is the worst among them: a crash before a
		// watch that was held up, that before sleep.
		worst := map[string]int{"crash": 3, "awake": 2, "sleep": 1}
		kind := ""
		for _, g := range gaps {
			all += g.To.Sub(g.From)
			if g.To.Sub(g.From) > long.To.Sub(long.From) {
				long = g
			}
			if g.Cause == "" {
				kind = "?"
			} else if kind != "?" && worst[g.Cause] > worst[kind] {
				kind = g.Cause
			}
		}
		cause := "The computer was asleep or off, or the watch was held up."
		how := "If that computer should always be on, switch its sleep off: powercfg /change standby-timeout-ac 0, from a PowerShell window opened as administrator there."
		if wording.OS != "windows" {
			how = "If that computer should always be on, switch its sleep off there. Linux: sudo systemctl mask sleep.target suspend.target   Mac: sudo pmset -c sleep 0   Windows, from a PowerShell window opened as administrator: powercfg /change standby-timeout-ac 0"
		}
		switch {
		case kind == "crash":
			cause = "Windows' own log shows that the computer lost power or crashed: it started again without having been shut down."
			how = "If it happens again, Windows' Reliability Monitor on that computer shows what failed: perfmon /rel"
		case kind == "awake":
			cause = "Windows' own log shows the computer on and awake the whole time, so the watch itself was held up."
			how = "whitehat watch -env " + wording.Arg(env) + " -status   and: whitehat doctor -env " + wording.Arg(env)
		case kind == "sleep" && s.SleepOff:
			cause = "Windows' own log shows that the computer was asleep. It is already set never to sleep by itself on mains power, so it was put to sleep: by the power button, the lid or the Start menu, or because it ran on battery."
			how = "If that was you, nothing needs changing."
		case kind == "sleep":
			cause = "Windows' own log shows that the computer was asleep."
		case !s.SleptAt.IsZero() && s.Slept > 0:
			cause = "Its own log, read on " + s.SleptAt.UTC().Format(stamp) + ", shows that it went to sleep " + plural(s.Slept, "time", "times") + " in the 7 days before: that is the likely cause."
		case !s.SleptAt.IsZero():
			cause = "Its own log, read on " + s.SleptAt.UTC().Format(stamp) + ", shows no sleep in the 7 days before, so the watch was held up or the computer was off."
		}
		add(9, "watch-gap", s.WatchGapHost, "The live watch on "+s.WatchGapHost+" ran no check "+plural(n, "time", "times")+" in the last day, for "+plural(int(all.Round(time.Minute)/time.Minute), "minute", "minutes")+" in all; the longest from "+
			long.From.UTC().Format(stamp)+" to "+long.To.UTC().Format(stamp)+". "+cause+" Nothing looked at it then, and nothing whitehat does by itself ran there.", how)
	}
	for _, h := range s.Likely {
		if hasCase[h] {
			continue
		}
		add(0, "compromise", h, "The last assessment found the signs of an intrusion on "+h+": two or more different ones, or contact with a botnet's command server. If you cannot explain every one, take that computer off the network.",
			"The warning at the top of the overview lists the signs.")
	}
	waiting := map[string][]string{}
	for _, f := range s.Follow {
		switch f.State {
		case "back":
			add(2, "fix-back", f.Host, "A fix did not hold on "+f.Host+": \""+f.Title+"\" was fixed, and the inventory collected afterwards still shows the problem. Something may be undoing it.",
				"Open the finding on the overview ("+f.Key+").")
		case "waiting":
			waiting[f.Host] = append(waiting[f.Host], f.Title)
		}
	}
	for _, q := range s.Inquiries {
		if q.Kind == "suspicious" {
			add(4, "inquiry", q.Host, "whitehat kept looking into "+titleOn(q.Title, q.Host)+" since "+q.Opened.UTC().Format(stamp)+", over "+plural(q.Looks, "look", "looks")+
				", and the model now finds it suspicious. That is a model's opinion and no proof; the finding and its score are as they were. Only you know whether you did this.",
				"Read what it looked up: whitehat inquiries -env "+wording.Arg(env)+" -show "+q.ID+"   then answer the question about it on the overview.")
		}
	}
	if s.Questions > 0 {
		add(4, "question", "", "whitehat has "+plural(s.Questions, "question", "questions")+" for you about findings the models could not settle. Only you know the answer.",
			"\"Questions for you\" on the overview, or: whitehat decisions -env "+wording.Arg(env)+" -questions")
	}
	stale := map[string]bool{}
	for _, h := range s.Hosts {
		if h.Collector == "none" {
			continue
		}
		how := "On " + h.Name + ", as administrator (root on Linux): whitehat collect, then copy the file into the inventory folder."
		if h.Local {
			// The computer whitehat runs on files its own inventory: nothing
			// to copy.
			how = wording.In("On whitehat's page, press \"Check this computer\" on the Dashboard or on this finding (Windows asks for administrator approval), or run: whitehat recheck -env " + wording.Arg(env))
		}
		if h.Reads {
			how = "whitehat reads " + h.Name + " again by itself over your SSH access, and tries every 6 hours while that fails. See that " + h.Name + " is on and that ssh to the address in the charter's ssh column works without a password. To read it now: whitehat recheck -env " + wording.Arg(env) + " -host " + h.Name
		}
		if h.Collector == "adb" {
			how = "Switch on USB debugging on the phone, connect it by cable, and run: whitehat collect-android -env " + wording.Arg(env) + " -host " + h.Name
		}
		if h.Collector == "k8s" {
			how = "The pod inside the cluster writes it once a day (docs/K8S.md). See why it did not: kubectl -n whitehat-collector get jobs"
		}
		switch age := int(s.Now.Sub(h.Collected).Hours() / 24); {
		case h.Collected.IsZero():
			stale[h.Name] = true
			add(5, "collect", h.Name, "No inventory of "+h.Name+" has been collected, so nothing is known about it.", how)
		case s.MaxAge > 0 && age > s.MaxAge:
			stale[h.Name] = true
			add(5, "collect", h.Name, fmt.Sprintf("The inventory of %s is %d days old; the charter allows %d. What the overview says about it may no longer be true.", h.Name, age, s.MaxAge), how)
		case h.Reads && !h.Reach.ReadFailed.IsZero() && s.Now.Sub(h.Reach.ReadFailed) > Day:
			add(7, "reach", h.Name, "whitehat has not been able to read "+h.Name+" again by itself since "+h.Reach.ReadFailed.UTC().Format(stamp)+". What the overview says about it is as of "+h.Collected.UTC().Format(stamp)+".", how)
		}
		if h.Fixes && h.Reach.FixWhy == "no-admin" {
			add(9, "reach-fix", h.Name, "The charter lets whitehat put protections right on "+h.Name+" by itself, but your SSH access there has no administrator rights, so it changes nothing there.",
				"Either give that account administrator rights on "+h.Name+", or let the whitehat installed there do it. On "+h.Name+": "+startAll+".")
		}
	}
	reads := map[string]bool{}
	for _, h := range s.Hosts {
		reads[h.Name] = h.Reads || h.Confirms
	}
	for _, f := range s.Stuck {
		add(2, "fix-stuck", f.Host, fmt.Sprintf("whitehat tried %d times to fix %s by itself, and it is still there. It has stopped trying, so this one is yours.", s.Tried, titleOn(f.Title, f.Host)),
			"Open the finding under Findings on the overview: it says what the fix answered the last time. After you change something there, press Fix this to try once more.")
	}
	if len(s.Alike) > 0 {
		var titles []string
		for _, f := range s.Alike {
			titles = append(titles, titleOn(f.Title, f.Host))
		}
		add(8, "alike", "", "whitehat set "+plural(len(s.Alike), "finding", "findings")+" aside by itself, the way you answered before (the charter says auto_answers: alike): "+strings.Join(titles, "; ")+
			". Each shows something more than when you last answered, and is no more severe.",
			"If one is not what you expect, answer \"I do not expect this\" on it under \"You said you expect these\" on the overview.")
	}
	if s.FixesAlone && s.Fixable+s.Later > 0 {
		var said string
		if s.Fixable > 0 {
			said = plural(s.Fixable, "open finding", "open findings") + " of medium severity or worse " + map[bool]string{true: "has", false: "have"}[s.Fixable == 1] +
				" a built-in fix. The charter says finding_fixes: alone, so whitehat applies " + map[bool]string{true: "it", false: "them"}[s.Fixable == 1] + " by itself within the hour, the most severe first, and tells you afterwards."
			if s.Later > 0 {
				said += " " + fmt.Sprint(s.Later) + " more did not take the last time; whitehat tries " + map[bool]string{true: "it", false: "them"}[s.Later == 1] + " again later."
			}
		} else {
			said = plural(s.Later, "open finding", "open findings") + " of medium severity or worse " + map[bool]string{true: "has", false: "have"}[s.Later == 1] +
				" a built-in fix that did not take the last time whitehat applied it by itself (the charter says finding_fixes: alone). It tries again later."
		}
		add(9, "fix", "", said+" One that removes something for good, or that the charter does not let it reach, still waits for you.",
			"\"What whitehat did by itself\" on the overview lists each, with how to undo it; the finding itself says what the fix answered.")
	}
	if s.FixesAlone && s.Waiting > 0 {
		add(6, "fix-wait", "", plural(s.Waiting, "open finding", "open findings")+" of medium severity or worse "+map[bool]string{true: "has", false: "have"}[s.Waiting == 1]+
			" a built-in fix that whitehat does not apply by itself: it removes something for good, or the charter does not let whitehat reach that computer alone. "+map[bool]string{true: "It waits", false: "They wait"}[s.Waiting == 1]+" for you.",
			"\"Fix this\" on the finding on the overview, or \"Fix all\" above the findings.")
	}
	if s.Fixable > 0 && !s.FixesAlone {
		add(6, "fix", "", plural(s.Fixable, "open finding", "open findings")+" of medium severity or worse "+map[bool]string{true: "has", false: "have"}[s.Fixable == 1]+
			" a built-in, reversible fix that has not been applied. whitehat applies one only when you ask.",
			"\"Fix all\" above the findings on the overview, \"Fix this\" on one finding, or: whitehat fix -env "+wording.Arg(env)+" -all   (-list shows what it would do)")
	}
	hosts := make([]string, 0, len(waiting))
	for h := range waiting {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		if stale[h] || reads[h] {
			continue // already asked for, with a stronger reason; or whitehat reads it itself within a day
		}
		add(7, "confirm", h, plural(len(waiting[h]), "fix", "fixes")+" on "+h+" "+map[bool]string{true: "is", false: "are"}[len(waiting[h]) == 1]+
			" confirmed only by the fix's own check so far. The next inventory of "+h+" says whether "+map[bool]string{true: "it", false: "they"}[len(waiting[h]) == 1]+" held.", "Collect from "+h+" when convenient.")
	}
	if s.Drafts > 0 {
		add(8, "draft", "", "A model has drafted "+plural(s.Drafts, "check", "checks")+" for you to read. A draft checks nothing until you approve it.",
			"whitehat rules -env "+wording.Arg(env)+" -list")
	}
	for _, h := range s.Habits {
		add(8, "habit", "", "Something that happens regularly changed. "+h, "If you changed it, nothing more is needed: it leaves this list in 7 days. If not, find out what on that host does it.")
	}
	for _, l := range s.Looks {
		about := lookAbout(l.Look)
		if about == "" {
			continue
		}
		add(8, "look", l.Host, "whitehat asks "+l.Host+" for a closer look: "+about+". The reason: "+l.Why+". Nothing is changed there, and the question is one of a fixed list in the program.",
			"On "+l.Host+", as administrator: whitehat collect -look "+l.Look+", then copy the file into the inventory folder. A computer that collects on a schedule from this folder answers at its next collection without you.")
	}
	if s.AloneOn && (s.AloneRun.IsZero() || s.Now.Sub(s.AloneRun) > Quiet) {
		add(9, "alone", "", "The charter lets whitehat switch protections back on by itself, but no run is recorded in the last day. The scheduled task for it may have stopped or was never registered.",
			startAll)
	}
	for _, a := range s.Alone {
		asOf := ""
		if !a.AsOf.IsZero() {
			asOf = " (as of its inventory of " + a.AsOf.UTC().Format(stamp) + ")"
		}
		switch a.Kind {
		case "again":
			add(2, "alone-again", a.Host, "On "+a.Host+asOf+", whitehat had to switch a protection back on more than once within a day: "+strings.Join(a.Titles, "; ")+
				". Something on that computer keeps switching it off. Malware does that, and so does some other security software: find out which it is.",
				"\"What whitehat did by itself\" on the overview lists each time.")
		case "failed":
			add(2, "alone-failed", a.Host, "On "+a.Host+asOf+", whitehat tried to switch a protection back on by itself and it did not take: "+strings.Join(a.Titles, "; ")+
				". That protection is still off there.",
				"On "+a.Host+", from a window opened as administrator: whitehat remediate -apply   and read what it answers.")
		case "update-failed":
			add(6, "alone-update", a.Host, "On "+a.Host+asOf+", an update whitehat started by itself did not finish: "+strings.Join(a.Titles, "; ")+
				". It tries again by itself at its next turn. Nothing was taken out; what did not install is simply not there yet.",
				"\"What whitehat did by itself\" on the overview says what the updater answered.")
		case "update-down":
			add(2, "alone-down", a.Host, "On "+a.Host+asOf+", an update whitehat installed by itself restarted a program that has not started again since: "+strings.Join(a.Titles, "; ")+
				". What runs on it is stopped until it does: the containers of Docker Desktop, or the computer's Tailscale connection.",
				"On "+a.Host+": start the program again (Docker Desktop from the Start menu; Tailscale from a window opened as administrator: Start-Service Tailscale). \"What whitehat did by itself\" on the overview says which it was.")
		case "silent":
			add(9, "alone-host", a.Host, "The charter on "+a.Host+" lets whitehat switch protections back on by itself there, but"+asOf+" no run is recorded in the day before. The scheduled task on that computer may have stopped or was never registered.",
				"On "+a.Host+": "+startAll)
		}
	}
	switch {
	case s.NotifyOn && !s.NotifySet:
		add(9, "notify", "", "The charter lets whitehat send you a message when it needs you urgently, but no address is set, so none is sent.",
			"whitehat notify -env "+wording.Arg(env)+" -to https://<your address>   then: whitehat notify -env "+wording.Arg(env)+" -test")
	case s.NotifyOn && !s.NotifyFailed.IsZero():
		add(9, "notify", "", "The last message whitehat tried to send you, on "+s.NotifyFailed.UTC().Format(stamp)+", did not go through. Until one does, you only see what it needs when you look.",
			"whitehat notify -env "+wording.Arg(env)+" -test")
	}
	if !model && s.Due > 0 {
		add(10, "model", "", plural(s.Due, "open finding has", "open findings have")+" not been looked into, because this round had no local model.",
			"Run the round with -model <name>, or: whitehat brief -env "+wording.Arg(env)+" -model <name>")
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Rank < out[j].Rank })
	return out
}

// Step is one thing a round did by itself.
type Step struct {
	ID   string `json:"step"` // feeds, assess, brief, overview
	Why  string `json:"why"`
	OK   bool   `json:"ok"`
	Note string `json:"note,omitempty"` // why it failed, in one line
}

// Round is the record of one round.
type Round struct {
	At    time.Time `json:"at"`
	Model string    `json:"model,omitempty"`
	// Version is the whitehat that made the round.
	Version string `json:"version,omitempty"`
	Steps   []Step `json:"steps"`
	Needs   []Need `json:"needs"`
}

// Save writes the round as the last one and adds a line to the record, from
// which lines older than 30 days are dropped.
func (r *Round) Save(env string) error {
	dir := filepath.Join(env, Dir)
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := safefile.Write(filepath.Join(dir, last), append(b, '\n'), 0o640); err != nil {
		return err
	}
	var keepLines []string
	old, _ := os.ReadFile(filepath.Join(dir, lines))
	for _, l := range strings.Split(string(old), "\n") {
		var p struct {
			At time.Time `json:"at"`
		}
		if json.Unmarshal([]byte(l), &p) == nil && r.At.Sub(p.At) <= keep {
			keepLines = append(keepLines, l)
		}
	}
	// The record says what was done and how many things were asked for; the
	// words of the list are in the last round only.
	line, _ := json.Marshal(struct {
		At    time.Time `json:"at"`
		Steps []Step    `json:"steps"`
		Needs int       `json:"needs"`
	}{r.At, r.Steps, len(r.Needs)})
	keepLines = append(keepLines, string(line))
	return safefile.Write(filepath.Join(dir, lines), []byte(strings.Join(keepLines, "\n")+"\n"), 0o640)
}

// Last returns the last round, if there is one.
func Last(env string) (*Round, bool) {
	p := filepath.Join(env, Dir, last)
	if st, err := os.Stat(p); err != nil || st.Size() > 1<<20 {
		return nil, false
	}
	b, err := os.ReadFile(p)
	var r Round
	if err != nil || json.Unmarshal(b, &r) != nil || r.At.IsZero() {
		return nil, false
	}
	return &r, true
}

// stepWords says a step in words. Every step whitehat takes has its line here.
var stepWords = map[string]string{
	"feeds":    "fetched the public threat data",
	"assess":   "assessed the inventories",
	"brief":    "had the local model write a briefing",
	"overview": "rewrote the overview",
	"draft":    "had the local model draft a check for you to read",
	"case":     "opened a case file for signs of an attack",
	"follow":   "marked a step of a case that the folder shows was done",
	"charter":  "noted the charter's rules, to tell you when they change",
	"inquiry":  "followed a question it could not settle: opened, looked again at, or closed a line of inquiry",
	"look":     "wrote down a closer look it asks a host for (a note in this folder; the host's own collector answers)",
	"answer":   "kept a host's answer to a closer look",
	"habit":    "noted a change in what happens regularly between your hosts",
	"sbom":     "wrote the bill of materials of a host (what is installed there, in the sbom folder)",
	"drill":    "ran a drill with a made-up attack, to check that it still notices one",
	"read":     "read another host again over your SSH access (read-only; the whitehat installed there did the reading)",
	"away":     "looked at the protections of another host over your SSH access, and put right what the charter lets it put right alone",
	"revive":   "started one of its own scheduled tasks that had stopped",
	"retask":   "registered one of its own scheduled tasks again for the installed whitehat",
	"battery":  "let one of its own scheduled tasks start and keep running while the computer runs on battery",
	"cluster":  "moved its own collector inside a cluster to the image of this version of whitehat",
	"fix":      "applied the built-in fix of a finding by itself, as you or on another host over your SSH access",
	"cause":    "looked up in Windows' own log why the live watch ran no check for a while",
	"self":     "compared its own program files with the published release",
	"router":   "asked the home router which ports it opens to the internet (it only read; nothing on the router was changed)",
	"told":     "sent you one phone message that the backups of this computer stopped",
}

// reaches are the steps in which a round goes beyond its own folder.
var reaches = map[string]bool{"router": true, "read": true, "away": true, "revive": true, "retask": true, "battery": true, "cluster": true, "fix": true}

// Did says what a step was, and how it went.
func (s Step) Did() string {
	w, ok := stepWords[s.ID]
	if !ok {
		w = "did something this version does not know (" + s.ID + ")"
	}
	if !s.OK {
		return "tried and failed: " + w
	}
	return w
}

// Text is the round for a terminal.
func (r *Round) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "whitehat's round of %s\n\n", r.At.UTC().Format("2006-01-02 15:04 UTC"))
	if len(r.Steps) == 0 {
		b.WriteString("It did nothing by itself: the threat data and the assessment are current.\n")
	} else {
		head := "What it did by itself (it reached no host and changed none):\n"
		for _, s := range r.Steps {
			if reaches[s.ID] {
				head = "What it did by itself:\n"
			}
		}
		b.WriteString(head)
		for _, s := range r.Steps {
			fmt.Fprintf(&b, "  - %s, because %s", s.Did(), s.Why)
			if s.Note != "" {
				b.WriteString(" (" + s.Note + ")")
			}
			b.WriteString("\n")
		}
	}
	if len(r.Needs) == 0 {
		b.WriteString("\nIt needs nothing from you.\n")
		return b.String()
	}
	b.WriteString("\nWhat it needs from you, most urgent first:\n")
	for i, n := range r.Needs {
		fmt.Fprintf(&b, "  %d. %s\n", i+1, n.Text)
		if n.How != "" {
			b.WriteString("     " + n.How + "\n")
		}
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Span is a stretch of time. Cause is why the live watch ran no check in it,
// once a round has looked that up (gaps.go); "" when it has not.
type Span struct {
	From, To time.Time
	Cause    string
}
