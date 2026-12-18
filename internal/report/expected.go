package report

import (
	"fmt"
	"path/filepath"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/wording"
)

// Findings the owner expects.
//
// When the owner's newest answer about a finding is "I expect this", given at
// this computer, and the finding is still about the same things and no more
// severe (decide.Covers), the finding is no longer counted as open: it is
// left out of the score, the counts, the warning signs, the questions and the
// agent's list, and shown apart with the answer. Nothing is hidden: the list
// is on the overview and in the digests, and "whitehat decisions -forget"
// takes the answer back.
//
// Two things an answer never does:
//   - quiet a sign of compromise on a host that shows two or more different
//     signs, or one strong one. That is the alert "likely compromise", and it
//     stays whole;
//   - count when it was given somewhere else than this computer (the phone
//     view). Such an answer is kept and shown, and the finding stays open.

// covers reports whether the owner's answer d speaks for the finding as it is
// now: it is about the same things (decide.Covers), or the owner said "always
// expect this here" and it is no more severe (decide.Stands). The second
// never holds for a sign of compromise or another finding about someone
// acting on the host (perShowing): each of those is answered on what it
// shows, also when a standing answer about it is already kept.
func covers(d *decide.Decision, f assess.Finding) bool {
	return d.Covers(f.Severity, f.Substance, f.Title, f.Detail) || (!perShowing(f) && d.Stands(f.Severity))
}

// alike reports whether whitehat sets the finding aside by itself, the way
// the owner answered it before (charter: auto_answers: alike): the owner said
// "I expect this" about it decide.Alike times in a row, each time confirmed at
// this computer, and it is no more severe than at the last of those. As with
// a standing answer, never a critical finding, a sign of compromise or
// another finding about someone acting on the host.
func alike(d *decide.Decision, f assess.Finding, decided []decide.Decision) bool {
	return !perShowing(f) && signOf(f) == "" && d.NoWorse(f.Severity) && decide.Repeats(decided, f.Key, f.Host) >= decide.Alike
}

// alikeOn reports whether the charter of env says auto_answers: alike. A
// charter that cannot be read, or whose seal is broken, says off.
func alikeOn(env string) bool {
	if env == "" {
		return false
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	return err == nil && c.Rules.AutoAnswers == "alike"
}

// Always says whether the owner may answer "always expect this here" about
// the finding with that key now, and when not, why not. whitehat offers it
// when the owner has answered "I expect this" about the same finding at this
// computer several times in a row (decide.Several) and it is open again
// because it lists something more. It is never offered for a critical finding
// a sign of compromise, or another finding about someone acting on the host.
func Always(env, key string, now time.Time) (ok bool, why string) {
	runs, _ := loadRuns(env, now)
	if len(runs) == 0 {
		return false, "there is no assessment yet"
	}
	decided, _ := decide.Load(env)
	for _, f := range runs[len(runs)-1].Findings {
		if f.Key == key {
			return always(f, decided)
		}
	}
	return false, "the newest assessment has no such finding"
}

func always(f assess.Finding, decided []decide.Decision) (bool, string) {
	switch d := decide.Latest(decided, f.Key); {
	case f.Severity == "critical":
		return false, "a critical finding is answered each time it changes"
	case signOf(f) != "":
		return false, "this finding is a warning sign, and those are answered each time they change"
	case perShowing(f):
		return false, "this finding is about someone signing in or something settling in, and those are answered each time they show something more"
	case d != nil && d.Standing && d.Stands(f.Severity):
		return false, "you already said so"
	case decide.Repeats(decided, f.Key, f.Host) < decide.Several:
		return false, fmt.Sprintf("whitehat offers this once you have answered \"I expect this\" about it %d times in a row at this computer", decide.Several)
	}
	return true, ""
}

// quiet marks the findings of a run that the owner expects (see above). It
// reads the answers given; it writes nothing.
func quiet(env string, run *pastRun, decided []decide.Decision) {
	run.expected, run.alike = nil, nil
	if len(decided) == 0 {
		return
	}
	var left []assess.Finding
	for _, f := range run.Findings {
		if _, done := run.settled[f.Key]; !done {
			left = append(left, f)
		}
	}
	likely, _ := Compromise(left)
	alarm := map[string]bool{}
	for _, a := range likely {
		alarm[a.Host] = true
	}
	var auto *bool // the charter is read once, and only when it matters
	for _, f := range left {
		d := decide.Latest(decided, f.Key)
		if d == nil || d.Verdict != "expected" || d.Via != "" || d.Pending || d.Host != f.Host {
			continue
		}
		if alarm[f.Host] && signOf(f) != "" {
			continue
		}
		if !covers(d, f) {
			if auto == nil {
				on := alikeOn(env)
				auto = &on
			}
			if !*auto || !alike(d, f, decided) {
				continue
			}
			if run.alike == nil {
				run.alike = map[string]bool{}
			}
			run.alike[f.Key] = true
		}
		if run.expected == nil {
			run.expected = map[string]decide.Decision{}
		}
		run.expected[f.Key] = *d
	}
}

// SetAside lists the open-again findings of the newest assessment that
// whitehat set aside by itself, the way the owner answered them before
// (charter: auto_answers: alike).
func SetAside(env string, now time.Time) []assess.Finding {
	runs, _ := loadRuns(env, now)
	if len(runs) == 0 {
		return nil
	}
	latest := &runs[len(runs)-1]
	settle(env, latest)
	decided, _ := decide.Load(env)
	quiet(env, latest, decided)
	var out []assess.Finding
	for _, f := range latest.Findings {
		if latest.alike[f.Key] {
			out = append(out, f)
		}
	}
	return out
}

// Expected returns, by key, the owner's answer for each of these findings that
// the owner expects (see quiet). The findings are taken as one assessment's.
func Expected(env string, findings []assess.Finding) map[string]decide.Decision {
	decided, _ := decide.Load(env)
	run := pastRun{Findings: findings}
	quiet(env, &run, decided)
	return run.expected
}

// Unexpected returns the findings the owner has not said they expect.
func Unexpected(env string, findings []assess.Finding) []assess.Finding {
	exp := Expected(env, findings)
	if len(exp) == 0 {
		return findings
	}
	var out []assess.Finding
	for _, f := range findings {
		if _, ok := exp[f.Key]; !ok {
			out = append(out, f)
		}
	}
	return out
}

// stillOpen returns the findings of a run that are not fixed by whitehat
// since, not expected by the owner and not waiting on a maker.
func (r *pastRun) stillOpen() []assess.Finding {
	var out []assess.Finding
	for _, f := range r.Findings {
		if _, done := r.settled[f.Key]; done {
			continue
		}
		if _, exp := r.expected[f.Key]; exp {
			continue
		}
		if _, waits := r.waiting[f.Key]; waits {
			continue
		}
		out = append(out, f)
	}
	return out
}

// Effect says in one sentence what the owner's newest answer about a finding
// does to that finding now, or "" when there is no such answer or finding.
func Effect(env, key string, now time.Time) string {
	runs, _ := loadRuns(env, now)
	if len(runs) == 0 {
		return ""
	}
	latest := &runs[len(runs)-1]
	settle(env, latest)
	decided, _ := decide.Load(env)
	quiet(env, latest, decided)
	d := decide.Latest(decided, key)
	if d == nil {
		return ""
	}
	if latest.alike[key] {
		return fmt.Sprintf("whitehat set this finding aside by itself: you answered \"I expect this\" about it %d times in a row, and the charter says auto_answers: alike. It is no longer counted as open or in the score, for as long as it gets no more severe. If this showing is not what you expect, answer \"I do not expect this\".", decide.Alike)
	}
	if _, ok := latest.expected[key]; ok && d.Standing {
		return "The finding is no longer counted as open or in the score, also when it lists something more, for as long as it gets no more severe. It is listed under \"You said you expect these\", with what it lists now."
	}
	if _, ok := latest.expected[key]; ok {
		return "The finding is no longer counted as open or in the score, for as long as it stays about the same things and gets no more severe. It is listed under \"You said you expect these\"."
	}
	switch {
	case d.Verdict != "expected":
		return "The finding stays open and the score is unchanged."
	case d.Pending:
		return wording.In("The finding stays open until you confirm your answer: press \"Confirm my answers\" on the page, or run \"whitehat decisions -confirm\". Windows asks once for all the answers that wait.")
	case d.Via != "":
		return "The finding stays open: only an answer given at the computer whitehat runs on takes a finding out of the open ones."
	}
	for _, f := range latest.Findings {
		if f.Key == key && signOf(f) != "" && covers(d, f) {
			return "The finding stays open: " + hostLabel(f.Host) + " shows the signs of a likely compromise, and an answer never sets those aside."
		}
	}
	return "The finding stays open and the score is unchanged."
}
