package report

import (
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/decide"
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
//     signs. That is the alert "likely compromise", and it stays whole;
//   - count when it was given somewhere else than this computer (the phone
//     view). Such an answer is kept and shown, and the finding stays open.

// quiet marks the findings of a run that the owner expects (see above). It
// reads the answers given; it writes nothing.
func quiet(run *pastRun, decided []decide.Decision) {
	run.expected = nil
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
	for _, f := range left {
		d := decide.Latest(decided, f.Key)
		if d == nil || d.Verdict != "expected" || d.Via != "" || d.Host != f.Host {
			continue
		}
		if alarm[f.Host] && signOf(f) != "" {
			continue
		}
		if !d.Covers(f.Severity, f.Substance, f.Title, f.Detail) {
			continue
		}
		if run.expected == nil {
			run.expected = map[string]decide.Decision{}
		}
		run.expected[f.Key] = *d
	}
}

// Expected returns, by key, the owner's answer for each of these findings that
// the owner expects (see quiet). The findings are taken as one assessment's.
func Expected(env string, findings []assess.Finding) map[string]decide.Decision {
	decided, _ := decide.Load(env)
	run := pastRun{Findings: findings}
	quiet(&run, decided)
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
	quiet(latest, decided)
	d := decide.Latest(decided, key)
	if d == nil {
		return ""
	}
	if _, ok := latest.expected[key]; ok {
		return "The finding is no longer counted as open or in the score, for as long as it stays about the same things and gets no more severe. It is listed under \"You said you expect these\"."
	}
	switch {
	case d.Verdict != "expected":
		return "The finding stays open and the score is unchanged."
	case d.Via != "":
		return "The finding stays open: only an answer given at the computer whitehat runs on takes a finding out of the open ones."
	}
	for _, f := range latest.Findings {
		if f.Key == key && signOf(f) != "" && d.Covers(f.Severity, f.Substance, f.Title, f.Detail) {
			return "The finding stays open: " + hostLabel(f.Host) + " shows two or more warning signs, and an answer never sets those aside."
		}
	}
	return "The finding stays open and the score is unchanged."
}
