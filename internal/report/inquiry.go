package report

import (
	"context"
	"path/filepath"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/assess"
	"whitehat/internal/brief"
	"whitehat/internal/decide"
	"whitehat/internal/inquiry"
	"whitehat/internal/investigate"
	"whitehat/internal/snapshot"
)

// inquiryTold is how long a line that ended with "suspicious" stays on the
// agent's list.
const inquiryTold = 7 * 24 * time.Hour

// inquiryInput gathers what the lines of inquiry are measured against.
func inquiryInput(env string, now time.Time) (inquiry.Input, error) {
	in := inquiry.Input{Open: map[string]bool{}, Answered: map[string]bool{}, Inventory: map[string]time.Time{}}
	open, _, _, err := Open(env, now)
	if err != nil {
		return in, err
	}
	decided, _ := decide.Load(env)
	for _, f := range open {
		in.Open[f.Key] = true
		if d := decide.Latest(decided, f.Key); d != nil && decide.SameEvidence(d.Evidence, f.Evidence) {
			in.Answered[f.Key] = true
		}
	}
	qs, _ := brief.Questions(open, decided, brief.Load(env), 0)
	for _, q := range qs {
		in.Questions = append(in.Questions, inquiry.Asked{Key: q.Key, Title: q.Title, Host: q.Host, Severity: q.Severity, Question: q.Ask})
	}
	snaps, _, _ := snapshot.LoadLatest(filepath.Join(env, "inventory"), now)
	for host, sn := range snaps {
		in.Inventory[host] = sn.CollectedAt
	}
	return in, nil
}

// SyncInquiries is the round's part in the lines of inquiry
// (internal/inquiry): it closes those that are over, opens one for each
// question that has none, and, when the round has a model, has it look again
// at the open ones whose host has a newer inventory. A look is an
// investigation like any other: it reads the environment folder, is kept
// there, reaches no host and changes no finding.
func SyncInquiries(ctx context.Context, env, model string, ask investigate.Ask, now time.Time) (inquiry.Result, error) {
	in, err := inquiryInput(env, now)
	if err != nil {
		return inquiry.Result{}, nil // no assessment yet: nothing to follow
	}
	var look func(inquiry.Line) *inquiry.Look
	if ask != nil && model != "" {
		look = func(l inquiry.Line) *inquiry.Look {
			if ctx.Err() != nil {
				return nil
			}
			c, err := investigate.Load(env, l.Key, now)
			if err != nil || c.Snap == nil {
				return nil
			}
			c.Earlier = l.Earlier()
			rep := investigate.Run(ctx, c, model, false, ask, time.Now().UTC())
			if len(rep.Steps) == 0 {
				return nil // nothing was learned; the line waits
			}
			rep.Save(env)
			lk := &inquiry.Look{At: rep.At, Inventory: c.Snap.CollectedAt, Model: model, Record: rep.ID, Verdict: rep.Verdict, Why: rep.Why}
			for _, s := range rep.Steps {
				lk.Steps = append(lk.Steps, inquiry.Step{Lookup: s.Lookup, Arg: s.Arg, Result: s.Result})
			}
			return lk
		}
	}
	return inquiry.Sync(env, in, look, now)
}

// inquiryNotes is what the agent's list says about the lines of inquiry: the
// ones still followed, and the ones that ended in the last week with the
// opinion "suspicious" on a finding that is still open and unanswered.
func inquiryNotes(env string, open []assess.Finding, decided []decide.Decision, now time.Time) []agent.InquiryNote {
	still := map[string]bool{}
	for _, f := range open {
		if d := decide.Latest(decided, f.Key); d == nil || !decide.SameEvidence(d.Evidence, f.Evidence) {
			still[f.Key] = true
		}
	}
	var out []agent.InquiryNote
	for _, l := range inquiry.Load(env) {
		n := agent.InquiryNote{ID: l.ID, Host: l.Host, Title: l.Title, Looks: len(l.Looks), Opened: l.Opened}
		switch {
		case l.Open():
			n.Kind = "following"
		case l.Outcome == "suspicious" && still[l.Key] && now.Sub(l.Closed) <= inquiryTold:
			n.Kind = "suspicious"
		default:
			continue
		}
		out = append(out, n)
	}
	return out
}
