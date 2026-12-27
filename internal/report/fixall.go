package report

import (
	"path/filepath"
	"slices"
	"time"

	"whitehat/internal/assess"
	"whitehat/internal/charter"
	"whitehat/internal/decide"
	"whitehat/internal/fix"
)

// NotOpen says, for the findings of the newest assessment, why one is not
// counted as open: whitehat fixed it, the owner expects it, or it waits on
// its maker. The function it returns gives "" for a finding that is open.
func NotOpen(env string, findings []assess.Finding, now time.Time) func(assess.Finding) string {
	run := pastRun{Findings: findings}
	settle(env, &run)
	decided, _ := decide.Load(env)
	quiet(env, &run, decided)
	await(env, &run, now)
	return func(f assess.Finding) string {
		if _, ok := run.settled[f.Key]; ok {
			return "fixed by whitehat"
		}
		if _, ok := run.expected[f.Key]; ok {
			return "you said you expect this"
		}
		if _, ok := run.waiting[f.Key]; ok {
			return "it waits on its maker"
		}
		return ""
	}
}

// FixAll plans everything whitehat can fix at one press in env (fix.All), of
// the findings that are open.
func FixAll(env string, now time.Time) (*fix.Batch, error) {
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	if err != nil {
		return nil, err
	}
	findings, err := fix.Latest(env)
	if err != nil {
		return nil, err
	}
	return fix.All(env, fix.LocalHost(env, c, now), NotOpen(env, findings, now))
}

// dashFixAll is the "Fix all" button of the live page: how many open problems
// whitehat can fix by itself, and what it would do, one line each.
type dashFixAll struct {
	N     int
	Where string // the hosts, in words
	Lines []string
	// Prompt: some of it changes this computer, so Windows asks once.
	Prompt bool
}

// fixAllView is the button, or nil when fewer than two problems could go at
// one press: one alone has its own Fix this.
func fixAllView(env string, now time.Time) *dashFixAll {
	b, err := FixAll(env, now)
	if err != nil {
		return nil
	}
	// What was taken back on another computer the run leaves alone, once it
	// has asked there; the button does not promise it.
	b.Do = slices.DeleteFunc(b.Do, loadTaken(env, "").plan)
	if len(b.Do) < 2 {
		return nil
	}
	v := &dashFixAll{N: len(b.Do), Prompt: len(b.Admin()) > 0}
	hosts := fix.Hosts(b.Do)
	switch len(hosts) {
	case 1:
		v.Where = hosts[0]
	default:
		v.Where = joinAnd(hosts)
	}
	for _, p := range b.Do {
		v.Lines = append(v.Lines, p.Host.Name+": "+p.Finding.Title)
	}
	return v
}

// joinAnd lists names as "a, b and c".
func joinAnd(names []string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	out := ""
	for i, n := range names[:len(names)-1] {
		if i > 0 {
			out += ", "
		}
		out += n
	}
	return out + " and " + names[len(names)-1]
}
