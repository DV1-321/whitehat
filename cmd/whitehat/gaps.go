package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"whitehat/internal/agent"
	"whitehat/internal/feeds"
	"whitehat/internal/llm"
	"whitehat/internal/remediate"
)

// readPower asks Windows for its own record of shutdowns, starts and sleep
// (agent.PowerLog); a test puts its own here.
var readPower = func(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return remediate.Local(ctx, agent.PowerLog, "")
}

// explainGaps is the round's step "cause": when the live watch on this
// computer ran no check for a while and no round has said why yet, it looks
// the cause up in Windows' own log (internal/agent, gaps.go). It reads, and
// writes one note in the environment folder.
func explainGaps(ctx context.Context, dir string, st agent.State, dry bool, now time.Time) (agent.Step, bool) {
	local := false
	for _, h := range st.Hosts {
		local = local || (h.Local && h.Name == st.WatchGapHost)
	}
	var open []agent.Span
	for _, g := range st.WatchGaps {
		if g.Cause == "" {
			open = append(open, g)
		}
	}
	if !local || len(open) == 0 || remediate.ThisOS() != "windows" {
		return agent.Step{}, false
	}
	s := agent.Step{ID: "cause", Why: "the live watch on this computer ran no check for a while", OK: true}
	if dry {
		fmt.Printf("would: %s, because %s\n", s.Did(), s.Why)
		return agent.Step{}, false
	}
	out, err := readPower(ctx)
	if err != nil {
		s.OK, s.Note = false, feeds.Clean(llm.Clip(err.Error(), 200))
		return s, true
	}
	p, ok := agent.ParsePower(out)
	if !ok {
		s.OK, s.Note = false, "Windows' log could not be read"
		return s, true
	}
	fresh, err := agent.NoteCauses(dir, open, p, now)
	if err != nil {
		s.OK, s.Note = false, feeds.Clean(llm.Clip(err.Error(), 200))
		return s, true
	}
	var said []string
	for _, g := range fresh {
		said = append(said, g.Said())
	}
	s.Note = strings.Join(said, "; ")
	return s, len(fresh) > 0
}
