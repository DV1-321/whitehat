package ui

import (
	"context"
	"time"
)

// whitehat's own scheduled tasks, as the page sees them.
//
// A task that starts a copy that is no longer there, or ends with an error,
// fails in a hidden window. The agent's round says so in its list, but the
// round is one of those tasks: on a computer whose tasks all fail, and that
// no other computer of the owner reads, nothing was left to say it. The page
// is what the owner opens, so the page looks too: once when it starts, and
// again every half hour while it is open. It reads the task list and two
// files of the environment folder; it changes nothing.

// selfEvery is how often the page looks again.
const selfEvery = 30 * time.Minute

// SelfWatch keeps what is wrong with whitehat's own tasks up to date until
// ctx ends. Without Server.Self it returns at once.
func (s *Server) SelfWatch(ctx context.Context) {
	if s.Self == nil {
		return
	}
	t := time.NewTicker(selfEvery)
	defer t.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 2*time.Minute)
		lines := s.Self(run)
		cancel()
		s.selfMu.Lock()
		s.selfLines = lines
		s.selfMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// selfView is what the overview shows: one line for each thing wrong.
func (s *Server) selfView() []string {
	s.selfMu.Lock()
	defer s.selfMu.Unlock()
	return append([]string(nil), s.selfLines...)
}
