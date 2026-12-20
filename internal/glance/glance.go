// Package glance says in a few fixed words how things stand, for the icon by
// the clock on Windows and the notice at sign-in on Linux and macOS: whether
// whitehat needs its owner, and how much. It reads the agent's last round
// only. Nothing read from a host goes into what it says: only counts, a time
// and whitehat's own words.
package glance

import (
	"fmt"
	"time"

	"whitehat/internal/agent"
)

// Level is how things stand, in the order of how much they ask for.
type Level int

const (
	// Unknown: no round of the agent is recorded in the folder yet.
	Unknown Level = iota
	// Fine: the last round asked nothing of the owner.
	Fine
	// Look: there is something to do when there is time, or whitehat has not
	// looked for a while.
	Look
	// Urgent: something calls for the owner now.
	Urgent
)

// StaleAfter is how old the last round may be before that is said: the round
// runs every hour, and at once for a warning of the live watch.
const StaleAfter = 3 * time.Hour

// Glance is how things stand by the agent's last round.
type Glance struct {
	Level  Level
	Needs  int       // what the owner has to do
	Urgent int       // of those, what calls for them now
	At     time.Time // when the last round ran; zero when there is none
	Stale  bool      // the last round is older than StaleAfter
}

// Of reads how things stand in the environment folder env.
func Of(env string, now time.Time) Glance {
	r, ok := agent.Last(env)
	if !ok {
		return Glance{}
	}
	g := Glance{At: r.At.UTC(), Needs: len(r.Needs)}
	for _, n := range r.Needs {
		if n.Pressing() {
			g.Urgent++
		}
	}
	g.Stale = now.Sub(r.At) > StaleAfter
	switch {
	case g.Urgent > 0:
		g.Level = Urgent
	case g.Needs > 0 || g.Stale:
		g.Level = Look
	default:
		g.Level = Fine
	}
	return g
}

// Worse reports whether g asks more of the owner than before did: a higher
// level, or more to do at the same one. Nothing to do is never worse.
func (g Glance) Worse(before Glance) bool {
	if g.Level <= Fine {
		return false
	}
	return g.Level > before.Level || g.Level == before.Level && g.Needs > before.Needs
}

func things(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// Short says how things stand in a few words, for a tooltip or a line of a
// menu: under 64 characters.
func (g Glance) Short() string {
	switch {
	case g.Level == Unknown:
		return "whitehat has not looked here yet"
	case g.Urgent > 0:
		return things(g.Urgent, "urgent thing") + " for you"
	case g.Needs > 0:
		return things(g.Needs, "thing") + " for you to look at"
	case g.Stale:
		return "whitehat has not looked for a while"
	}
	return "Nothing needs you"
}

// Since says when whitehat last looked, in the computer's own time: "14:20",
// or "Dec 19 14:20" on another day.
func (g Glance) Since(now time.Time) string {
	if g.At.IsZero() {
		return ""
	}
	at, here := g.At.Local(), now.Local()
	if at.Year() == here.Year() && at.YearDay() == here.YearDay() {
		return at.Format("15:04")
	}
	return at.Format("Jan 2 15:04")
}

// Tip is the icon's tooltip: under 128 characters, as Windows wants it.
func (g Glance) Tip(now time.Time) string {
	s := "Tenkai whitehat: " + g.Short()
	if since := g.Since(now); since != "" {
		s += ". Last look " + since
	}
	return s
}

// Notice is the title and text of the notice at sign-in, and where to open
// whitehat, as open names it ("Tenkai whitehat in Applications").
func (g Glance) Notice(open string, now time.Time) (title, text string) {
	title = "Tenkai whitehat"
	switch {
	case g.Level == Unknown:
		return title, "whitehat has not looked at this computer yet. Open " + open + " to start."
	case g.Urgent > 0:
		return "Tenkai whitehat needs you", "whitehat has " + things(g.Urgent, "urgent thing") + " for you. Open " + open + " to see what to do."
	case g.Needs > 0:
		text = "whitehat has " + things(g.Needs, "thing") + " for you to look at when you have a moment. Open " + open + " to see them."
	case g.Stale:
		text = "whitehat has not looked at this computer since " + g.Since(now) + ". Open " + open + " to see why."
	default:
		text = "whitehat is looking after this computer. Nothing needs you."
	}
	return title, text
}
