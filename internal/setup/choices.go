package setup

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"whitehat/internal/charter"
)

// The setup program asks what a person wants beside the program itself: a
// shield on the desktop, whitehat on the taskbar, whitehat starting with the
// computer, and whitehat keeping itself up to date. "whitehat install" on
// Linux and macOS asks the last two. On a first install Enter takes what most
// people want; on an update Enter keeps what is there. Nobody to ask means
// nothing is added and nothing is taken away, except what a switch of the
// command line says.

// Start is how whitehat starts by itself on this computer now.
type Start int

const (
	StartsNot     Start = iota // no task of whitehat is there
	StartsSignIn               // the live watch starts only when somebody signs in
	StartsPowerOn              // it starts when the computer is switched on
	StartsOff                  // its owner switched the task off
)

// Updates is what the charter says about whitehat keeping itself up to date.
type Updates int

const (
	UpdatesUndecided Updates = iota // nobody has said anything yet
	UpdatesOff                      // the owner's row says off
	UpdatesOn                       // whitehat does it, at once or after another computer
	UpdatesWaits                    // it waits for another computer, and there is none
	UpdatesUnknown                  // the charter cannot be read or its seal is broken
)

// UpdatesIn reads that from the charter in the environment folder env. A row
// that is not there is no decision: the question is then put for the first
// time, also to somebody who has had whitehat for long.
func UpdatesIn(env string) Updates {
	if env == "" {
		return UpdatesUndecided
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	switch {
	case charter.Blank(env):
		return UpdatesUndecided
	case err != nil || c.Seal.Tripped():
		return UpdatesUnknown
	case c.FollowsNobody(""):
		return UpdatesWaits
	case c.Rules.SelfUpdate != "off":
		return UpdatesOn
	case c.Rules.Raw["self_update"] != "":
		return UpdatesOff
	}
	return UpdatesUndecided
}

// Present is how this computer is before the install.
type Present struct {
	Installed bool // whitehat was installed before: this is an update
	Desktop   bool // the shield is on the desktop
	Start     Start
	Updates   Updates
	// Bare: there is neither a desktop shield nor a taskbar to ask about.
	Bare bool
	// Other is the account that approved the Windows prompt when that is not
	// the one that started the setup. The tasks would then look after the
	// wrong person's folder, so they are not offered.
	Other string
}

// Do is what to do about something: leave it as it is, add it or remove it.
type Do int

const (
	Leave Do = iota
	Add
	Remove
)

// Choice is what the person wants.
type Choice struct {
	Desktop Do
	Start   Do
	Updates Do
	Taskbar bool // show how to keep whitehat on the taskbar
}

// Switches are what the command line said: yes, no or "" for each.
type Switches struct{ Desktop, Startup, Updates string }

// Given reads one of them: yes, no, or "" to ask, and without anybody to ask
// to leave it as it is.
func Given(name, value string) (do Do, given bool, err error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "":
		return Leave, false, nil
	case "yes":
		return Add, true, nil
	case "no":
		return Remove, true, nil
	}
	return Leave, false, fmt.Errorf("-%s takes yes or no", name)
}

// Ask asks what no switch has said. A nil in asks nothing.
func Ask(in *bufio.Reader, out io.Writer, now Present, said Switches) (Choice, error) {
	var c Choice
	var gotDesktop, gotStart, gotUpdates bool
	var err error
	if c.Desktop, gotDesktop, err = Given("desktop", said.Desktop); err != nil {
		return c, err
	}
	if c.Start, gotStart, err = Given("startup", said.Startup); err != nil {
		return c, err
	}
	if c.Updates, gotUpdates, err = Given("updates", said.Updates); err != nil {
		return c, err
	}
	gotDesktop = gotDesktop || now.Bare
	if in == nil || gotDesktop && gotStart && gotUpdates {
		return c, nil
	}
	q := &asker{in: in, out: out}
	fmt.Fprintln(out, "\nA few choices first. Type y or n; Enter takes the one in capital letters.")
	if !gotDesktop {
		switch yes, ok := q.yes("Put a green shield on the desktop that opens whitehat?", !now.Installed || now.Desktop); {
		case ok && yes && !now.Desktop:
			c.Desktop = Add
		case ok && !yes && now.Desktop:
			c.Desktop = Remove
		}
	}
	if !now.Bare && !(gotDesktop && gotStart) {
		if yes, ok := q.yes("Keep whitehat on the taskbar? Windows lets only you do that, so you are shown how at the end.", false); ok {
			c.Taskbar = yes
		}
	}
	if now.Other != "" {
		if !gotStart {
			fmt.Fprintf(out, "\nStarting whitehat with the computer is not offered here: Windows was approved\nby another account (%s) than the one that uses whitehat.\n", now.Other)
		}
		return c, nil
	}
	if !gotStart {
		c.Start = q.start(now.Start)
	}
	// What keeps whitehat up to date is its hourly run: without one, the
	// answer would mean nothing.
	if starts := c.Start == Add || now.Start != StartsNot && c.Start != Remove; starts && !gotUpdates {
		c.Updates = q.updates(now.Updates)
	}
	return c, nil
}

// start asks whether whitehat should start with the computer.
func (q *asker) start(now Start) Do {
	switch now {
	case StartsNot:
		if yes, ok := q.yes("Start whitehat by itself when this computer is switched on? It then watches for\nattacks all the time and looks after itself every hour.", true); ok && yes {
			return Add
		}
	case StartsSignIn:
		if yes, ok := q.yes("whitehat watches for attacks only once you have signed in. Have it start when this\ncomputer is switched on?", true); ok && yes {
			return Add
		}
	case StartsOff:
		if yes, ok := q.yes("whitehat's live watch is switched off in Task Scheduler. Have it start when this\ncomputer is switched on?", false); ok && yes {
			return Add
		}
	case StartsPowerOn:
		if yes, ok := q.yes("whitehat starts when this computer is switched on. Keep it so?", true); ok && !yes {
			return Remove
		}
	}
	return Leave
}

// updates asks whether whitehat should keep itself up to date.
func (q *asker) updates(now Updates) Do {
	const what = "It installs only a release its owner signed, tries it\nout, and goes back to the version before if it does not work here."
	switch now {
	case UpdatesUndecided, UpdatesOff:
		if yes, ok := q.yes("Keep whitehat up to date by itself? "+what, now == UpdatesUndecided); ok && yes {
			return Add
		}
	case UpdatesWaits:
		if yes, ok := q.yes("whitehat waits for another computer to run a new version first, and your charter names\nno other computer. Have it update by itself? "+what, true); ok && yes {
			return Add
		}
	case UpdatesOn:
		if yes, ok := q.yes("whitehat keeps itself up to date. Keep it so?", true); ok && !yes {
			return Remove
		}
	}
	return Leave
}

// asker asks yes or no. After the input has ended it asks nothing more.
type asker struct {
	in    *bufio.Reader
	out   io.Writer
	ended bool
}

// yes asks question, where Enter means def. ok is false when there was no
// answer that could be read: then nothing is changed.
func (a *asker) yes(question string, def bool) (yes, ok bool) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	for try := 0; try < 3 && !a.ended; try++ {
		fmt.Fprintf(a.out, "\n%s %s ", question, hint)
		line, err := a.in.ReadString('\n')
		a.ended = err != nil
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			if !a.ended {
				return def, true
			}
		case "y", "yes":
			return true, true
		case "n", "no":
			return false, true
		default:
			fmt.Fprintln(a.out, "Please type y or n, or press Enter.")
		}
	}
	return false, false
}
