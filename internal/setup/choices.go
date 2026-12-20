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
// computer, whitehat keeping itself up to date, and whitehat taking care of
// the safe things by itself. "whitehat install" on Linux and macOS asks the
// last three. On a first install Enter takes what most people want; on an
// update Enter keeps what is there. Nobody to ask means nothing is added and
// nothing is taken away, except what a switch of the command line says.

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

// Alone is what the charter says about whitehat taking care of the safe
// things by itself (charter.Recommended).
type Alone int

const (
	AloneUndecided Alone = iota // nobody has said anything yet
	AloneOff                    // the owner said no: none of them is on
	AloneSome                   // some of them are on, not all
	AloneOn                     // all of them are on
	AloneUnknown                // the charter cannot be read or its seal is broken
)

// AloneIn reads that from the charter in the environment folder env. The
// charter a new environment starts with has said nothing yet.
func AloneIn(env string) Alone {
	if env == "" {
		return AloneUndecided
	}
	c, err := charter.Load(filepath.Join(env, "CHARTER.md"))
	switch {
	case charter.Blank(env):
		return AloneUndecided
	case err != nil || c.Seal.Tripped():
		return AloneUnknown
	}
	on, decided := charter.RecommendedOn(c.Rules)
	switch {
	case on:
		return AloneOn
	case !decided:
		return AloneUndecided
	}
	for _, k := range charter.Recommended {
		if o, _ := charter.OwnRuleOf(k); o.IsOn(c.Rules) {
			return AloneSome
		}
	}
	return AloneOff
}

// Present is how this computer is before the install.
type Present struct {
	Installed bool // whitehat was installed before: this is an update
	Desktop   bool // the shield is on the desktop
	Start     Start
	Updates   Updates
	Alone     Alone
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
	Alone   Do   // the safe things by itself: Add all of them, Remove all
	Taskbar bool // show how to keep whitehat on the taskbar
}

// Switches are what the command line said: yes, no or "" for each.
type Switches struct{ Desktop, Startup, Updates, Alone string }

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
	var gotDesktop, gotStart, gotUpdates, gotAlone bool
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
	if c.Alone, gotAlone, err = Given("alone", said.Alone); err != nil {
		return c, err
	}
	gotDesktop = gotDesktop || now.Bare
	if in == nil || gotDesktop && gotStart && gotUpdates && gotAlone {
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
	// What keeps whitehat up to date and does the safe things is its hourly
	// run: without one, the answers would mean nothing.
	starts := c.Start == Add || now.Start != StartsNot && c.Start != Remove
	if starts && !gotUpdates {
		c.Updates = q.updates(now.Updates)
	}
	if starts && !gotAlone {
		c.Alone = q.alone(now.Alone)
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
		if yes, ok := q.yes("whitehat's live watch is switched off. Have it start when this computer is\nswitched on?", false); ok && yes {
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
		switch yes, ok := q.yes("Keep whitehat up to date by itself? "+what, now == UpdatesUndecided); {
		case ok && yes:
			return Add
		case ok && now == UpdatesUndecided:
			// A no is written down too, so it is not asked again as if
			// nobody had answered.
			return Remove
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

// alone asks whether whitehat should take care of the safe things by itself.
func (q *asker) alone(now Alone) Do {
	const what = "\nIt switches this computer's protections back on when they go off, repairs its\nown files, tests its alarms and your backup each week, blocks addresses that\npublic lists name as attackers', and closes ports nobody has used for 30 days,\nnever the ones for reaching this computer from another. Each can be switched\noff later in Settings."
	switch now {
	case AloneUndecided:
		switch yes, ok := q.yes("Let whitehat take care of the safe things by itself?"+what, true); {
		case ok && yes:
			return Add
		case ok:
			// A no is written down too, so it is not asked again.
			return Remove
		}
	case AloneOff:
		if yes, ok := q.yes("whitehat does not take care of the safe things by itself. Let it?"+what, false); ok && yes {
			return Add
		}
	case AloneSome:
		if yes, ok := q.yes("whitehat takes care of some of the safe things by itself. All of them?"+what, false); ok && yes {
			return Add
		}
	case AloneOn:
		if yes, ok := q.yes("whitehat takes care of the safe things by itself. Keep it so?", true); ok && !yes {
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
