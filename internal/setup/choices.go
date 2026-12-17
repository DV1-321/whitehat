package setup

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// The setup program asks what a person wants beside the program itself: a
// shield on the desktop, whitehat on the taskbar, and whitehat starting with
// the computer. On a first install Enter takes what most people want; on an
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

// Present is how this computer is before the install.
type Present struct {
	Installed bool // whitehat was installed before: this is an update
	Desktop   bool // the shield is on the desktop
	Start     Start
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
	Taskbar bool // show how to keep whitehat on the taskbar
}

// Given reads the -desktop and -startup switches: yes, no, or "" to ask, and
// without anybody to ask to leave it as it is.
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

// Ask asks what neither switch has said. A nil in asks nothing.
func Ask(in *bufio.Reader, out io.Writer, now Present, desktop, startup string) (Choice, error) {
	var c Choice
	var gotDesktop, gotStart bool
	var err error
	if c.Desktop, gotDesktop, err = Given("desktop", desktop); err != nil {
		return c, err
	}
	if c.Start, gotStart, err = Given("startup", startup); err != nil {
		return c, err
	}
	if in == nil {
		return c, nil
	}
	q := &asker{in: in, out: out}
	if gotDesktop && gotStart {
		return c, nil
	}
	fmt.Fprintln(out, "\nA few choices first. Type y or n; Enter takes the one in capital letters.")
	if !gotDesktop {
		switch yes, ok := q.yes("Put a green shield on the desktop that opens whitehat?", !now.Installed || now.Desktop); {
		case ok && yes && !now.Desktop:
			c.Desktop = Add
		case ok && !yes && now.Desktop:
			c.Desktop = Remove
		}
	}
	if yes, ok := q.yes("Keep whitehat on the taskbar? Windows lets only you do that, so you are shown how at the end.", false); ok {
		c.Taskbar = yes
	}
	if gotStart {
		return c, nil
	}
	if now.Other != "" {
		fmt.Fprintf(out, "\nStarting whitehat with the computer is not offered here: Windows was approved\nby another account (%s) than the one that uses whitehat.\n", now.Other)
		return c, nil
	}
	switch now.Start {
	case StartsNot:
		if yes, ok := q.yes("Start whitehat by itself when this computer is switched on? It then watches for\nattacks all the time and looks after itself every hour.", true); ok && yes {
			c.Start = Add
		}
	case StartsSignIn:
		if yes, ok := q.yes("whitehat watches for attacks only once you have signed in. Have it start when this\ncomputer is switched on?", true); ok && yes {
			c.Start = Add
		}
	case StartsOff:
		if yes, ok := q.yes("whitehat's live watch is switched off in Task Scheduler. Have it start when this\ncomputer is switched on?", false); ok && yes {
			c.Start = Add
		}
	case StartsPowerOn:
		if yes, ok := q.yes("whitehat starts when this computer is switched on. Keep it so?", true); ok && !yes {
			c.Start = Remove
		}
	}
	return c, nil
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
