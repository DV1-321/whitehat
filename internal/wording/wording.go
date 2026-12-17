// Package wording puts what whitehat says about administrator rights in the
// words of the system it runs on. The texts are written for Windows: there
// such rights come with a prompt of Windows, and a window of its own for what
// was started. On Linux and macOS the password is asked for, and the rest is
// shown, in the terminal whitehat was opened from (isolate.Elevate).
package wording

import (
	"runtime"
	"strings"
)

// OS is the system whitehat runs on; a test puts another here.
var OS = runtime.GOOS

const there = "in the window whitehat was opened from (a terminal)"

var unix = strings.NewReplacer(
	"Click Yes on the Windows prompt. If you do not see it, look for a flashing shield on the taskbar.",
	"Type your password "+there+", not here.",
	"Approve the Windows prompt. A window ", "Type your password "+there+", not here. That window ",
	"Still waiting for the Windows prompt. If you closed it or clicked No, nothing was changed: press Close.",
	"Still waiting for your password, "+there+". If you pressed Ctrl+C there, nothing was changed: press Close.",
	"Nothing was changed: the Windows prompt was refused or closed.", "Nothing was changed: the password was not given.",
	"Windows will ask for administrator approval", "You will be asked for your password, "+there,
	". Windows asks for administrator approval", ". You are asked for your password",
	"}} Windows asks for administrator approval", "}} You are asked for your password",
	"On this computer Windows asks for administrator approval first; nothing else is asked.", "On this computer you are asked for your password first, "+there+"; nothing else is asked.",
	"Windows asks for administrator approval", "you are asked for your password",
	"Windows asks you before each of them", "You are asked for your password before each of them",
	". Windows asks once", ". You type your password once",
	"Windows asks once", "you type your password once",
	"no Windows prompt appears there", "nobody is asked for a password there",
	"a window lists them", "the window whitehat was opened from lists them",
	"fetch that release's setup program, check it against the list its owner signed, and install it again", "fetch that release's package, check it against the list its owner signed, and put its program back",
	"from the Start menu", "from the menu",
	"in PowerShell: whitehat tasks -remove", "in a terminal: sudo whitehat tasks -remove",
	"In a terminal opened as administrator:", "In a terminal:",
	"or run: whitehat tasks -register", "or run: sudo whitehat tasks -register",
	"a scheduled task has to start it", "a job of whitehat has to start it",
	"the scheduled task", "the job",
	"whitehat's own scheduled tasks", "whitehat's own jobs",
	"\"whitehat decisions -confirm\"", "\"sudo whitehat decisions -confirm\"",
)

// In is text in the words of this system.
func In(text string) string {
	if OS == "windows" {
		return text
	}
	return unix.Replace(text)
}
