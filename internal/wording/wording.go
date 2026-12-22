// Package wording puts what whitehat says about administrator rights in the
// words of the system it runs on. The texts are written for Windows: there
// such rights come with a prompt of Windows, and a window of its own for what
// was started. On Linux and macOS the password is asked for, and the rest is
// shown, in the terminal whitehat was opened from (isolate.Elevate).
package wording

import (
	"runtime"
	"strconv"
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

// plainArg is text that a shell takes as one word, and unchanged, without
// quotes.
func plainArg(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune(`_-.:/\~+@%=,`, r):
		default:
			return false
		}
	}
	return true
}

// Arg is s as it has to be typed in a command for the shell to take it as
// one word: unchanged when it is plain, in quotes otherwise. The commands
// whitehat prints name the environment folder, and a folder such as
// C:\Users\Jo Smith\whitehat typed without quotes is read as two words.
func Arg(s string) string {
	if plainArg(s) {
		return s
	}
	if OS == "windows" {
		// PowerShell and cmd.exe both take double quotes; neither lets a
		// path hold one.
		return `"` + strings.ReplaceAll(s, `"`, "") + `"`
	}
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`
}

// Cut shortens s to at most n bytes and marks the cut with "...". It never
// cuts in the middle of a character: half a letter is not valid text, and a
// page or a JSON file that got one shows a broken sign or refuses the line.
func Cut(s string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "..."
}

// Count is n with its noun: "1 answer", "3 answers".
func Count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
