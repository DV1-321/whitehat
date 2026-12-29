package report

import (
	"html/template"
	"regexp"
	"strings"

	"whitehat/internal/startup"
)

// The plain view of a page shows no terminal command. Many of the texts a
// page shows are written elsewhere (a finding's advice, the answer of a
// pressed button) and name a command in the middle of a sentence. Commands
// marks those: the command itself goes into an element of class "tech", which
// only developer mode shows, and the plain view reads a few words in its
// place that say where the command is.

// commandSubs are whitehat's own commands, as typed after the program's name.
const commandSubs = `collect|collect-android|collect-k8s|mcp|feeds|assess|report|dashboard|ui|icon|notice|doctor|selfcheck|update|tasks|install|recheck|isolate|remediate|fix|decisions|investigate|brief|agent|inquiries|notify|case|drill|pci|rules|eval|pool|signin|view|watch|scan|changes|sbom|inspect|seal|alone|hunt|decoy|decoyport|contain|alarmtest|restoretest|evidence|trim|charter|init|version|help`

// taskNames are the scheduled tasks whose names read like a command. A text
// that names one between quotes is about the task, and the name must stay.
var taskNames = map[string]bool{startup.Round: true, "whitehat pool sync": true}

// commandArg is one flag of a command and, when it has one, its value.
const commandArg = ` -[\w-]+(?: (?:"[^"\n]*"|'[^'\n]*'|<[^>\n]*>|[^\s"'<(-]\S*))?`

// commandRe finds what may be a command: text between backticks, a whitehat
// command between double quotes, and a whitehat command written out in a
// sentence. isCommand and bareCommand then say whether it is one.
var commandRe = regexp.MustCompile("`([^`\n]+)`" +
	`|"((?:sudo )?whitehat (?:` + commandSubs + `)\b[^"\n]*)"` +
	`|((?:sudo )?\bwhitehat (?:` + commandSubs + `)\b(?:(?: [a-z][a-z-]*)?(?:` + commandArg + `)+)?)`)

// commandWords start a command line that is not whitehat's own.
var commandWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`whitehat whitehat.exe sudo apt apt-get dnf yum zypper pacman systemctl service ufw nft iptables sysctl
update-grub proxmox-boot-tool lsblk ls ps chown chmod cat grep journalctl crontab passwd usermod launchctl defaults softwareupdate
spctl fdesetup csrutil brew scoop winget choco npm pip sc sc.exe net net.exe netsh reg reg.exe schtasks icacls powershell
powershell.exe pwsh cmd cmd.exe ssh scp ssh-keygen docker kubectl osqueryi gpupdate bcdedit manage-bde wevtutil tasklist taskkill`) {
		commandWords[w] = true
	}
}

// cmdlet is a PowerShell command's name: Restart-Service, Get-MpPreference.
var cmdlet = regexp.MustCompile(`^[A-Z][a-z]+-[A-Z][A-Za-z]+$`)

// isCommand reports whether text found between backticks is a command line,
// or a part of one, and not a setting, a file or a word that is only named.
func isCommand(s string) bool {
	if len(s) > 1 && s[0] == '-' && (s[1] >= 'a' && s[1] <= 'z' || s[1] == '-') {
		return true // a flag of a command
	}
	word, rest, args := strings.Cut(s, " ")
	if cmdlet.MatchString(word) {
		return true
	}
	if !commandWords[word] {
		return false
	}
	// One word may be a program that is only named ("sudo", "ssh"); whitehat
	// and the few that are typed alone are commands all the same.
	return args && strings.TrimSpace(rest) != "" || word == "update-grub"
}

// bareCommand reports whether a whitehat command found in a sentence, without
// quotes around it, is meant as one: it has a flag, or the sentence leads to
// it ("or run: whitehat tasks"). "whitehat watch" in the middle of a sentence
// may be whitehat watching.
func bareCommand(match, before string) bool {
	if strings.Contains(match, " -") {
		return true
	}
	before = strings.TrimRight(before, " ")
	return strings.HasSuffix(before, ":") || strings.HasSuffix(before, " run") || strings.HasSuffix(before, " Run") || before == "Run" || before == "run"
}

// The words the plain view reads in place of a command.
const (
	commandFirst = `<span class="easy">a command (Developer mode shows it)</span>`
	commandNext  = `<span class="easy">another command</span>`
)

// typedLeads are the words that lead to a command the person must type
// themselves (internal/isolate writes them where no window can ask for the
// administrator's rights).
var typedLeads = []string{"Run this yourself in a terminal: ", "Become root (su -) and run: "}

// Commands is text as a page shows it: escaped, with each terminal command in
// it marked for developer mode only. Nothing of the text arrives as markup.
func Commands(text string) template.HTML {
	// A command the person is asked to type, because whitehat could not run
	// it for them, is the whole message: both views show it in full.
	for _, lead := range typedLeads {
		if i := strings.Index(text, lead); i >= 0 {
			from := i + len(lead)
			to := len(text)
			if nl := strings.IndexByte(text[from:], '\n'); nl >= 0 {
				to = from + nl
			}
			cmd := strings.TrimSuffix(strings.TrimRight(text[from:to], " "), ".")
			if cmd == "" {
				break
			}
			return Commands(text[:i]) + template.HTML(template.HTMLEscapeString(lead)+"<code>"+template.HTMLEscapeString(cmd)+"</code>") + Commands(text[from+len(cmd):])
		}
	}
	found := commandRe.FindAllStringSubmatchIndex(text, -1)
	if len(found) == 0 {
		return template.HTML(template.HTMLEscapeString(text))
	}
	var b strings.Builder
	at, n := 0, 0
	for _, m := range found {
		from, to := m[0], m[1]
		cmd := ""
		switch {
		case m[2] >= 0: // between backticks
			if cmd = text[m[2]:m[3]]; !isCommand(cmd) {
				continue
			}
		case m[4] >= 0: // between double quotes
			if cmd = text[m[4]:m[5]]; taskNames[cmd] {
				continue
			}
		default:
			cmd = strings.TrimRight(text[m[6]:m[7]], ".,;:!?)")
			if !bareCommand(cmd, text[at:from]) {
				continue
			}
			to = from + len(cmd)
		}
		b.WriteString(template.HTMLEscapeString(text[at:from]))
		b.WriteString(`<code class="tech">` + template.HTMLEscapeString(cmd) + `</code>`)
		if n == 0 {
			b.WriteString(commandFirst)
		} else {
			b.WriteString(commandNext)
		}
		n++
		at = to
	}
	b.WriteString(template.HTMLEscapeString(text[at:]))
	return template.HTML(b.String())
}
