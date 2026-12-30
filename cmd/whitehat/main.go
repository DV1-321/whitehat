// Command whitehat is a defensive agent for a small environment: it collects a
// read-only inventory of each host, keeps a local copy of public threat data,
// and writes a plain-English report of what needs attention, with the
// evidence for every finding. It changes a host only as far as the charter's
// rules allow.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"whitehat/internal/admindir"
	"whitehat/internal/agent"
	"whitehat/internal/alarmtest"
	"whitehat/internal/assess"
	"whitehat/internal/badaddr"
	"whitehat/internal/brief"
	"whitehat/internal/charter"
	"whitehat/internal/collect"
	"whitehat/internal/decide"
	"whitehat/internal/decoy"
	"whitehat/internal/doctor"
	"whitehat/internal/drift"
	"whitehat/internal/feeds"
	"whitehat/internal/fix"
	"whitehat/internal/health"
	"whitehat/internal/hidden"
	"whitehat/internal/hostname"
	"whitehat/internal/hunt"
	"whitehat/internal/isolate"
	"whitehat/internal/llm"
	"whitehat/internal/locker"
	"whitehat/internal/notify"
	"whitehat/internal/pool"
	"whitehat/internal/remediate"
	"whitehat/internal/report"
	"whitehat/internal/restoretest"
	"whitehat/internal/router"
	"whitehat/internal/rules"
	"whitehat/internal/safefile"
	"whitehat/internal/scan"
	"whitehat/internal/seal"
	"whitehat/internal/snapshot"
	"whitehat/internal/trim"
	"whitehat/internal/ui"
	"whitehat/internal/watch"
	"whitehat/internal/winps"
	"whitehat/internal/wording"
	"whitehat/templates"
)

// Version is set at build time with -ldflags "-X main.Version=...".
var Version = "0.3.85-dev"

// firstWords is what whitehat says when it is started with no command: the
// few things a person starts with. The whole list is under "whitehat help".
const firstWords = `whitehat %s - watches over your computers, and acts only as far as your charter allows

Most people use the page, which has a button for everything:
  whitehat ui          open the page in your browser

From here, the usual ones:
  whitehat doctor      is whitehat itself set up and working?
  whitehat recheck     as administrator: read this computer again and say what is open
  whitehat fix -list   what is open, and what whitehat can fix
  whitehat update      is there a newer whitehat, and how did the last update go?
  whitehat watch -status   is the live watch running, and what did it see?

  whitehat help        every command
  whitehat <command> -h    the options of one command
`

// nearCommand returns the command a mistyped word most likely meant, or "".
func nearCommand(word string) string {
	word = strings.ToLower(strings.TrimLeft(word, "-/"))
	best, bestD := "", 3
	for _, line := range strings.Split(usage, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "whitehat" || strings.HasPrefix(f[1], "%") {
			continue
		}
		if d := editDistance(word, f[1]); d < bestD || d == bestD && best == "" && strings.HasPrefix(f[1], word) {
			best, bestD = f[1], d
		}
	}
	return best
}

// editDistance is the number of letters to change, add or drop to get from
// a to b.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

const usage = `whitehat %s - a defensive agent that acts only as far as your charter allows

Usage:
  whitehat collect  [-host name] [-env dir | -o file] [-osquery path]  run on each host (as root / administrator); -env writes into that folder's inventory
  whitehat collect  -list                                     show every query the collector can run
  whitehat collect-android [-env dir] [-host name] [-list]    read an Android phone on a USB cable (adb; you approve it on the phone)
  whitehat collect-k8s -host name [-list]                     read the Kubernetes cluster this runs in; the command of the pod that deploy/k8s-collector sets up (GET requests only)
  whitehat mcp      -env dir [-data dir]                      answer an AI client's questions about this environment over a pipe (Model Context Protocol): read-only tools, nothing that changes anything (charter: mcp)
  whitehat feeds    update|status [-data dir]                 fetch or show threat data (KEV, EPSS, OSV, USN, MSRC, SSVC)
  whitehat assess   [-env dir] [-data dir] [-model name] [-pdf] write the model, knowledge notes and report
  whitehat report   -period daily|weekly|monthly [-env dir] [-pdf]  write a digest: what is open, new and resolved
  whitehat dashboard [-env dir] [-open]                       write the one-page overview (reports/dashboard.html) and open it
  whitehat ui       [-env dir] [-data dir]                    the overview with buttons, served to this computer only until you stop it; Settings there holds the sign-in and the sharing switch
  whitehat icon     [-env dir] [-model name]                 Windows: whitehat's shield by the clock, green, amber or red by how things stand; a click opens the page (the threat news task shows it from sign-in)
  whitehat notice   [-env dir] [-after 30s]                  Linux and macOS: say in a notice on the desktop how things stand (shown at each sign-in once whitehat is installed)
  whitehat signin   -env dir [-reset]                         show whether the page asks for a sign-in (passkey or passphrase); -reset removes it, for when you are locked out
  whitehat view     -env dir [-port n] [-new-link] [-off]     the overview without buttons, served on this computer's Tailscale address for your phone, behind a private link (charter: remote_view)
  whitehat doctor   [-env dir] [-data dir]                    check whitehat's own setup: tools, threat data, collectors, inventory age
  whitehat selfcheck [-env dir] [-repair]                     compare whitehat's own program files with the release they say they are; -repair (elevated) puts the published files back
  whitehat update   [-env dir] [-apply | -undo]               whitehat's own newer release: whether there is one and how the last update went; -apply (elevated) installs it if its owner signed it, tries it out, and goes back if it does not work (by itself: charter self_update)
  whitehat update   -auto yes|no|follow [-env dir]            whether whitehat keeps itself up to date: writes the one row self_update of your charter; follow waits until another computer of the charter has run a release for two hours
  whitehat install  [-startup yes|no] [-updates yes|no] [-alone yes|no] [-env dir] [-model name] [-quiet] | -remove   Linux and macOS: put whitehat and osquery where only root can change them, and ask whether it starts with the computer, keeps itself up to date and takes care of the safe things by itself (Windows has a setup program for this)
  whitehat tasks                                              what starts whitehat by itself on this computer (scheduled tasks on Windows, systemd on Linux, launchd on macOS), which copy each starts and how its last run ended; reads only
  whitehat tasks    -register [-env dir] [-model name] | -remove   have whitehat start with this computer (the live watch and the hourly look from power-on, and the agent's round), or stop all of that; asks for administrator rights once
  whitehat recheck  [-env dir] [-data dir] [-host name]     elevated: read THIS computer again and assess, so that what you just fixed stops showing as open; a fix made with whitehat here ends with one. With -host: another Windows host of the charter, over your own SSH access to it
  whitehat remediate [-env dir] [-apply] [-only ids] [-undo id] [-list]  check THIS computer's baseline protections; -apply fixes them (charter: auto_actions); -apply -auto is whitehat acting alone (charter: auto_actions: safe)
  whitehat fix      -env dir -list | -key finding [-undo]    apply what a finding offers: a built-in, reversible fix (charter: auto_actions; other hosts: remote_fixes)
  whitehat fix      -env dir -undo -list | -undo -id name    list what whitehat changed and can take back, or take one back; it then stays that way until you ask for the fix again (on the page: Activity, Undo)
  whitehat fix      -env dir -propose -key finding           ask the local model to pick one of the built-in fixes; it runs only after you approve it (charter: model_fixes)
  whitehat fix      -env dir -proposal id -sha hash [-undo]  apply what a model suggested and you read (a drafted command, or a built-in fix it chose); -undo reverses a chosen built-in fix
  whitehat investigate -env dir -key finding -model name [-second name]  let the local model look into one finding: it asks for read-only lookups in the collected inventories and gives an opinion; -second asks another model too and says whether they agree; -list shows the lookups
  whitehat brief    -env dir -model name [-second name] [-max n]  the briefing: the local model looks into the findings you have not been briefed on yet, and the overview shows what it made of them; "whitehat assess -brief name" does this after every assessment
  whitehat agent    -env dir [-model name] [-dry-run] [-show] [-popup]  one round of the agent: fetch threat data, assess and brief when they are due, open a case file for signs of an attack, run the drill once a week, then list what it needs from you, most urgent first; reaches another host only where the charter says so (scheduled_collection: hosts, remote_fixes: alone)
  whitehat notify   -env dir [-setup [-server address]] [-to address] [-label name] [-test] [-off]  where whitehat sends a short message when it needs you urgently: fixed words and a count, nothing read from a host (charter: notifications)
  whitehat case     -env dir [-list] [-show name] [-done name -step step] [-close name -note text] [-open host]  the case file of a host that shows signs of an attack: the signs, the evidence files with their SHA-256, and the steps for you; whitehat marks the steps it can see were done
  whitehat pci      -env dir  list the open findings of the newest assessment under the PCI DSS requirement each one touches; a pointer into the standard, not an assessment of compliance
  whitehat drill    [-env dir] [-model name]  check that whitehat still notices an attack: a made-up computer with a new administrator and a cleared log is passed through the live watch's check, the assessment, the case file and the agent's list, and test copies of whitehat's own files, charter, tasks and suggestions are tampered with; touches nothing real; with -env it also says what your real inventories could not show; with -model it also shows that model words planted to mislead one
  whitehat rules    -env dir [-list] [-draft -key finding -model name] [-show id] [-approve id -sha hash] [-remove id]  checks you add to whitehat's own: a local model may draft one, and it checks nothing until you have read and approved it
  whitehat eval     -env dir -models name[,name] [-max n] [-part test]  score local models on your own recorded decisions: how often does each give the answer you gave? counts only; decides nothing
  whitehat pool     join|preview|trust|hold|sync|status -env dir [-url address] [-git]  share your decisions in general form (no host, user, address or note) with people you trust, through a folder git carries; theirs inform you and decide nothing (charter: share_decisions)
  whitehat inquiries -env dir [-show id]  the questions the agent follows from round to round: what the local model looked up each time a newer inventory arrived, and how each line ended; reads only
  whitehat decisions -env dir [-key finding -verdict expected|unexpected [-note text]] [-export file [-part train|test]] [-forget id]  record, list, export or forget your own answers about findings; whitehat remembers them and shows them to the model
  whitehat isolate  [-env dir] [-undo] [-dry-run]           break glass: cut THIS computer off the network (charter must allow it); -undo reconnects
  whitehat watch    [-env dir] [-host name] [-interval 60s] [-popup] [-status]  live: re-check THIS computer every minute for signs of an attack; cuts its network only if the charter says emergency_isolation: auto
  whitehat scan     [-env dir] [-host name] [-ssh] [-dry-run]  check from this machine which ports of the charter's hosts answer (nmap)
  whitehat changes  [-env dir] [-host name] [-last n]       show what changed between snapshots, per host
  whitehat sbom     -env dir [-host name]                   write a software bill of materials (CycloneDX) for each host, from its newest inventory
  whitehat inspect  [-modules] file...                      read how program files on this computer were built (protections, Go modules, Electron switches); runs none
  whitehat seal     -env dir [-status|-remove]              sign the charter with a passphrase; a change nobody sealed switches whitehat's powers off
  whitehat alone    -env dir [-allow names] [-deny names|all]  list, add or take away what whitehat may do by itself beyond its safe list (charter: auto_actions_also; needs auto_actions: safe); the tick boxes under Settings do the same
  whitehat alone    -env dir -recommended yes|no | -rules row=value,...  what whitehat may do on this computer: auto_actions, self_repair, live_drill, containment, unused_ports, finding_fixes (the choices under Settings, What whitehat does alone, do the same)
  whitehat hunt     [-env dir] [-host name]                  look back over every kept snapshot and live-watch alert for small signs that add up over days
  whitehat decoy    plant -dir folder | status | review | remove   decoy files on THIS computer: a changed or deleted one is reported by every collection and the live watch (plant, review, remove: elevated)
  whitehat decoy    account -name <name> | audit             Windows, elevated: a disabled decoy account whose sign-in attempts are reported; make Windows log who READS the decoy files
  whitehat decoyport -env dir -ports 2222[,23] [-status]     listen on a port nothing of yours uses, on this computer's private addresses, and report who connects (charter must say decoy_port: listen)
  whitehat contain  -env dir -block addr | -undo addr | -status  elevated (root on Linux and macOS): block one IPv4 address at THIS computer's firewall, or take the block off (charter must say containment: allowed or auto)
  whitehat alarmtest -env dir [-status]  elevated: test now that the antivirus, the live watch and phone messages work (charter live_drill: weekly runs it each week)
  whitehat restoretest [-status]       elevated: read back from File History or Time Machine the test file left a week ago, and leave a new one (live_drill: weekly runs it each week)
  whitehat evidence -env dir [-anchor hex]                   say whether the record of what the tripwires saw still holds together, and whether an anchor from a message is in it
  whitehat trim     [-env dir] [-dry-run]                 remove dated reports, snapshots and alerts older than the charter's log_retention_days; anything near a recorded incident is kept
  whitehat charter  [-env dir] [-accept]                      check CHARTER.md; -accept tells whitehat that the rules as they are now are the ones you mean
  whitehat init     -env dir                                  start a new environment from the template
  whitehat version

Run "whitehat <command> -h" for the options of a command.

For scripts: a command ends with 0 when it did its work, 1 when it could not,
2 when it was typed wrongly, and 3 when "doctor" or "tasks" did its work and
found something that is not well.
`

// fromIcon reports whether a person started this program with an icon: they
// are at its window, and that closes when the program ends. A test puts its
// own here.
var fromIcon = func() bool { return atTerminal() && closesWindow() }

// meant is the command line args as the person meant it. A double-click on the
// program in its folder names no command. It is a wish to open whitehat, and
// the list of commands would be gone with its window at once.
func meant(args []string) []string {
	if len(args) == 1 && thisOS == "windows" && fromIcon() {
		return append(args, "ui")
	}
	return args
}

func main() {
	os.Args = meant(os.Args)
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, firstWords, Version)
		os.Exit(2)
	}
	report.Version = Version
	seal.Unsafe = collect.BinaryProblem
	seal.MarkDir, seal.MarkEnsure, seal.MarkProblem, seal.Elevated = admindir.Dir, admindir.Ensure, admindir.Problem, collect.Elevated
	remediate.Elevated = collect.Elevated
	decide.OwnDir, decide.Elevated = admindir.Dir, collect.Elevated
	ctx := untilInterrupted()
	// A start in a window of its own keeps that window until Enter.
	window := len(os.Args) > 2 && os.Args[1] == inWindow
	if window {
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	var err error
	switch os.Args[1] {
	case "collect":
		err = cmdCollect(ctx, os.Args[2:])
	case "collect-android":
		err = cmdCollectAndroid(ctx, os.Args[2:])
	case "collect-k8s":
		err = cmdCollectK8s(ctx, os.Args[2:])
	case "mcp":
		err = cmdMCP(ctx, os.Args[2:])
	case "feeds":
		err = cmdFeeds(ctx, os.Args[2:])
	case "assess":
		err = cmdAssess(ctx, os.Args[2:])
	case "report":
		err = cmdReport(ctx, os.Args[2:])
	case "dashboard":
		err = cmdDashboard(os.Args[2:])
	case "ui":
		err = cmdUI(ctx, os.Args[2:])
	case "icon":
		err = cmdIcon(ctx, os.Args[2:])
	case "notice":
		err = cmdNotice(ctx, os.Args[2:])
	case "doctor":
		err = cmdDoctor(ctx, os.Args[2:])
	case "selfcheck":
		err = cmdSelfcheck(ctx, os.Args[2:])
	case "update":
		err = cmdUpdate(ctx, os.Args[2:])
	case "tasks":
		err = cmdTasks(ctx, os.Args[2:])
	case "install":
		err = cmdInstall(ctx, os.Args[2:])
	case "recheck":
		err = cmdRecheck(ctx, os.Args[2:])
	case "isolate":
		err = cmdIsolate(ctx, os.Args[2:])
	case "remediate":
		err = cmdRemediate(ctx, os.Args[2:])
	case "fix":
		err = cmdFix(ctx, os.Args[2:])
	case "decisions":
		err = cmdDecisions(os.Args[2:])
	case "investigate":
		err = cmdInvestigate(ctx, os.Args[2:])
	case "brief":
		err = cmdBrief(ctx, os.Args[2:])
	case "agent":
		err = cmdAgent(ctx, os.Args[2:])
	case "inquiries":
		err = cmdInquiries(ctx, os.Args[2:])
	case "notify":
		err = cmdNotify(ctx, os.Args[2:])
	case "case":
		err = cmdCase(os.Args[2:])
	case "drill":
		err = cmdDrill(os.Args[2:])
	case "pci":
		err = cmdPCI(os.Args[2:])
	case "rules":
		err = cmdRules(ctx, os.Args[2:])
	case "eval":
		err = cmdEval(ctx, os.Args[2:])
	case "pool":
		err = cmdPool(os.Args[2:])
	case "signin":
		err = cmdSignin(os.Args[2:])
	case "view":
		err = cmdView(ctx, os.Args[2:])
	case "watch":
		err = cmdWatch(ctx, os.Args[2:])
	case "scan":
		err = cmdScan(ctx, os.Args[2:])
	case "changes":
		err = cmdChanges(os.Args[2:])
	case "sbom":
		err = cmdSBOM(os.Args[2:])
	case "inspect":
		err = cmdInspect(os.Args[2:])
	case "seal":
		err = cmdSeal(os.Args[2:])
	case "alone":
		err = cmdAlone(os.Args[2:])
	case "hunt":
		err = cmdHunt(os.Args[2:])
	case "decoy":
		err = cmdDecoy(ctx, os.Args[2:])
	case "decoyport":
		err = cmdDecoyPort(ctx, os.Args[2:])
	case "contain":
		err = cmdContain(ctx, os.Args[2:])
	case "alarmtest":
		err = cmdAlarmTest(ctx, os.Args[2:])
	case "restoretest":
		err = cmdRestoreTest(ctx, os.Args[2:])
	case "evidence":
		err = cmdEvidence(os.Args[2:])
	case "trim":
		err = cmdTrim(os.Args[2:])
	case "charter":
		err = cmdCharter(os.Args[2:])
	case "init":
		err = cmdInit(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println("whitehat", Version)
	case "help", "-h", "--help":
		fmt.Printf(usage, Version)
	default:
		// The whole list would push the one line that matters off the screen.
		fmt.Fprintf(os.Stderr, "whitehat has no command %q.", os.Args[1])
		if near := nearCommand(os.Args[1]); near != "" {
			fmt.Fprintf(os.Stderr, " Did you mean: whitehat %s", near)
		}
		fmt.Fprint(os.Stderr, "\nFor the page with buttons: whitehat ui\nFor every command: whitehat help\n")
		os.Exit(2)
	}
	err = withAdmin(err)
	code := 0
	switch {
	case errors.Is(err, errFound):
		code = foundCode
	case err != nil:
		fmt.Fprintln(os.Stderr, "whitehat:", err)
		if hint := olderHint(err); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		failedAloud(os.Args[1:], err)
		code = 1
	}
	if window {
		fmt.Print("\nPress Enter to close this window.")
		consoleLine()
		os.Exit(code)
	}
	leave(code)
}

// leave ends this program with code. A page that did not open from its icon
// says why in a window that closes with this program, so that window stays
// until Enter, or for ten minutes when nobody is there.
func leave(code int) {
	if code != 0 && len(os.Args) > 1 && os.Args[1] == "ui" && fromIcon() {
		fmt.Fprint(os.Stderr, "\nPress Enter to close this window.")
		read := make(chan struct{})
		go func() {
			consoleLine()
			close(read)
		}()
		select {
		case <-read:
		case <-time.After(10 * time.Minute):
		}
	}
	os.Exit(code)
}

// olderHint adds what an error about the charter usually means when this
// program is not the newest one on the computer: a rule it does not know is
// one a newer whitehat added, and something still starts the old copy.
func olderHint(err error) string {
	if !strings.Contains(err.Error(), "unknown rule") {
		return ""
	}
	self, _ := os.Executable()
	return "This is whitehat " + Version + " at " + self + ". A rule it does not know is usually one a newer whitehat added to the charter:\n" +
		"if a newer one is installed, the task or shortcut that started this copy still points at the old one. To see which copy each task starts: whitehat tasks"
}

// failedAloud shows a message box when a command that runs by itself could
// not run at all. Such a command is started by a scheduled task in a hidden
// window, so what it prints is seen by nobody; before this, a task could fail
// every hour for days in silence. Only commands started with -popup do this
// (the owner asked for boxes there), and at most once in twelve hours for
// each command, so a task that fails every few minutes does not fill the
// screen. The words are fixed; the error's own text stays in the terminal.
func failedAloud(args []string, err error) {
	popup := false
	for _, a := range args {
		if a == "-popup" || a == "--popup" {
			popup = true
		}
	}
	if !popup || len(args) == 0 || runtime.GOOS != "windows" {
		return
	}
	name := args[0]
	if !regexp.MustCompile(`^[a-z-]{1,20}$`).MatchString(name) {
		return
	}
	// The note of when the box was last shown. With administrator rights it
	// is never kept in TEMP, which the account's own environment names and
	// the account can write: a link there would turn the note into a write to
	// a file of the account's choosing. It goes in whitehat's own folder,
	// which only administrators can change; when that cannot be had, the box
	// is shown without a note.
	dir := os.TempDir()
	elevated := collect.Elevated()
	if elevated {
		if dir = admindir.Dir(); dir == "" || admindir.Ensure(dir) != nil {
			dir = ""
		}
	}
	if dir != "" {
		stampFile := filepath.Join(dir, "whitehat-failed-"+name+".stamp")
		// A note counts only when it is recent and not from the future, and,
		// with administrator rights, only when it is whitehat's own: a note
		// left by another account before whitehat took the folder over would
		// otherwise keep the box away for good.
		if st, serr := os.Lstat(stampFile); serr == nil && st.Mode().IsRegular() {
			age := time.Since(st.ModTime())
			if age >= 0 && age < 12*time.Hour && (!elevated || admindir.Problem(stampFile) == "") {
				return
			}
		}
		safefile.Write(stampFile, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
	}
	why := "It ended with an error before it did anything."
	switch {
	case strings.Contains(err.Error(), "unknown rule"):
		why = "It cannot read CHARTER.md: the charter has a rule this copy of whitehat does not know, so this copy is probably older than the installed one."
	case strings.Contains(err.Error(), "CHARTER.md") || strings.Contains(err.Error(), "charter"):
		why = "It cannot read CHARTER.md."
	}
	messageBox("whitehat could not run", "A scheduled whitehat command (whitehat "+name+", version "+Version+") could not run. "+why+
		" Until this is put right it does nothing, each time it is started. Open a PowerShell window and run: whitehat doctor   and: whitehat tasks")
}

func cmdCollect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	host := fs.String("host", "", "host name as written in the charter (default: this computer's name, lowercased)")
	out := fs.String("o", "", "output file (default: <env>/inventory/<host>-<UTC time>.json, or the current folder without -env; - for stdout)")
	osq := fs.String("osquery", "", "path to osqueryi, or osqueryd (default: next to this program, then standard install paths)")
	timeout := fs.Duration("timeout", 90*time.Second, "time limit for each query")
	apt := fs.Bool("apt", true, "on Debian/Ubuntu/Proxmox, list pending upgrades with 'apt-get -s' (simulation; changes nothing)")
	minVer := fs.String("min-osquery", collect.DefaultMinOsquery, "refuse to run an older osquery")
	unsafe := fs.Bool("allow-unsafe-osquery", false, "run even if a non-administrator could replace the osquery binary (testing only)")
	list := fs.Bool("list", false, "print the query pack for this platform and exit")
	listAll := fs.Bool("list-all", false, "print the query pack for every platform as JSON and exit")
	scheduled := fs.Bool("scheduled", false, "unattended run (scheduled task): needs -env, runs only if its charter says scheduled_collection: daily, and writes into <env>/inventory")
	env := fs.String("env", "", "this computer's environment folder (holds CHARTER.md). Needed with -scheduled. With it, the inventory also carries this computer's record of acting alone (when whitehat last looked and what it switched back on), read from that folder")
	looks := fs.String("look", "", "also take these closer looks, separated by commas (see -list). With -env, the looks the agent's round asked of this computer in that folder are taken without naming them")
	parse(fs, args)
	if *scheduled {
		// The charter decides, and it is read at every run: switching the rule
		// off stops unattended collection without removing the task.
		if *env == "" {
			return fmt.Errorf("-scheduled needs -env <folder with CHARTER.md>")
		}
		c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
		if err != nil {
			return err
		}
		if !c.Rules.CollectsAlone() {
			return fmt.Errorf("the charter does not allow unattended collection. Add the row \"| scheduled_collection | daily |\" to the Rules table in CHARTER.md, or collect by hand")
		}
		name := strings.ToLower(*host)
		if name == "" {
			name = hostname.Own()
		}
		h, ok := c.Host(name)
		if !ok || h.Collector != "osquery" {
			return fmt.Errorf("%q is not a host with collector osquery in the charter; pass -host <its name in the charter>", name)
		}
		*host, *minVer = h.Name, c.Rules.MinOsquery
		if *out == "" {
			dir := filepath.Join(*env, "inventory")
			if err := safefile.MkdirAll(dir, 0o750); err != nil {
				return err
			}
			*out = filepath.Join(dir, fmt.Sprintf("%s-%s.json", h.Name, time.Now().UTC().Format("20060102T150405Z")))
		}
	}

	if *listAll {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", " ")
		return enc.Encode(collect.Pack)
	}
	if *list {
		p := runtimeOS()
		fmt.Printf("Query pack for %s. osquery runs with only these tables enabled:\n  %s\n\n", p, strings.Join(collect.Allowlist(p), ", "))
		for _, q := range collect.PackFor(p) {
			fmt.Printf("%s: %s\n  %s\n\n", q.Name, q.Why, q.SQL)
		}
		if p == "linux" {
			fmt.Printf("apt_pending: pending upgrades (Debian/Ubuntu/Proxmox only)\n  %s\n", strings.Join(collect.AptCommand, " "))
		}
		if p == "windows" || p == "linux" {
			fmt.Printf("\n%s\n", collect.BuiltAbout)
		}
		if p == "linux" {
			fmt.Printf("\n%s\n", collect.ConfigAbout)
		}
		fmt.Println("\nCloser looks. None is part of a collection unless -look names it, or the agent's round asked for it in the folder given with -env:")
		for _, l := range collect.Looks {
			if _, ok := collect.LookFor(l.Name, p); ok {
				fmt.Printf("%s (-look %s): %s\n  %s\n\n", l.Query.Name, l.Name, l.Query.Why, l.Query.SQL)
			}
		}
		return nil
	}
	want := splitList(*looks)
	if *env != "" {
		name := strings.ToLower(*host)
		if name == "" {
			name = hostname.Own()
		}
		for _, l := range collect.Asked(*env, name, runtimeOS(), time.Now().UTC()) {
			fmt.Fprintf(os.Stderr, "closer look %q: the agent's round asked for it in %s\n", l, *env)
			want = append(want, l)
		}
	}
	fmt.Fprintln(os.Stderr, "whitehat collect: read-only inventory with a one-shot osquery shell")
	s, err := collect.Run(ctx, collect.Options{
		OsqueryPath:   *osq,
		Host:          strings.ToLower(*host),
		Timeout:       *timeout,
		AptSimulation: *apt,
		MinOsquery:    *minVer,
		AllowUnsafe:   *unsafe,
		Version:       Version,
		Stderr:        os.Stderr,
		Looks:         uniqStrings(want),
	})
	if err != nil {
		return err
	}
	if *env != "" {
		// This computer's own record of acting alone travels with its
		// inventory, so that the overview elsewhere can show it. Two files are
		// read; nothing is changed.
		allowed := false
		if c, err := charter.Load(filepath.Join(*env, "CHARTER.md")); err == nil {
			allowed = c.Rules.AutoActions == "safe"
		}
		rows := remediate.Rows(*env, allowed, s.CollectedAt.Add(-30*24*time.Hour))
		s.Tables[remediate.AloneTable] = snapshot.Table{Source: "acting-alone", Query: "the last run and the changes of 30 days in acting-alone.json and remediation-log.jsonl of the environment folder", Rows: rows}
		fmt.Fprintf(os.Stderr, "  %-20s %d rows\n", remediate.AloneTable, len(rows))
		// So does the end of its evidence record: hashes and counts only, for
		// another host of the owner's to keep and compare (internal/locker).
		if chain := locker.Rows(*env); true {
			s.Tables[locker.Table] = snapshot.Table{Source: "evidence-record", Query: "the number of entries and the hashes of the last ones in evidence/chain.jsonl of the environment folder; no fact and no file name", Rows: chain}
			fmt.Fprintf(os.Stderr, "  %-20s %d rows\n", locker.Table, len(chain))
		}
		// And how whitehat itself stands here: its version, whether its own
		// scheduled tasks start the installed copy and ended well, and when
		// the round and the live watch of that folder last ran. A computer
		// whose tasks fail cannot say so itself; another one of the owner's,
		// reading this, can (internal/health).
		tasks, problems, err := selfTasks(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "whitehat's own scheduled tasks could not be read:", err)
		}
		// Whether a task's whole command is one whitehat's scripts write is
		// judged for the installed program and this folder as the scripts
		// write it: a full path.
		exe, _ := os.Executable()
		dir, derr := filepath.Abs(*env)
		if derr != nil {
			dir = *env
		}
		self := health.Rows(dir, Version, health.Want(exe), tasks, problems)
		s.Tables[health.Table] = snapshot.Table{Source: "whitehat-self", Query: "whitehat's version, its own scheduled tasks on this computer (name, whether its whole command is one whitehat's scripts write, and what is wrong with one), and when the agent's round and the live watch of the environment folder last ran", Rows: self}
		fmt.Fprintf(os.Stderr, "  %-20s %d rows\n", health.Table, len(self))
		// And how the last alarm test went here, so that the report says it on
		// every computer of the owner's, and the antivirus's report of the
		// test file is not taken for an attack (internal/alarmtest).
		if rows := alarmtest.Rows(admindir.Dir()); rows != nil {
			s.Tables[alarmtest.Table] = snapshot.Table{Source: "alarm-test", Query: "how each part of the last weekly alarm test went (antivirus, live watch, phone), when its test file was left, and a test account it could not remove, from alarm-test.json in whitehat's admin folder", Rows: rows}
			fmt.Fprintf(os.Stderr, "  %-20s %d rows\n", alarmtest.Table, len(rows))
		}
		// And how the last sample restore went: whether the backup gave back
		// the file left a week before (internal/restoretest).
		if rows := restoretest.Rows(admindir.Dir()); rows != nil {
			s.Tables[restoretest.Table] = snapshot.Table{Source: "restore-test", Query: "how the last weekly restore test went: for each backup (File History of each account, Time Machine), whether the test file left a week before came back from it, and where the new one was left, from restore-test.json in whitehat's admin folder", Rows: rows}
			fmt.Fprintf(os.Stderr, "  %-20s %d rows\n", restoretest.Table, len(rows))
		}
		// And which package managers and updaters this computer has, so that
		// the owner's other computers can show them too. Folders and the
		// registry are read; none of them is run.
		if found, err := remediate.Find(ctx, remediate.Local); err != nil {
			fmt.Fprintln(os.Stderr, "the updaters of this computer could not be looked for:", err)
		} else if remediate.Supported {
			rows := remediate.FoundRows(found)
			s.Tables[remediate.UpdatersTable] = snapshot.Table{Source: "updaters", Query: "the package managers and updaters whitehat knows that are on this computer, found by their folders and the registry (Windows) or where their programs are (Linux); none is run", Rows: rows}
			fmt.Fprintf(os.Stderr, "  %-20s %d rows\n", remediate.UpdatersTable, len(rows))
		}
	}
	path := *out
	if path == "" {
		// The time in the name is how whitehat knows which inventory of a host
		// is the newest, and whether a fix was made before or after it.
		path = fmt.Sprintf("%s-%s.json", s.Host, s.CollectedAt.Format("20060102T150405Z"))
		if *env != "" {
			dir := filepath.Join(*env, "inventory")
			if err := safefile.MkdirAll(dir, 0o750); err != nil {
				return err
			}
			path = filepath.Join(dir, path)
		}
	}
	if err := s.Save(path); err != nil {
		return err
	}
	if path != "-" {
		fmt.Fprintf(os.Stderr, "wrote %s (host %s, %d tables, osquery %s)\n", path, s.Host, len(s.Tables), s.Osquery.Version)
	}
	return nil
}

func cmdFeeds(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "update" && args[0] != "status") {
		return fmt.Errorf("usage: whitehat feeds update|status [-data dir] [-sources kev,epss,osv,usn,msrc,ssvc,feodo,drop,drop6,release]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("feeds "+sub, flag.ExitOnError)
	data := fs.String("data", defaultData(), "folder for downloaded threat data (env WHITEHAT_DATA)")
	sources := fs.String("sources", "kev,epss,osv,usn,msrc,ssvc,feodo,drop,drop6,release", "which sources to update; usn is Ubuntu's own security notices, a small file for each release; feodo, drop and drop6 are public lists of known attacker addresses, downloaded whole (nothing about this computer is sent); release is whitehat's own list of published versions, so the overview can say when a newer one exists (nothing is downloaded or installed)")
	osvEco := fs.String("osv-ecosystems", "Debian,Go", "OSV ecosystems to download (Debian, Go)")
	months := fs.Int("msrc-months", 6, "how many months of Microsoft security releases to keep")
	parse(fs, args[1:])
	st := feeds.NewStore(*data)
	if sub == "status" {
		return st.PrintStatus(os.Stdout)
	}
	var want []string
	for _, s := range strings.Split(*sources, ",") {
		if s = strings.TrimSpace(strings.ToLower(s)); s != "" {
			want = append(want, s)
		}
	}
	return st.Update(ctx, feeds.UpdateOptions{
		Sources:       want,
		OSVEcosystems: splitList(*osvEco),
		MSRCMonths:    *months,
		Log:           os.Stderr,
		UserAgent:     "whitehat/" + Version,
	})
}

func cmdAssess(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("assess", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds CHARTER.md and inventory/)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	model := fs.String("model", "", "Ollama model for the plain-English summary (empty: deterministic summary only)")
	host := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	timeout := fs.Duration("model-timeout", 5*time.Minute, "time limit for the model summary")
	now := fs.String("now", "", "assessment time, RFC3339 (testing)")
	withPDF := fs.Bool("pdf", false, "also write the report as a PDF file")
	alert := fs.Bool("popup", false, "on Windows, show a message box if a host shows the signs of a likely compromise")
	briefModel := fs.String("brief", "", "after the assessment, have this local model look into the findings you have not been briefed on yet and put a briefing on the overview (see: whitehat brief)")
	briefSecond := fs.String("brief-second", "", "a second local model for the briefing, asked separately")
	skills := fs.String("skills", "", "folders with remediation skills, comma-separated (default: <env>/skills and the skills folder two levels up)")
	parse(fs, args)

	c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	if *now != "" {
		if at, err = time.Parse(time.RFC3339, *now); err != nil {
			return fmt.Errorf("-now: %w", err)
		}
	}
	if *now == "" {
		takeInK8s(*env, c, at)
	}
	hist, problems, err := snapshot.LoadHistory(filepath.Join(*env, "inventory"), at)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	snaps, previous := snapshot.Newest(hist)
	fd := feeds.NewStore(dataOf(*data, *env)).Load(feeds.LoadOptions{MSRCMonths: c.Rules.MSRCMonths})
	sc, scanProblems := scan.LoadLatest(filepath.Join(*env, "scans"), at)
	for _, p := range scanProblems {
		fmt.Fprintln(os.Stderr, "scan file not used:", p)
	}
	// Each host's inventory carries where its evidence record ended. A copy is
	// kept here and compared with the one before, so that a record cut or
	// rewritten on that host shows on this one (internal/locker).
	witnessed := map[string][]string{}
	if *now == "" {
		for name, s := range snaps {
			if !s.Has(locker.Table) {
				continue
			}
			problems, err := locker.Witness(*env, name, s.Rows(locker.Table), at)
			if err != nil {
				fmt.Fprintf(os.Stderr, "evidence record of %s not compared: %v\n", name, err)
				continue
			}
			witnessed[name] = problems
		}
	}
	// The lists of known attacker addresses; a list that cannot be read is
	// said, and the others are still used.
	bad, berr := badaddr.Load(dataOf(*data, *env))
	if berr != nil {
		fmt.Fprintln(os.Stderr, "lists of known attacker addresses:", berr)
	}
	var rd *router.Reading
	if r, ok := router.Load(*env); ok {
		rd = &r
	}
	use, closed := portUse(ctx, *env, c, at)
	res := assess.Run(assess.Input{Evidence: witnessed, Charter: c, Snapshots: snaps, Previous: previous, History: hist, Alerts: watchAlerts(*env), Scan: sc, SnapshotProblems: problems, Rules: rules.Load(*env), Looks: report.KeptLooks(*env), Feeds: fd, BadAddr: bad, Router: rd, PortUse: use, Closed: closed, Now: at, Ctx: ctx})

	var sum *llm.Summary
	if *model != "" {
		fmt.Fprintf(os.Stderr, "asking %s for the plain-English summary (checked against the evidence)...\n", *model)
		mctx, cancel := context.WithTimeout(ctx, *timeout)
		sum = llm.Summarize(mctx, modelFor(*env, c, *host, *model), res)
		cancel()
	}
	skillDirs := splitList(*skills)
	if len(skillDirs) == 0 {
		skillDirs = []string{filepath.Join(*env, "skills"), filepath.Join(*env, "..", "..", "skills")}
	}
	paths, err := report.Write(*env, res, sum, report.Options{SkillDirs: skillDirs, PDF: *withPDF})
	if err != nil {
		return err
	}
	counts := res.Counts()
	fmt.Fprintf(os.Stderr, "findings: %d critical, %d high, %d medium, %d low, %d info\n",
		counts["critical"], counts["high"], counts["medium"], counts["low"], counts["info"])
	if sum != nil {
		if sum.Accepted {
			fmt.Fprintln(os.Stderr, "model summary: passed the citation check")
		} else {
			fmt.Fprintf(os.Stderr, "model summary: rejected (%s); the report uses the deterministic summary\n", sum.Reason)
		}
	}
	for _, p := range paths {
		fmt.Println(p)
	}
	// What the owner said they expect is not announced again. It never
	// takes a sign from a host that shows two or more (report, expected.go).
	if n := len(report.Expected(*env, res.Findings)); n > 0 {
		fmt.Fprintf(os.Stderr, "of these, %d you said you expect: not counted as open, and listed apart on the overview\n", n)
	}
	likely, _ := report.Compromise(res.Findings)
	_, warning := report.Compromise(report.Unexpected(*env, res.Findings))
	for _, a := range warning {
		fmt.Fprintf(os.Stderr, "warning sign on %s: %s\n", a.Host, strings.Join(a.Signs, "; "))
	}
	for _, a := range likely {
		fmt.Fprintf(os.Stderr, "LIKELY COMPROMISE of %s: %s\n", a.Host, strings.Join(a.Signs, "; "))
	}
	if len(likely) > 0 && *alert {
		popup(len(likely))
	}
	// The briefing: the model looks into what the owner has not been briefed
	// on. It only reads, and a failure here never fails the assessment.
	if *briefModel != "" && *now == "" {
		fmt.Fprintf(os.Stderr, "writing the briefing with %s (reads the collected inventories only; changes nothing)...\n", *briefModel)
		if text, err := briefNow(ctx, *env, modelFor(*env, c, *host, *briefModel), modelFor(*env, c, *host, *briefSecond), brief.Max, 10*time.Minute); err != nil {
			fmt.Fprintln(os.Stderr, "briefing not written:", err)
		} else {
			fmt.Fprintln(os.Stderr, text)
		}
	}
	// Keep the one-page overview in step with the newest assessment.
	if p, err := report.WriteDashboard(*env, at); err != nil {
		fmt.Fprintln(os.Stderr, "overview page not written:", err)
	} else {
		fmt.Println(p)
	}
	// Automatic log trimming. Not done for an assessment at a made-up time.
	if *now == "" {
		tr := trim.Run(trim.Options{Env: *env, Days: c.Rules.LogRetentionDays, Now: at})
		if len(tr.Removed) > 0 || tr.AlertLines > 0 || tr.Held > 0 || tr.Suspended != "" {
			fmt.Fprintln(os.Stderr, tr.Summary(false))
		}
		for _, p := range tr.Problems {
			fmt.Fprintln(os.Stderr, "log trimming:", p)
		}
	}
	return nil
}

// cmdTrim removes old dated files from the environment folder; see
// internal/trim for exactly what it may remove and what an incident holds back.
func cmdTrim(args []string) error {
	fs := flag.NewFlagSet("trim", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder")
	dry := fs.Bool("dry-run", false, "list what would be removed and remove nothing")
	parse(fs, args)
	c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
	if err != nil {
		return err
	}
	tr := trim.Run(trim.Options{Env: *env, Days: c.Rules.LogRetentionDays, Now: time.Now().UTC(), DryRun: *dry})
	for _, p := range tr.Removed {
		fmt.Println(p)
	}
	fmt.Printf("%s (the charter keeps %d days)\n", tr.Summary(*dry), c.Rules.LogRetentionDays)
	for _, inc := range tr.Incidents {
		fmt.Println("  recorded incident:", inc.Local().Format("2006-01-02 15:04"))
	}
	for _, p := range tr.Problems {
		fmt.Fprintln(os.Stderr, "log trimming:", p)
	}
	return nil
}

// cmdDashboard rewrites the one-page overview from the assessments already
// saved, and can open it in the default browser. The page is a plain file: no
// server is started and no port is opened.
func cmdDashboard(args []string) error {
	fs := flag.NewFlagSet("dashboard", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds reports/)")
	open := fs.Bool("open", false, "open the page in the default browser")
	now := fs.String("now", "", "time the page is written for, RFC3339 (default: now)")
	parse(fs, args)
	at := time.Now().UTC()
	if *now != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, *now); err != nil {
			return fmt.Errorf("-now: %w", err)
		}
	}
	p, err := report.WriteDashboard(*env, at)
	if err != nil {
		return err
	}
	fmt.Println(p)
	if !*open {
		return nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	return openInBrowser(abs)
}

// openInBrowser hands a file path or a local address to the default browser.
func openInBrowser(target string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command(filepath.Join(winps.System32(), "rundll32.exe"), "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("/usr/bin/open", target)
	default:
		cmd = exec.Command("xdg-open", target)
		hidden.Apart(cmd)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not open the page; open it yourself: %s (%w)", target, err)
	}
	return nil
}

// cmdIsolate is the break-glass action: it cuts this computer off the network,
// or reconnects it. It runs only when a person starts it, only if the charter
// allows it, and only on the computer it runs on. See internal/isolate.
func cmdIsolate(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("isolate", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds CHARTER.md; the record is kept here)")
	undo := fs.Bool("undo", false, "reconnect: enable the adapters the last isolation disabled")
	dry := fs.Bool("dry-run", false, "say what would be disabled and change nothing")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	parse(fs, args)
	if *pause {
		defer func() {
			if err != nil {
				fmt.Fprintln(os.Stderr, "whitehat:", err)
				err = nil
			}
			fmt.Print("\nPress Enter to close this window.")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}()
	}
	if !*undo {
		c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
		if err != nil {
			return err
		}
		if !c.Rules.IsolationAllowed() {
			return fmt.Errorf("the charter does not allow it. Add the row \"| emergency_isolation | allowed |\" to the Rules table in CHARTER.md, or pull the network cable")
		}
	}
	if !*dry && !collect.Elevated() {
		return needsAdmin("cutting this computer off the network, and reconnecting it, needs administrator rights", fs, map[string]string{"env": wholePath(*env)})
	}
	if !*undo && !*dry && !*yes {
		fmt.Print("This disables the network adapters of THIS computer, including remote access to it.\nType ISOLATE to go ahead: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "ISOLATE" {
			return fmt.Errorf("not confirmed; nothing was changed")
		}
	}
	if !*dry {
		fmt.Fprint(os.Stderr, remediate.FolderWarning(ctx, remediate.Local, *env))
	}
	before := isolate.Load(*env)
	err = isolate.Run(ctx, isolate.Options{Env: *env, Undo: *undo, DryRun: *dry, Now: time.Now().UTC(), Out: os.Stdout})
	if facts := cutFacts(before, isolate.Load(*env)); facts != nil {
		evidence(*env, "isolate", facts, nil)
	}
	return err
}

// cutFacts is what the evidence record says of a network cut or a reconnect a
// person started, or nil when neither happened. A cut the live watch makes by
// itself writes its own line first (cmdWatch).
func cutFacts(before, after isolate.State) map[string]string {
	switch {
	case after.Active && (!before.Active || !before.At.Equal(after.At)):
		return map[string]string{"action": "cut", "host": after.Computer, "by": "a person"}
	case before.Active && !after.Active:
		return map[string]string{"action": "reconnect", "host": before.Computer, "by": "a person"}
	}
	return nil
}

// cmdRemediate checks the fixed catalogue of baseline protections on this
// computer and, when asked and allowed, puts wrong ones right. See
// internal/remediate for what it can and cannot touch.
func cmdRemediate(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("remediate", flag.ExitOnError)
	env := fs.String("env", "", "environment folder; its charter decides what is allowed, and the log is kept there")
	apply := fs.Bool("apply", false, "fix what is wrong (without it, only report)")
	only := fs.String("only", "", "with -apply: fix only these controls, comma-separated")
	undo := fs.String("undo", "", "reverse one fix whitehat made, by control ID")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	auto := fs.Bool("auto", false, "run alone (scheduled task): needs -env and a charter that says auto_actions: safe; touches only the protections marked safe, on this computer")
	user := fs.Bool("user", false, "run only the updaters that live in your own folder (scoop, npm), as you; refuses administrator rights (the task \""+remediate.UserTaskName+"\" runs this)")
	list := fs.Bool("list", false, "print every control with its check and fix commands, and exit")
	pause := fs.Bool("pause", false, "wait for Enter before exiting (used when started from the button page)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data, for the assessment that follows -apply")
	noCheck := fs.Bool("no-recheck", false, "after -apply, do not read this computer again and assess; the findings then stay as they were until the next collection")
	parse(fs, args)
	if *pause {
		defer func() {
			if err != nil {
				fmt.Fprintln(os.Stderr, "whitehat:", err)
				err = nil
			}
			fmt.Print("\nPress Enter to close this window.")
			bufio.NewReader(os.Stdin).ReadString('\n')
		}()
	}
	if *list {
		for _, c := range remediate.Controls {
			fmt.Printf("%s: %s\n  why:   %s\n  from:  %s\n  check: %s\n  fix:   %s\n", c.ID, c.Title, c.Why, c.Ref, c.Check, c.Fix)
			if c.Safe {
				fmt.Println("  alone: yes, when the charter says auto_actions: safe")
			} else if c.Also {
				fmt.Printf("  alone: only when the charter also names it: auto_actions_also | %s\n", c.ID)
			}
			if c.You {
				fmt.Printf("  as:    you only, never with administrator rights: whitehat remediate -user, or the task %q\n", remediate.UserTaskName)
			}
			if c.Undo != "" {
				fmt.Printf("  undo:  %s\n", c.Undo)
			}
			if c.FixPart != "" {
				fmt.Printf("  part:  %s\n", c.FixPart) // when you took back only some of it
			}
			fmt.Println()
		}
		return nil
	}
	// The hourly task's run. Looking after whitehat's own files and updates is
	// its first part, and that works on every system and for every charter.
	hourly := *auto && *apply && !*user && *undo == "" && *env != ""
	if !remediate.Supported && !hourly {
		return fmt.Errorf("the remediation catalogue covers Windows and Linux only so far")
	}
	// An update of whitehat that was cut short comes before everything else, the
	// charter included: the version it left here may not be able to read it.
	if hourly {
		if dir, err := filepath.Abs(*env); err == nil && finishFirst(ctx, dir, time.Now().UTC()) {
			return nil // the rest of this run is the other version's, an hour from now
		}
	}
	// The charter decides. Without an environment folder there is no charter:
	// then only a person at this keyboard, confirming by hand, can apply.
	// The log is read back to undo a change, with administrator rights: its
	// folder is then whitehat's own, which only administrators can change
	// (see admindir).
	mode, target, logDir, local := "", "", admindir.Dir(), ""
	if *env == "" && logDir == "" {
		return fmt.Errorf("Windows does not say where its ProgramData folder is; name an environment folder with -env")
	}
	var also []string
	healsItself := false // the charter lets whitehat put its own published files back
	updates := "off"     // and whether it installs its own newer releases
	unattended := false  // the charter lets whitehat collect this computer by itself
	now := time.Now().UTC()
	if *env != "" {
		c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
		if err != nil {
			return err
		}
		mode, also = c.Rules.AutoActions, c.Rules.AutoAlso
		unattended = c.Rules.CollectsAlone()
		healsItself, updates = c.Rules.SelfRepair == "alone", c.Rules.SelfUpdate
		if target, err = filepath.Abs(*env); err != nil {
			return err
		}
		logDir = target
		local = fix.LocalHost(target, c, now)
	}
	changing := *apply || *undo != ""
	if changing && *env != "" {
		if err := sealGate(target); err != nil {
			return err
		}
	}
	if changing && *env == "" && collect.Elevated() {
		// Without an environment folder the log is whitehat's own: its folder
		// is made, or taken over, so that only administrators can change it,
		// and a log that someone else could have written is not gone by.
		if err := admindir.Ensure(logDir); err != nil {
			return err
		}
		lg := filepath.Join(logDir, remediate.LogName)
		if _, err := os.Lstat(lg); err == nil {
			if err := admindir.Trusted(lg); err != nil {
				return fmt.Errorf("%v. Look at it, and delete it from a window opened as administrator if you want whitehat to start a new one; nothing was changed", err)
			}
		}
	}
	if hourly && elevated() {
		if keepItself(ctx, target, updates, healsItself, now) {
			// An update comes first: the rest of this run is then the new
			// version's, an hour from now.
			return nil
		}
		// The weekly alarm test is about whitehat's own alarms, so it does
		// not wait on what the charter lets whitehat fix here.
		alarmTestDue(ctx, target, now)
		// So does the weekly sample restore: it reads back from the backup
		// and leaves one small file, and changes no setting.
		restoreTestDue(ctx, target, now)
		// A block or a closed port is the owner's standing change. Where the
		// firewall forgot it at a restart it goes back, whatever the charter
		// lets whitehat begin by itself.
		if target != "" {
			putBack(ctx, target, now)
		}
		// Whether whitehat also looks after this computer is another question.
		// A no there is no failure of this run: the task is registered for
		// every charter, so that whitehat can look after itself.
		if why := onlyItself(mode, local); why != "" {
			fmt.Println("whitehat looked after itself only: " + why + ".")
			return nil
		}
	}
	switch {
	case *user && changing && *env == "":
		// The log without an environment folder only administrators may write.
		return fmt.Errorf("-user needs -env <environment folder>: the changes of a run as you are logged in that folder; nothing was done")
	case *user && runtime.GOOS != "windows":
		return fmt.Errorf("-user is for the updaters of your own folder on Windows (scoop, npm)")
	case *user && *undo != "":
		// -user lets a run go without administrator rights only for the
		// updaters of the person's own folder; an undo is none of those.
		return fmt.Errorf("-undo cannot be used with -user, which runs only the updaters of your own folder; nothing was done. Undo from a window opened as administrator, without -user")
	case *user && collect.Elevated():
		return fmt.Errorf("-user runs the updaters of your own folder as you, never with administrator rights, and this was started with them; nothing was done. Start it from an ordinary window, not one opened as administrator (the task %q does)", remediate.UserTaskName)
	case *auto && mode != "safe":
		return fmt.Errorf("acting alone is off: the charter must say auto_actions: safe (it says %q)", mode)
	case *auto && local == "":
		return fmt.Errorf("acting alone is only for a host of the charter, and this computer is not one of its hosts")
	case *auto && *undo != "":
		return fmt.Errorf("-undo is for a person; run it without -auto")
	// Taking a change back is the owner's to do under every setting: "only
	// report" stops whitehat from changing things, not a person from
	// putting this computer back as it was.
	case *apply && mode == "none":
		return fmt.Errorf("the charter says auto_actions: none, so whitehat only reports. To let it fix things when you ask: open whitehat's Settings, \"What whitehat does alone\", choose \"Fix what I press Fix this on\" and press Save. Or run: whitehat alone -rules auto_actions=approve")
	case changing && !collect.Elevated() && !*user:
		return needsAdmin("changing settings needs administrator rights (the updaters of your own folder, scoop and npm, run without them: -user)", fs, map[string]string{"env": wholePath(*env), "data": wholePath(dataOf(*data, *env))})
	case changing && !*yes && !*auto:
		fmt.Print("This changes security settings on THIS computer (see: whitehat remediate -list).\nType APPLY to go ahead: ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != "APPLY" {
			return fmt.Errorf("not confirmed; nothing was changed")
		}
	}
	opt := remediate.Options{Target: target, Only: splitList(*only), LogDir: logDir, Mode: "asked", Now: now, Where: local, User: *user}
	if *auto {
		// Where is set so that the overview can tell which host a change was
		// made on; it is always the computer this runs on.
		opt.Mode, opt.Alone, opt.Where, opt.Leave, opt.Also = remediate.ModeAlone, true, local, fix.Leave(target, local), also
	}
	if *undo != "" {
		if err := remediate.Undo(ctx, remediate.Local, *undo, opt); err != nil {
			return err
		}
		fmt.Printf("undone: %s (logged in %s)\n", *undo, remediate.LogPath(logDir))
		return nil
	}
	var results []remediate.Result
	if *apply {
		if !*auto {
			fmt.Fprint(os.Stderr, remediate.FolderWarning(ctx, remediate.Local, target))
		}
		results = remediate.Apply(ctx, remediate.Local, opt)
		// The note of the last run is the hourly task's; a run as you does not
		// replace it (its changes are in the log all the same).
		if *auto && !*user {
			if err := remediate.SaveRun(logDir, local, now, results); err != nil {
				fmt.Fprintln(os.Stderr, "whitehat: could not note this run:", err)
			}
		}
	} else if *auto {
		// Looking only: the same narrow list a run alone would go through.
		for _, r := range remediate.Check(ctx, remediate.Local, target) {
			if r.MayAlone(also) && r.You == *user {
				results = append(results, r)
			}
		}
	} else {
		for _, r := range remediate.Check(ctx, remediate.Local, target) {
			if !*user || r.You {
				results = append(results, r)
			}
		}
	}
	n := map[string]int{}
	// What the charter lets whitehat fix by itself beyond the protections
	// (finding_fixes: alone): the fixes of open findings that change this
	// computer. Those that run as you, or on another host, are the round's.
	if *auto && *apply && !*user && target != "" {
		if d := fixFindings(ctx, target, "admin", now); d.Fixed+d.Failed > 0 {
			n["fixed"] += d.Fixed
			n["failed"] += d.Failed
			fmt.Printf("Fixes of findings, applied alone: %d fixed, %d did not take.\n", d.Fixed, d.Failed)
		}
		if f, x := closeUnused(ctx, target, now); f+x > 0 {
			n["fixed"] += f
			n["failed"] += x
			fmt.Printf("Ports nobody used, closed alone: %d closed, %d did not take.\n", f, x)
		}
	}
	for _, r := range results {
		n[r.State]++
		line := fmt.Sprintf("[%-6s] %s: %s", r.State, r.ID, r.Title)
		if r.Detail != "" {
			line += " (" + r.Detail + ")"
		}
		fmt.Println(line)
	}
	fmt.Printf("\n%d ok, %d wrong, %d fixed, %d failed, %d not applicable, %d could not be checked.\n", n["ok"], n["bad"], n["fixed"], n["failed"], n["skip"], n["error"])
	if n["left"] > 0 {
		fmt.Printf("%d left as it is, as you decided.\n", n["left"])
	}
	if n["stuck"] > 0 {
		fmt.Printf("%d stuck: the updater could install nothing, so it needs you.\n", n["stuck"])
	}
	if n[remediate.Held] > 0 {
		fmt.Printf("%d left alone on purpose, as each says: nothing for you to do.\n", n[remediate.Held])
	}
	switch {
	case *apply:
		fmt.Printf("Changes are logged in %s.\n", remediate.LogPath(logDir))
		// The findings were written from the last collection, so they would go
		// on naming what was just put right. When a person asked for this,
		// whitehat reads the computer again and assesses. A run alone does so
		// only after it changed something, and only where the charter already
		// lets whitehat collect this computer by itself.
		// A run as you does not: reading this computer needs administrator
		// rights it does not have.
		// It also does so when a fix made here earlier, by anyone, still waits
		// for an inventory to confirm it: a fix counts when the computer was
		// read again, not when the fix said it worked.
		if target != "" && local != "" && !*noCheck && !*user && (!*auto || (unattended && (n["fixed"] > 0 || confirmDue(target, local, now)))) {
			recheckAfter(ctx, target, dataOf(*data, target), nil)
		} else if *auto && unattended && target != "" && local != "" && !*noCheck && !*user && upgradeDue(target, local, now) {
			// After an upgrade the computer is read again with the new
			// version's checks, and not first at the next daily collection.
			if err := recheckNow(ctx, target, dataOf(*data, target), "by itself: this whitehat is newer than the one that read this computer last", "", nil); err != nil {
				fmt.Fprintln(os.Stderr, "whitehat could not read this computer again after the upgrade:", err)
			}
		}
	case n["bad"] > 0:
		fmt.Println("Nothing was changed. To fix what is wrong: whitehat remediate -apply  (from a window opened as administrator)")
	default:
		fmt.Println("Nothing was changed.")
	}
	// A person's run in which a change did not take ends as one that did
	// not work. The hourly run does not: its task would read as broken.
	if *apply && !*auto && n["failed"] > 0 {
		return errFound
	}
	return nil
}

// onlyItself says why an hourly run does nothing for the computer it is on
// beyond whitehat's own files and updates, or "" when it does more. mode is
// the charter's auto_actions, local the host this computer is.
func onlyItself(mode, local string) string {
	switch {
	case !remediate.Supported:
		return "the protections it can put right by itself are those of Windows and Linux so far"
	case mode != "safe":
		return fmt.Sprintf("your charter says auto_actions: %s, and it acts on this computer by itself only when that row says safe", mode)
	case local == "":
		return "this computer is not one of the hosts of your charter"
	}
	return ""
}

// cmdWatch is the live mode: it re-checks this computer on a timer and reacts
// to signs of an attack. See internal/watch for the rule and its limits.
func cmdWatch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds CHARTER.md; the heartbeat and the alerts are kept here)")
	host := fs.String("host", "", "this computer's name in the charter (default: its own name, lowercased)")
	interval := fs.Duration("interval", time.Minute, "time between checks (at least 15s)")
	once := fs.Bool("once", false, "check once and exit")
	dry := fs.Bool("dry-run", false, "never cut the network or show a message box; say what would have been done")
	pop := fs.Bool("popup", false, "show a Windows message box when two or more signs are seen, or a decoy is tripped")
	status := fs.Bool("status", false, "say whether a watch is running here and list its recent alerts, then exit")
	list := fs.Bool("list", false, "print the queries each check runs, and exit")
	osq := fs.String("osquery", "", "path to osqueryi, or osqueryd (default: next to this program, then standard install paths)")
	unsafe := fs.Bool("allow-unsafe-osquery", false, "run even if a non-administrator could replace the osquery binary (testing only)")
	parse(fs, args)

	if *list {
		for _, q := range collect.LivePack(runtimeOS()) {
			fmt.Printf("%s: %s\n  %s\n\n", q.Name, q.Why, q.SQL)
		}
		return nil
	}
	if *status {
		watch.PrintStatus(os.Stdout, *env, time.Now().UTC())
		return nil
	}
	charterPath := filepath.Join(*env, "CHARTER.md")
	c, err := charter.Load(charterPath)
	if err != nil {
		return err
	}
	name := strings.ToLower(*host)
	if name == "" {
		name = hostname.Own()
	}
	var known []string
	found := false
	for _, h := range c.Hosts {
		known = append(known, h.Name)
		found = found || h.Name == name
	}
	if !found {
		return fmt.Errorf("%q is not a host in the charter (%s); pass -host with this computer's name there", name, strings.Join(known, ", "))
	}
	queries := collect.LivePack(runtimeOS())
	if len(queries) == 0 {
		return fmt.Errorf("the live watch has no queries for %s", runtimeOS())
	}
	if *osq == "" {
		// Also look where the install script puts osquery.
		if p, _, err := collect.Probe(ctx); err == nil {
			*osq = p
		}
	}
	elevated := collect.Elevated()
	fmt.Printf("whitehat watch: %s, every %s, %d read-only queries per check. Charter emergency_isolation: %s. Stop with Ctrl+C.\n", name, *interval, len(queries), c.Rules.EmergencyIsolation)
	if !elevated {
		fmt.Println("Not running as administrator: the Security log is not read, and the network cannot be cut automatically.")
	}
	if c.Rules.EmergencyIsolation == "auto" && !*dry {
		fmt.Println("AUTO: two or more different signs within 30 minutes will cut this computer off the network. Undo: whitehat isolate -undo")
	}
	opt := watch.Options{
		Env: *env, Host: name, Version: Version, Interval: *interval, Once: *once, DryRun: *dry, Elevated: elevated,
		Out: os.Stdout, Now: func() time.Time { return time.Now().UTC() },
		Collect: func(ctx context.Context) (*snapshot.Snapshot, error) {
			return collect.Run(ctx, collect.Options{OsqueryPath: *osq, Host: name, Timeout: 45 * time.Second, MinOsquery: c.Rules.MinOsquery,
				AllowUnsafe: *unsafe, Version: Version, Queries: queries})
		},
		Rules: func() (charter.Rules, error) {
			c, err := charter.Load(charterPath)
			if err != nil {
				return charter.Rules{}, err
			}
			return c.Rules, nil
		},
		Isolate: func(ctx context.Context) error {
			evidence(*env, "isolate", map[string]string{"host": name, "by": "the live watch"}, nil)
			return isolate.Run(ctx, isolate.Options{Env: *env, Now: time.Now().UTC(), Out: os.Stdout})
		},
	}
	// What was seen is written into the evidence record before anybody is
	// told, so the message can carry the anchor of the record as it then ends.
	anchor := ""
	opt.Record = func(a watch.Alert) {
		anchor = evidence(*env, "watch", watchEvidence(a), nil)
	}
	opt.Away = func(cut bool) {
		kind := notify.Attack
		if cut {
			kind = notify.Cut
		}
		tellAwayAnchored(ctx, *env, kind, 0, anchor)
	}
	watchAlarmTest(&opt, elevated)
	watchBadAddresses(&opt, *env, defaultData(), elevated)
	watchPortUse(&opt, name, elevated)
	if *pop {
		opt.Notify = func(isolated bool) {
			if isolated {
				messageBox("whitehat: network cut", "whitehat saw two or more signs of an attack on this computer and cut it off the network. Programs already running are still running. Read watch-alerts.jsonl in the environment folder. To reconnect when it is safe, run: whitehat isolate -undo   (it asks for administrator rights itself)")
			} else {
				messageBox("whitehat: signs of an attack", "whitehat saw signs of an attack on this computer in the last 30 minutes: two or more different signs, or a decoy that was tripped. It did NOT cut the network. If you cannot explain them, disconnect this computer now. Details: whitehat watch -status")
			}
		}
	}
	return watch.Run(ctx, opt)
}

// popup shows a Windows message box with fixed wording; only a count is
// placed in it. It is used by the scheduled assessment, where nobody is
// looking at a terminal.
func popup(hosts int) {
	messageBox("whitehat: likely compromise", fmt.Sprintf("whitehat found the signs of an intrusion on %s. Run: whitehat ui   and read the warning. If you cannot explain the signs, take that computer off the network.", wording.Count(hosts, "computer", "computers")))
}

// messageBox shows a Windows message box and does not wait for it. Callers
// pass fixed wording only: the text is placed in a PowerShell command, so
// nothing read from a host may go into it.
func messageBox(title, text string) {
	if runtime.GOOS != "windows" || strings.ContainsAny(title+text, "'\r\n") {
		return
	}
	if unseen() {
		boxForAll(title, text)
		return
	}
	// The live watch shows these with administrator rights: Windows' own
	// PowerShell, from the folder Windows names (see winps).
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
		winps.Prefix+"Add-Type -AssemblyName PresentationFramework; [void][System.Windows.MessageBox]::Show('"+text+"','"+title+"','OK','Warning')")
	cmd.Env = winps.Env(os.Environ())
	cmd.Start()
}

// cmdDoctor checks whitehat's own setup and prints what a person can do about
// each problem. It changes nothing.
func cmdDoctor(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds CHARTER.md, inventory/ and reports/)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	parse(fs, args)
	if doctor.Print(os.Stdout, doctor.Run(ctx, doctor.Options{Env: *env, Data: dataOf(*data, *env), Version: Version, Now: time.Now().UTC()})) {
		return errFound
	}
	return nil
}

// errFound is what a command that only looks returns when it did its work
// and what it found is not well ("whitehat doctor" with a failed check,
// "whitehat tasks" with a task that does not do its work). It has said so in
// its own words already, so nothing more is printed; the program ends with
// foundCode, which a script can tell from 1 (the command could not run).
var errFound = errors.New("something was found that is not well")

const foundCode = 3

// untilInterrupted ends with Ctrl+C, except one meant for what a page asked
// root's rights for in the same terminal (isolate.Asking). On Linux and macOS
// it also ends when the system stops whitehat, as it does when the computer is
// switched off: a round then still takes its mark away (agent.Lock).
func untilInterrupted() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	if thisOS != "windows" {
		signal.Notify(ch, syscall.SIGTERM)
	}
	go func() {
		for sig := range ch {
			if sig != os.Interrupt || !isolate.Asking() {
				cancel()
			}
		}
	}()
	return ctx
}

// cmdUI serves the overview with buttons to this computer only, until it is
// stopped. See internal/ui for the limits.
func cmdUI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	env := fs.String("env", "", "environment folder (without it: this folder if it holds a CHARTER.md, else the folder in WHITEHAT_ENV, else \"whitehat\" in your home folder, made on first use)")
	data := fs.String("data", defaultData(), "folder with downloaded threat data (env WHITEHAT_DATA)")
	port := fs.Int("port", 0, "port on 127.0.0.1 (0: any free port)")
	noOpen := fs.Bool("no-open", false, "do not open the browser; print the address only")
	model := fs.String("model", envOr("WHITEHAT_MODEL", ""), "the model that helps the search box pick buttons, investigates findings and drafts fixes, with any backups after it (empty: none of that)")
	second := fs.String("second", "", "a second Ollama model: Investigate then asks both, separately, and says whether they agree")
	ollama := fs.String("ollama", envOr("OLLAMA_HOST_URL", "http://127.0.0.1:11434"), whereHelp)
	taking := fs.Bool("take-over", false, "used by whitehat itself: a page whose program was updated starts the new one with this")
	parse(fs, args)
	var secret string
	var goAhead func() error
	if *taking {
		useOwnWindow()
		var err error
		if secret, goAhead, err = takeOver(os.Stdin); err != nil {
			return err
		}
		if b, err := hex.DecodeString(secret); err != nil || len(b) != 16 {
			return errors.New("what the page before this one handed over is not its secret")
		}
	}
	// Somebody who names no folder gets one: their own, made and filled in
	// for this computer the first time. A folder that was named is never made
	// here, because a mistyped path would then become a second environment.
	named := *env != ""
	if !named {
		*env = "."
		if own := chosenEnv(); blankCharter(".") && own != "" {
			// Set by the person, so as good as named: never made here.
			*env, named = own, true
		} else if blankCharter(".") {
			home, err := homeEnv()
			if err != nil {
				return err
			}
			*env = home
		}
	}
	envAbs, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	if blankCharter(envAbs) {
		if named {
			return fmt.Errorf("there is no charter in %s. To start an environment there: whitehat init -env %s", wording.Arg(envAbs), wording.Arg(envAbs))
		}
		host, err := writeStarter(envAbs)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "whitehat ui: this is the first start, so your environment folder was made: %s\n", envAbs)
		if host != "" {
			fmt.Fprintf(os.Stderr, "  Its CHARTER.md lists this computer as %q. Next, as administrator: whitehat collect -host %s -env %s\n", host, host, wording.Arg(envAbs))
		}
	}
	dataAbs, err := filepath.Abs(*data)
	if err != nil {
		return err
	}
	exe, err := selfExe()
	if err != nil {
		return err
	}
	if !*taking && !*noOpen {
		if addr := pageToShow(envAbs, *port); addr != "" {
			fmt.Fprintf(os.Stderr, "whitehat ui: the page for %s is open already, so your browser shows it again.\n  %s\nTo start it anew, for example with another model, press \"Stop this page\" on it first.\n", envAbs, addr)
			return showPage(addr)
		}
	}
	if !*taking {
		tok := make([]byte, 16)
		if _, err := rand.Read(tok); err != nil {
			return err
		}
		secret = hex.EncodeToString(tok)
	} else if err := goAhead(); err != nil {
		return err
	}
	// The page is addressed as "localhost": a passkey is bound to a name,
	// and browsers accept that one and no IP address. Some browsers try
	// localhost over IPv6 first, so that side listens too when it can.
	ln, ln6, left, err := listenSteady(envAbs, *port)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	tcp := ln.Addr().(*net.TCPAddr)
	s := &ui.Server{Env: envAbs, Data: dataAbs, Exe: exe, Token: secret, Host: fmt.Sprintf("localhost:%d", tcp.Port), Left: left, Stop: stop}
	s.PoolBundle = func(id *pool.Identity) (*pool.Bundle, []pool.Kept, error) {
		c, err := charter.Load(filepath.Join(envAbs, "CHARTER.md"))
		if err != nil {
			return nil, nil, err
		}
		return poolBundle(envAbs, c, id, time.Now().UTC())
	}
	if *model != "" {
		// The charter is read at each request, so that naming or removing a
		// service in cloud_models counts at once.
		opt := func() llm.Options { return modelIn(envAbs, *ollama, *model) }
		s.Model, s.ModelWhere = *model, llm.Where(*ollama)
		s.Suggest = func(ctx context.Context, request string, choices []llm.Choice) ([]string, error) {
			return llm.Pick(ctx, opt(), request, choices, 4)
		}
		s.Draft = func(ctx context.Context, key, local string) (*fix.Proposal, *fix.Plan, error) {
			o := opt()
			pick := func(ctx context.Context, request string, choices []llm.Choice) ([]string, error) {
				return llm.Pick(ctx, o, request, choices, 1)
			}
			return fix.Suggest(ctx, s.Env, key, local, *model, pick, time.Now().UTC())
		}
		s.Investigate = func(ctx context.Context, key, local string) (string, *fix.Proposal, *fix.Plan, error) {
			return investigateOne(ctx, s.Env, key, local, opt(), modelIn(envAbs, *ollama, *second))
		}
		s.Second, s.Ollama = *second, *ollama
	}
	s.TakeIn = func() {
		if c, err := charter.Load(filepath.Join(envAbs, "CHARTER.md")); err == nil {
			takeInK8s(envAbs, c, time.Now().UTC())
		}
	}
	// The page looks at whitehat's own scheduled tasks too: on a computer
	// whose tasks all fail, the round that would say so does not run.
	s.Self = func(ctx context.Context) []string {
		tasks, problems, err := selfTasks(ctx)
		if err != nil {
			return nil
		}
		now := time.Now().UTC()
		return append(health.Local(envAbs, Version, problems, now), health.Silent(envAbs, tasks, now)...)
	}
	// Settings has the switch for whitehat's own updates, and says when
	// nothing here would act on it.
	s.Upkeep = func(ctx context.Context) (string, bool, error) {
		tasks, err := listTasks(ctx)
		_, hourly := ownTask(tasks, health.AloneTask)
		return notHere(), hourly, err
	}
	// Settings says which updaters this computer has, and makes the task
	// that runs the person's own ones as them when one of those is ticked.
	if remediate.Supported {
		s.Updaters = func(ctx context.Context) ([]remediate.Found, error) { return remediate.Find(ctx, remediate.Local) }
	}
	if runtime.GOOS == "windows" {
		s.UserTask = func(ctx context.Context, register bool) (string, bool, error) {
			if register {
				if err := remediate.RegisterUserTask(ctx, health.Want(exe), envAbs); err != nil {
					return "", false, err
				}
			}
			return userTaskState(ctx, envAbs)
		}
	}
	// What the page does by itself ends once an update handed it to the new
	// program, which does the same: on Linux and macOS this one stays as long
	// as that one runs (see renew.go).
	here, handOver := context.WithCancel(ctx)
	defer handOver()
	go s.SelfWatch(here)
	go s.AutoFeeds(here)
	go s.AutoAssess(here)
	go s.AutoPool(here)
	addr := "http://" + s.Host + "/?t=" + s.Token
	fmt.Fprintf(os.Stderr, "whitehat ui: serving %s to this computer only.\n  %s\nPress Ctrl+C, or \"Stop this page\", to end it.\n", envAbs, addr)
	if left != 0 {
		fmt.Fprintf(os.Stderr, "The page has a new address: another program has the one it used before, localhost:%d. Do not type your passphrase there.\n", left)
	}
	// An update replaces the program of a page that is open: the new one then
	// takes the page over (see renew.go).
	both := func(ln, ln6 net.Listener) []net.Listener {
		if ln6 == nil {
			return []net.Listener{ln}
		}
		return []net.Listener{ln, ln6}
	}
	again := func() ([]net.Listener, error) {
		ln, ln6, err := listenLocal(tcp.Port)
		if err != nil {
			return nil, err
		}
		return both(ln, ln6), nil
	}
	server := func() *http.Server {
		// A request is read within half a minute and an idle connection is
		// closed after two: a program that opens connections and sends nothing
		// cannot hold them for ever. No limit on the answer: a fix can take long.
		return &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	}
	// The page says where it is, and an old one ends when whitehat is opened
	// again (see openpage.go), unless the new program has just taken it over.
	ended := make(chan bool, 2) // false: the new program has the page
	p := page{again, server, s.Idle, successorArgs("ui", args, "-port", fmt.Sprint(tcp.Port), "-no-open"), secret, func() {
		handOver()
		ended <- false
	}}
	end := func() bool {
		// An open tab asks now and then how things stand; that is over soon.
		for tries := 0; !s.Unasked(); tries++ {
			if tries == 10 {
				return false
			}
			time.Sleep(100 * time.Millisecond)
		}
		stop()
		return <-ended
	}
	said := make(chan struct{})
	go func() {
		defer close(said)
		sayWhere(here, envAbs, addr, end)
	}()
	defer func() {
		stop()
		select {
		case <-said:
		case <-time.After(time.Second):
		}
	}()
	if !*noOpen {
		if err := showPage(addr); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	_, err = p.serve(ctx, both(ln, ln6))
	ended <- true
	return err
}

// listenLocal opens the page's port on both loopback addresses. The address
// the browser is sent to carries the session's token, and "localhost" may
// reach either side. So when another program already holds the IPv6 side of
// the port, the page does not start there: that program would be handed the
// token. A computer without IPv6 gets the IPv4 side alone.
func listenLocal(port int) (net.Listener, net.Listener, error) {
	for try := 0; ; try++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if port != 0 && addrInUse(err) {
			return nil, nil, portTaken(port)
		}
		if err != nil {
			return nil, nil, err
		}
		got := ln.Addr().(*net.TCPAddr).Port
		ln6, err := net.Listen("tcp", fmt.Sprintf("[::1]:%d", got))
		if err == nil {
			return ln, ln6, nil
		}
		if !addrInUse(err) {
			return ln, nil, nil
		}
		ln.Close()
		if port != 0 || try >= 4 {
			return nil, nil, portTaken(got)
		}
	}
}

func portTaken(port int) error {
	return fmt.Errorf("another program on this computer already uses port %d. If that is another page of whitehat, press \"Stop this page\" on it, or close its window, and open whitehat again. To use another port: whitehat ui -port <number>", port)
}

// addrInUse reports whether a listen failed because another program holds
// the address. Windows has its own numbers for that.
func addrInUse(err error) bool {
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	var e syscall.Errno
	return runtime.GOOS == "windows" && errors.As(err, &e) && (e == 10048 || e == 10013)
}

// cmdReport writes a digest over the assessments already saved in an
// environment. It collects and assesses nothing itself.
func cmdReport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds reports/)")
	period := fs.String("period", "weekly", "daily, weekly or monthly")
	withPDF := fs.Bool("pdf", false, "also write the digest as a PDF file")
	now := fs.String("now", "", "end of the period, RFC3339 (default: now)")
	first := fs.Bool("assess", false, "make a new assessment first, so that the digest is of today")
	parse(fs, args)
	if *first {
		if err := cmdAssess(ctx, []string{"-env", *env}); err != nil {
			return err
		}
	}
	at := time.Now().UTC()
	if *now != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, *now); err != nil {
			return fmt.Errorf("-now: %w", err)
		}
	}
	paths, err := report.WriteDigest(*env, strings.ToLower(*period), at, *withPDF)
	for _, p := range paths {
		fmt.Println(p)
	}
	return err
}

// cmdScan runs the outside-view network scan. The targets are worked out from
// the charter and the newest snapshots; none can be given on the command line.
func cmdScan(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds CHARTER.md and inventory/)")
	nmap := fs.String("nmap", "", "path to nmap (default: its standard install folder)")
	host := fs.String("host", "", "scan only this charter host")
	dry := fs.Bool("dry-run", false, "print what would be scanned and exit")
	unsafe := fs.Bool("allow-unsafe-nmap", false, "run even if a non-administrator could replace the nmap binary (testing only)")
	askSSH := fs.Bool("ssh", false, "also ask each SSH server found on port 22 which sign-in methods it offers (no password or key is sent; the server logs one refused sign-in for "+scan.ProbeUser+")")
	parse(fs, args)
	c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	snaps, _, err := snapshot.LoadLatest(filepath.Join(*env, "inventory"), now)
	if err != nil {
		return err
	}
	targets, skipped := scan.Plan(c, snaps, scan.LocalNets(), *host)
	fmt.Fprintf(os.Stderr, "whitehat scan: TCP connect scan with fixed arguments: nmap %s <address>\n", strings.Join(scan.Args(), " "))
	for _, t := range targets {
		fmt.Fprintf(os.Stderr, "  will scan %s at %s (%s)\n", feeds.Clean(t.Host), t.Address, t.Scope)
	}
	for _, s := range skipped {
		fmt.Fprintf(os.Stderr, "  left out: %s\n", feeds.Clean(s))
	}
	if *askSSH {
		fmt.Fprintf(os.Stderr, "whitehat scan -ssh: where port 22 answers, one question with fixed arguments: ssh %s <address>\n", strings.Join(scan.SSHArgs(), " "))
	}
	if *dry {
		return nil
	}
	if len(targets) == 0 {
		return fmt.Errorf("nothing to scan")
	}
	sc, err := scan.Run(ctx, targets, skipped, scan.Options{NmapPath: *nmap, AllowUnsafe: *unsafe, Stderr: os.Stderr})
	if err != nil {
		return err
	}
	if *askSSH {
		// The answers go into the same scan file; a question that could not be
		// asked is recorded there too and does not fail the scan.
		scan.AskSSH(ctx, sc, os.Stderr)
	}
	dir := filepath.Join(*env, "scans")
	if err := safefile.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	path := filepath.Join(dir, "scan-"+sc.StartedAt.Format("20060102T150405Z")+".json")
	if err := sc.Save(path); err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}

// cmdChanges prints the history of an environment: for each host, what
// differs between each snapshot and the one before it.
func cmdChanges(args []string) error {
	fs := flag.NewFlagSet("changes", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds inventory/)")
	host := fs.String("host", "", "show only this host")
	last := fs.Int("last", 0, "show only the newest N comparisons per host (0: all)")
	parse(fs, args)
	hist, problems, err := snapshot.LoadHistory(filepath.Join(*env, "inventory"), time.Now().UTC())
	if err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "not used:", p)
	}
	hosts := make([]string, 0, len(hist))
	for h := range hist {
		if *host == "" || strings.EqualFold(h, *host) {
			hosts = append(hosts, h)
		}
	}
	sort.Strings(hosts)
	if len(hosts) == 0 {
		if *host != "" {
			fmt.Printf("No snapshot of %q is kept in %s.\n", feeds.Clean(*host), filepath.Join(*env, "inventory"))
		} else {
			fmt.Printf("No snapshot is kept in %s yet. Changes show from a host's second collection on.\n", filepath.Join(*env, "inventory"))
		}
		return nil
	}
	const stamp = "2006-01-02 15:04 UTC"
	for _, h := range hosts {
		list := hist[h]
		// Host names and row values come from snapshot files, which are
		// untrusted: control characters are removed before printing.
		fmt.Printf("%s: %d snapshots, first %s\n", feeds.Clean(h), len(list), list[0].CollectedAt.Format(stamp))
		if len(list) < 2 {
			fmt.Println("  one snapshot so far: nothing to compare it with yet")
		}
		start := 1
		if *last > 0 && len(list)-*last > start {
			start = len(list) - *last
		}
		for i := start; i < len(list); i++ {
			prev, other := previousOf(list, i)
			changes, notCompared := drift.Compare(prev, list[i])
			fmt.Printf("  %s -> %s: %d changes\n", prev.CollectedAt.Format(stamp), list[i].CollectedAt.Format(stamp), len(changes))
			if other {
				fmt.Println("    (no earlier snapshot was taken with the same rights; some of these only show what one of the two could not read)")
			}
			for _, c := range changes {
				fmt.Printf("    %s\n", feeds.Clean(c.Line()))
			}
			if len(notCompared) > 0 {
				fmt.Printf("    not compared (missing in one snapshot): %s\n", feeds.Clean(strings.Join(notCompared, ", ")))
			}
		}
	}
	return nil
}

// cmdDecoy plants, checks and removes decoys on this computer; see
// internal/decoy. Every change is started by a person; the two that change
// Windows itself (account, audit) need administrator rights and a typed word.
func cmdDecoy(ctx context.Context, args []string) error {
	const usage = "usage: whitehat decoy plant -dir <folder> | account -name <name> | audit | status | review [-sha <sha256>] | remove"
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("decoy "+args[0], flag.ExitOnError)
	dir := fs.String("dir", "", "plant: the folder to put the decoy files in (for example your Documents folder)")
	name := fs.String("name", "", "account: the decoy account's name, one of: "+strings.Join(decoy.AccountNames, ", "))
	yes := fs.Bool("yes", false, "account, audit: do not ask to type DECOY (a list that may not be whitehat's own is still shown, and TRUST still asked for)")
	sha := fs.String("sha", "", "review: keep the list without asking, but only while it is exactly the one with this SHA-256, which a person was shown (whitehat's page on another computer of yours sends it)")
	parse(fs, args[1:])
	list := decoy.ListPath()
	in := bufio.NewReader(os.Stdin)
	// listed is the gate before every command that writes the list:
	// administrator rights, because the list is kept where only
	// administrators can change it (see trustDecoyList), and a list someone
	// else could have written is shown to the person first.
	listed := func() error {
		if !collect.Elevated() {
			return needsAdmin("decoy "+args[0]+" needs administrator rights (the list of decoys is kept where only administrators can change it, so that a program running as you cannot add a file to it for \"decoy remove\" to delete, or take a decoy off it); nothing was changed", fs, map[string]string{"dir": wholePath(*dir)})
		}
		return trustDecoyList(list, in)
	}
	// changing is the gate before "account" and "audit": Windows only, an
	// elevated prompt, and the word typed by a person.
	changing := func(what string) error {
		if !decoy.Supported {
			return fmt.Errorf("decoy %s is built for Windows only. On this computer whitehat sees a decoy file that was changed or deleted (whitehat decoy plant), and nothing else", args[0])
		}
		if err := listed(); err != nil {
			return err
		}
		if !*yes {
			fmt.Print(what + "\nType DECOY to go ahead: ")
			line, _ := in.ReadString('\n')
			if strings.TrimSpace(line) != "DECOY" {
				return fmt.Errorf("not confirmed; nothing was changed")
			}
		}
		return nil
	}
	switch args[0] {
	case "plant":
		if *dir == "" {
			return fmt.Errorf("plant needs -dir <folder>, for example -dir \"%s\"", filepath.Join(os.Getenv("USERPROFILE"), "Documents"))
		}
		if err := listed(); err != nil {
			return err
		}
		added, skipped, err := decoy.Plant(list, *dir, time.Now())
		for _, r := range added {
			fmt.Println("planted:", r.Path)
		}
		for _, s := range skipped {
			fmt.Println("skipped:", s)
		}
		if err != nil {
			return err
		}
		if len(added) > 0 {
			fmt.Printf("\nRecorded in %s. Leave these files alone: every collection and the live watch now check that they are unchanged.\nThey hold random filler, no real passwords. A changed or deleted decoy is reported.\nSomeone who only reads one is seen only on Windows, and only after you run: whitehat decoy audit\n", list)
		}
		return nil
	case "account":
		if *name == "" {
			return fmt.Errorf("account needs -name <name>, one of: %s", strings.Join(decoy.AccountNames, ", "))
		}
		if err := changing("This creates a local account named " + *name + " on THIS computer: disabled, in no group, with a random password that is kept nowhere.\nNobody can sign in with it. A sign-in attempt on it is reported. Undo: whitehat decoy remove"); err != nil {
			return err
		}
		if err := decoy.NewAccount(ctx, list, *name, time.Now(), nil); err != nil {
			return err
		}
		fmt.Printf("created: account %s (disabled, in no group)\n\nRecorded in %s. Decoy files you plant from now on name this account with a made-up password.\nEvery collection and the live watch now read the Security log for sign-in attempts on it; that needs administrator rights.\n", *name, list)
		return nil
	case "audit":
		if err := changing("This changes THIS computer so that Windows logs who reads the decoy files:\n  - it switches on success auditing for \"File System\" (Object Access), if it is off, and notes how it was;\n  - it puts an audit entry (Everyone, read, success) on each recorded decoy file.\nNo other file is audited. Undo: whitehat decoy remove"); err != nil {
			return err
		}
		audited, failed, err := decoy.Audit(ctx, list, time.Now(), nil)
		for _, p := range audited {
			fmt.Println("audited:", p)
		}
		for _, p := range failed {
			fmt.Println("NOT audited:", p)
		}
		if err != nil {
			return err
		}
		if len(failed) > 0 {
			return fmt.Errorf("%s could not be audited; reads there are not seen", wording.Count(len(failed), "decoy file", "decoy files"))
		}
		fmt.Println("\nReads of these files are now written to the Security log, and every collection and the live watch look for them there.\nMicrosoft Defender, Malwarebytes and Windows' search indexer read files too; their reads are noted and are not an alarm.")
		return nil
	case "review":
		// Only the look-over: what "listed" does before every command that
		// writes the list, and nothing else. With -sha the person looked it
		// over elsewhere, and the list is kept only while it is still that.
		if *sha != "" {
			if !regexp.MustCompile(`^[0-9a-fA-F]{64}$`).MatchString(*sha) {
				return fmt.Errorf("-sha takes the SHA-256 of the list as it was shown: 64 characters, 0-9 and a-f. Nothing was changed")
			}
			if !collect.Elevated() {
				return fmt.Errorf("decoy review needs administrator rights: the list of decoys is kept where only administrators can change it. Nothing was changed")
			}
			if err := keepDecoyList(list, *sha); err != nil {
				return err
			}
			fmt.Println("The decoy list is whitehat's own now, and only administrators can change it.")
			return nil
		}
		if err := listed(); err != nil {
			return err
		}
		fmt.Println("The decoy list is whitehat's own and only administrators can change it; nothing to look over.")
		return nil
	case "status":
		if why := decoy.Untrusted(list); why != "" {
			fmt.Printf("The decoy list may not be the one whitehat wrote: %s.\nUntil you look it over, with: whitehat decoy review, what follows rests on it.\n\n", why)
		}
		rows, err := decoy.Check(list)
		if err != nil {
			return err
		}
		if rows == nil {
			fmt.Println("No decoys are planted on this computer. Plant some with: whitehat decoy plant -dir <folder>")
			return nil
		}
		for _, r := range rows {
			switch r["kind"] {
			case decoy.KindAccount:
				fmt.Printf("%-8s %-10s %s (created %s; sign-in attempts are read from the Security log)\n", "account", "recorded", r["name"], r["planted"])
			case decoy.KindAuditPolicy:
				how := "it was on already and will be left on"
				if r["switched_on"] == "true" {
					how = "whitehat switched it on and `decoy remove` switches it off again"
				}
				fmt.Printf("%-8s %-10s File System auditing: %s (noted %s)\n", "setting", "recorded", how, r["planted"])
			default:
				reads := "reads are not seen: run `whitehat decoy audit`"
				if r["audited"] == "true" {
					reads = "reads are logged"
				}
				fmt.Printf("%-8s %-10s %s (planted %s; %s)\n", "file", r["status"], r["path"], r["planted"], reads)
			}
		}
		return nil
	case "remove":
		if err := listed(); err != nil {
			return err
		}
		removed, left, err := decoy.Remove(ctx, list, nil)
		for _, p := range removed {
			fmt.Println("removed:", p)
		}
		for _, p := range left {
			fmt.Println("left for you to look at:", p)
		}
		if err == nil {
			fmt.Println("The decoy list is empty now.")
		}
		return err
	}
	return errors.New(usage)
}

// trustDecoyList makes sure the decoy list is one only administrators can
// change before an elevated command acts on it or adds to it. Its folder is
// made so, or taken over (admindir.Ensure). A list that someone else could
// have written, as earlier versions left it, is shown to the person, and
// taken as it is only when they type TRUST: it is then written again as an
// administrator.
func trustDecoyList(list string, in *bufio.Reader) error {
	if err := admindir.Ensure(filepath.Dir(list)); err != nil {
		return err
	}
	why := decoy.Untrusted(list)
	if why == "" {
		return nil
	}
	recs, err := decoy.Load(list)
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		// An empty list grants nothing: it is taken away without asking.
		return decoy.Adopt(list, nil)
	}
	fmt.Printf("The decoy list %s may not be the one whitehat wrote: %s.\n"+
		"A program running as you could have changed it, and \"decoy remove\" acts on it with administrator rights. It records:\n", list, why)
	for _, l := range decoy.Describe(recs) {
		fmt.Println("  " + l)
	}
	fmt.Print("If these are the decoys you set up, type TRUST: whitehat writes exactly these again, where only administrators can change them, and goes on: ")
	line, _ := in.ReadString('\n')
	if strings.TrimSpace(line) != "TRUST" {
		return fmt.Errorf("not confirmed; the decoy list was left as it is. If it is not yours, delete %s from a window opened as administrator", list)
	}
	// What the person was shown is what is written: the file is not read
	// again, because until now a program running as them could change it.
	if err := decoy.Adopt(list, recs); err != nil {
		return err
	}
	if why := decoy.Untrusted(list); why != "" {
		return fmt.Errorf("%s was written again, and still %s", list, why)
	}
	return nil
}

// watchAlerts returns the live watch's recorded alerts in the shape the
// look-back reads.
func watchAlerts(env string) []hunt.Alert {
	var out []hunt.Alert
	for _, a := range watch.Alerts(env, 100000) {
		h := hunt.Alert{At: a.At, Host: a.Host, Level: a.Level}
		for _, sg := range a.Signs {
			h.Signs = append(h.Signs, hunt.Sign{Key: sg.Key, What: sg.What, Detail: sg.Detail})
		}
		out = append(out, h)
	}
	return out
}

// cmdHunt prints the look-back: for each host, every small sign in the
// retained snapshots and live-watch alerts, and whether different signs add
// up within a week. It reads only; "whitehat assess" raises the finding.
func cmdHunt(args []string) error {
	fs := flag.NewFlagSet("hunt", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder (holds inventory/)")
	host := fs.String("host", "", "show only this host")
	parse(fs, args)
	now := time.Now().UTC()
	hist, problems, err := snapshot.LoadHistory(filepath.Join(*env, "inventory"), now)
	if err != nil {
		return err
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "not used:", p)
	}
	reports := hunt.Analyze(hist, watchAlerts(*env), hunt.Options{Now: now, Temp: assess.RunsFromTemp, Scanner: assess.KnownScanner})
	hosts := make([]string, 0, len(reports))
	for h := range reports {
		if *host == "" || strings.EqualFold(h, *host) {
			hosts = append(hosts, h)
		}
	}
	sort.Strings(hosts)
	days := int(hunt.Window / (24 * time.Hour))
	fmt.Printf("Looking back over every snapshot and live-watch alert still kept.\nRule: within any %d days each kind of sign counts once; two or more kinds adding up to %d are a pattern.\n\n", days, hunt.Threshold)
	for _, h := range hosts {
		rep := reports[h]
		// Host names and row values come from files on disk, which are
		// untrusted: control characters are removed before printing.
		if rep.Snapshots > 0 {
			fmt.Printf("%s: snapshots kept: %d (%s to %s)\n", feeds.Clean(h), rep.Snapshots, rep.First.Format("2006-01-02"), rep.Last.Format("2006-01-02"))
		} else {
			fmt.Printf("%s: no snapshots, live-watch alerts only\n", feeds.Clean(h))
		}
		if rep.Snapshots == 1 {
			fmt.Println("  one snapshot: nothing to compare it with yet")
		}
		for _, sg := range rep.Signals {
			fmt.Printf("  %s\n", feeds.Clean(sg.Line()))
		}
		switch p := rep.Pattern; {
		case p == nil:
			fmt.Printf("  -> no pattern (small signs: %d)\n", len(rep.Signals))
		case rep.Current:
			fmt.Printf("  -> PATTERN: %d different signs %s, score %d. Review the list above.\n", len(p.Kinds), spanWords(p.From, p.To), p.Score)
		default:
			fmt.Printf("  -> an older pattern (%s, score %d); its newest sign is more than %d days old, so it is no longer reported\n", spanWords(p.From, p.To), p.Score, int(hunt.Recent/(24*time.Hour)))
		}
	}
	if len(hosts) == 0 {
		fmt.Println("No snapshots or alerts to look at.")
	}
	return nil
}

// spanWords says when a pattern was seen: "on 2026-12-10" for one day,
// "between 2026-12-04 and 2026-12-10" for more.
func spanWords(from, to time.Time) string {
	const day = "2006-01-02"
	if from.Format(day) == to.Format(day) {
		return "on " + to.Format(day)
	}
	return "between " + from.Format(day) + " and " + to.Format(day)
}

// previousOf returns the snapshot list[i] is compared with: the newest
// earlier one taken with the same rights, or the one just before it when
// there is none (other is then true). A snapshot taken without administrator
// rights reads less, and comparing it with one taken with them would show
// all it could not read as a change.
func previousOf(list []*snapshot.Snapshot, i int) (prev *snapshot.Snapshot, other bool) {
	for j := i - 1; j >= 0; j-- {
		if list[j].Elevated() == list[i].Elevated() {
			return list[j], false
		}
	}
	return list[i-1], true
}

func cmdCharter(args []string) error {
	fs := flag.NewFlagSet("charter", flag.ExitOnError)
	env := fs.String("env", pickEnv("."), "environment folder")
	accept := fs.Bool("accept", false, "record the rules as they are now as the ones you mean, so the agent stops saying that they changed")
	parse(fs, args)
	c, err := charter.Load(filepath.Join(*env, "CHARTER.md"))
	if err != nil {
		return err
	}
	defer func() {
		seen, ok := agent.SeenCharter(*env)
		changes := agent.CharterChanges(seen.Terms, agent.TermsOf(c))
		switch {
		case *accept:
			if err := agent.AcceptCharter(*env, c, time.Now()); err != nil {
				fmt.Println("could not record the charter:", err)
				return
			}
			for _, ch := range changes {
				fmt.Println("  accepted:", ch)
			}
			fmt.Println("whitehat has recorded the rules as they are now as the ones you mean.")
		case ok && len(changes) > 0:
			fmt.Printf("\nSince %s, when whitehat last noted the rules:\n", seen.At.Local().Format("2006-01-02 15:04"))
			for _, ch := range changes {
				fmt.Println("  -", ch)
			}
			fmt.Printf("If you made this change: whitehat charter -env %s -accept\nIf you did not, put the rules back: something else edited the file.\n", wording.Arg(*env))
		}
	}()
	count := func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprint(n, " ", many)
	}
	fmt.Printf("CHARTER.md is valid: environment %q, %s, %s, %s\n", c.Environment, count(len(c.Hosts), "computer", "computers"),
		count(len(c.Jewels), "thing marked as most important (crown jewels)", "things marked as most important (crown jewels)"),
		count(len(c.Listeners), "expected open port", "expected open ports"))
	for _, h := range c.Hosts {
		fmt.Printf("  %-12s %-8s %-9s %s\n", h.Name, h.OS, h.Criticality, h.Role)
	}
	if t := followTrouble(*env, time.Now().UTC()); t != "" {
		fmt.Println(t)
	}
	dir, err := filepath.Abs(*env)
	if err != nil {
		return err
	}
	return sealGate(dir)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	env := fs.String("env", "", "new environment folder (without it: \"whitehat\" in your home folder)")
	parse(fs, args)
	if *env == "" {
		home, err := homeEnv()
		if err != nil {
			return err
		}
		*env = home
	}
	p := filepath.Join(*env, "CHARTER.md")
	// A charter that is there is the owner's and is left alone. An empty file
	// is nobody's yet: it is what somebody makes by hand before finding init.
	if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff")) != "" {
		return fmt.Errorf("%s already exists and is not empty; it was left as it is. Check it: whitehat charter -env %s", p, wording.Arg(*env))
	}
	host, err := writeStarter(*env)
	if err != nil {
		return err
	}
	fmt.Println("created", p)
	inv := filepath.Join(*env, "inventory")
	if host == "" {
		fmt.Printf("It holds an example host, server1. Replace it with your own hosts.\nNext:\n  1. Edit it, then check it: whitehat charter -env %s\n  2. Run \"whitehat collect\" on each host and copy the files to %s\n", wording.Arg(*env), inv)
	} else {
		fmt.Printf("It already lists this computer as %q, so it works as it is. Add a row for each other host when you want one.\nNext:\n  1. Check it: whitehat charter -env %s\n  2. As administrator (or root), collect this computer:\n       whitehat collect -host %s -env %s\n", host, wording.Arg(*env), host, wording.Arg(*env))
	}
	fmt.Printf("  3. Download the threat data: whitehat feeds update\n  4. Run: whitehat assess -env %s -pdf\n     The first report is the initial assessment: the baseline later reports compare against.\n", wording.Arg(*env))
	return nil
}

// writeStarter makes the folders of a new environment and writes its charter,
// filled in for this computer. The caller has checked that no charter with
// anything in it is there.
func writeStarter(env string) (host string, err error) {
	for _, d := range []string{"inventory", "model", "knowledge", "reports"} {
		if err := safefile.MkdirAll(filepath.Join(env, d), 0o750); err != nil {
			return "", err
		}
	}
	text, host := starterCharter(charterTemplate, hostname.Own(), runtime.GOOS, time.Now())
	return host, safefile.Write(filepath.Join(env, "CHARTER.md"), []byte(text), 0o640)
}

// blankCharter reports an environment folder with no charter, or an empty one.
func blankCharter(env string) bool { return charter.Blank(env) }

// homeEnv is the environment folder of a person who named none: "whitehat" in
// their own folder. It is what the Start menu entry opens. With sudo it is
// still that person's, not root's.
func homeEnv() (string, error) {
	if thisOS != "windows" && elevated() && os.Getenv("SUDO_USER")+os.Getenv("PKEXEC_UID") != "" {
		who, err := forWhom("")
		if err != nil {
			return "", err
		}
		return filepath.Join(who.Home, "whitehat"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("your home folder was not found (%v); pass -env <folder>", err)
	}
	return filepath.Join(home, "whitehat"), nil
}

// chosenEnv is the folder the person set in WHITEHAT_ENV as their own
// environment, for when they name none (the Start menu entry and the desktop
// shield name none). "" when it is not set.
func chosenEnv() string { return strings.TrimSpace(os.Getenv("WHITEHAT_ENV")) }

// pickEnv is the environment folder of a command that was given none: the
// current folder if it holds a charter, else WHITEHAT_ENV when it is set,
// else the person's own environment if it has been made, else fallback.
// Nothing is made here.
func pickEnv(fallback string) string {
	if !blankCharter(".") {
		return "."
	}
	if own := chosenEnv(); own != "" {
		return own
	}
	if home, err := homeEnv(); err == nil && !blankCharter(home) {
		return home
	}
	return fallback
}

var starterHostRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// starterCharter fills the template in for the computer init runs on, so that
// a new environment is valid before its owner has edited anything: the host
// row, its kernel as the one crown jewel, and today's date. It returns the
// host name it used, or "" when the computer's name or system cannot stand in
// a charter and the template's example host stays.
func starterCharter(tmpl, hostname, goos string, now time.Time) (text, host string) {
	text = strings.Replace(tmpl, "updated: YYYY-MM-DD", "updated: "+now.Format("2006-01-02"), 1)
	osName := map[string]string{"windows": "windows", "linux": "linux", "darwin": "macos"}[goos]
	host = strings.ToLower(strings.TrimSpace(hostname))
	if osName == "" || !starterHostRe.MatchString(host) {
		return text, ""
	}
	const (
		hostRow   = "| server1 | file server | debian | high | osquery | |\n"
		jewelRow  = "| server1-kernel | server1 | kernel | running kernel | everything on the host depends on it |\n"
		listenRow = "| server1 | 22 | tcp | any | sshd | administration |\n"
	)
	if !strings.Contains(text, hostRow) || !strings.Contains(text, jewelRow) || !strings.Contains(text, listenRow) {
		return text, ""
	}
	text = strings.Replace(text, hostRow, "| "+host+" | this computer | "+osName+" | high | osquery | |\n", 1)
	// The id of a crown jewel may be no longer than a host's name.
	const kernel = "-kernel"
	id := host
	if len(id) > 63-len(kernel) {
		id = strings.TrimRight(id[:63-len(kernel)], "._-")
	}
	text = strings.Replace(text, jewelRow, "| "+id+kernel+" | "+host+" | kernel | running kernel | everything on the host depends on it |\n", 1)
	// The example expects SSH. Nobody said this computer runs it, so the table
	// starts without a row; a port that listens is then reported, not excused.
	text = strings.Replace(text, listenRow, "", 1)
	return text, host
}

func defaultData() string {
	if d := os.Getenv("WHITEHAT_DATA"); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "whitehat")
	}
	return "whitehat-data"
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// uniqStrings drops repeats and keeps the order.
func uniqStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var charterTemplate = templates.Charter

func runtimeOS() string { return runtime.GOOS }

// parse reads a command's flags and refuses a word left over after them. Such
// a word was dropped without a word: "whitehat fix -all yes" ran as if "yes"
// had been understood, and a flag typed after it was not read at all.
func parse(fs *flag.FlagSet, args []string) {
	fs.Init(fs.Name(), flag.ContinueOnError) // it has said what is wrong when it returns
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case err != nil:
		leave(2)
	case fs.NArg() == 0:
		return
	}
	fmt.Fprintf(os.Stderr, "whitehat %s: %q is not something this command takes, and nothing was done. Every setting starts with a dash; \"whitehat %s -h\" lists them.\n", fs.Name(), fs.Arg(0), fs.Name())
	leave(2)
}
