//go:build windows

// whitehat-setup installs whitehat on a Windows computer, the same way
// scripts/Install-Whitehat.ps1 does, from one file:
//   - copies whitehat.exe (carried inside this program) to C:\Program Files\whitehat,
//     where only administrators can change it,
//   - downloads the osquery portable zip from osquery's GitHub releases, checks
//     its SHA-256 against a value fixed in this program and its Authenticode
//     signature, and copies only osqueryi.exe next to whitehat.exe,
//   - adds an entry to "Installed apps" so it can be removed, and one to the
//     Start menu,
//   - asks whether to put a shield on the desktop, to have whitehat start with
//     the computer and keep itself up to date, and to show how to keep it on
//     the taskbar (Microsoft lets only the person pin there, not a setup
//     program). Enter keeps what is there on an update. With -quiet, or
//     without a desktop, it asks nothing and changes none of these, except as
//     -desktop, -startup and -updates say.
//
// It installs no service, and starts whitehat only when it was asked to have
// it start with the computer. Environments (CHARTER.md,
// snapshots, reports) and downloaded threat data are never touched, by the
// install or by the removal. The removal first closes whitehat's own open
// programs (see uninstall_windows.go).
package main

import (
	"bufio"
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"whitehat/internal/admindir"
	"whitehat/internal/charter"
	"whitehat/internal/health"
	"whitehat/internal/setup"
	"whitehat/internal/winps"
)

// Version is set at build time by build.ps1.
var Version = "0.3.79-dev"

//go:embed payload
var payload embed.FS

const (
	uninstallKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\whitehat`
	setupName    = "whitehat-setup.exe"
)

// Scheduled tasks that scripts/Schedule-Reports.ps1 may have registered. The
// Settings page and "whitehat alone" register the last one too.
var taskNames = []string{"whitehat daily report", "whitehat weekly report", "whitehat monthly report", "whitehat auto remediation", "whitehat live watch", "whitehat agent round", "whitehat threat news", "whitehat updates as you",
	// Registered by scripts of their own (Schedule-Collect.ps1,
	// Schedule-Pool.ps1); removed with the rest, or they would go on starting
	// a program that is no longer there.
	"whitehat scheduled collection", "whitehat pool sync"}

func main() {
	uninstall := flag.Bool("uninstall", false, "remove whitehat from this computer")
	skipOsquery := flag.Bool("skip-osquery", false, "do not download osquery (collection will not work until osqueryi.exe is installed)")
	quiet := flag.Bool("quiet", false, "ask nothing and do not wait for Enter at the end")
	desktop := flag.String("desktop", "", "yes or no: the shield on the desktop, without asking (no removes it)")
	startup := flag.String("startup", "", "yes or no: have whitehat start when the computer is switched on, without asking (no stops that)")
	updates := flag.String("updates", "", "yes or no: have whitehat keep itself up to date, without asking (it writes the one row self_update of your charter)")
	alone := flag.String("alone", "", "yes or no: have whitehat take care of the safe things by itself, without asking (it writes the rows "+strings.Join(charter.Recommended, ", ")+" of your charter)")
	asker := flag.String("as", "", "used by the setup itself: the account that started it")
	flag.Parse()
	for name, v := range map[string]string{"desktop": *desktop, "startup": *startup, "updates": *updates, "alone": *alone} {
		if _, _, err := setup.Given(name, v); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat-setup:", err)
			os.Exit(2)
		}
	}

	if !isElevated() {
		fmt.Println("Administrator rights are needed; asking Windows for them...")
		if err := relaunchElevated(account()); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat-setup:", err)
			os.Exit(1)
		}
		return
	}
	var in *bufio.Reader // nobody to ask
	if !*quiet && hasDesktop() {
		in = bufio.NewReader(os.Stdin)
	}
	var err error
	if *uninstall {
		err = runUninstall()
	} else {
		err = runInstall(*skipOsquery, in, setup.Switches{Desktop: *desktop, Startup: *startup, Updates: *updates, Alone: *alone}, *asker)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nwhitehat-setup: stopped:", err)
	}
	if in != nil {
		fmt.Print("\nPress Enter to close.")
		in.ReadString('\n')
	}
	if err != nil {
		os.Exit(1)
	}
}

// destDir is always the 64-bit Program Files folder; nothing else is accepted,
// because scheduled tasks run whitehat.exe from here with administrator rights.
func destDir() (string, error) {
	// As the computer's registry names it, never as the environment does:
	// the setup runs elevated with the account's own environment (see winps).
	pf := winps.ProgramFiles()
	if pf == "" || !filepath.IsAbs(pf) {
		return "", errors.New("cannot find the Program Files folder")
	}
	return filepath.Join(pf, "whitehat"), nil
}

func runInstall(skipOsquery bool, in *bufio.Reader, said setup.Switches, asker string) error {
	dest, err := destDir()
	if err != nil {
		return err
	}
	exe := filepath.Join(dest, "whitehat.exe")
	fmt.Printf("Installing whitehat %s to %s\n", Version, dest)
	var now setup.Present
	if in != nil {
		now = present(exe, asker)
	}
	want, err := setup.Ask(in, os.Stdout, now, said)
	if err != nil {
		return err
	}
	if in != nil {
		fmt.Println()
	}
	started := time.Now()

	bin, err := payload.ReadFile("payload/whitehat.exe")
	if err != nil {
		return errors.New("this setup program was built without whitehat.exe inside it; build it with build.ps1")
	}
	if err := setup.ReplaceFile(exe, bin); err != nil {
		return err
	}
	fmt.Println("  whitehat.exe      installed")

	osqi := filepath.Join(dest, "osqueryi.exe")
	if skipOsquery {
		fmt.Println("  osqueryi.exe      skipped (-skip-osquery)")
	} else if err := installOsquery(osqi); err != nil {
		if _, statErr := os.Stat(osqi); statErr != nil {
			return fmt.Errorf("osquery: %w", err)
		}
		fmt.Printf("  osqueryi.exe      NOT updated (%v); the copy already installed was kept\n", err)
	}

	// Keep a copy of this program for removal, and register it.
	self, err := os.Executable()
	if err != nil {
		return err
	}
	keep := filepath.Join(dest, setupName)
	if !strings.EqualFold(filepath.Clean(self), keep) {
		data, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := setup.ReplaceFile(keep, data); err != nil {
			return err
		}
	}
	values := [][3]string{
		{"DisplayName", "REG_SZ", "Tenkai whitehat"},
		{"DisplayVersion", "REG_SZ", Version},
		{"Publisher", "REG_SZ", "Tenkai"},
		{"InstallLocation", "REG_SZ", dest},
		{"UninstallString", "REG_SZ", `"` + keep + `" -uninstall`},
		{"NoModify", "REG_DWORD", "1"},
		{"NoRepair", "REG_DWORD", "1"},
	}
	for _, v := range values {
		if out, err := sys("reg.exe", "add", uninstallKey, "/v", v[0], "/t", v[1], "/d", v[2], "/f", "/reg:64"); err != nil {
			return fmt.Errorf("registering the removal entry: %v %s", err, out)
		}
	}
	fmt.Println("  Installed apps    entry added (Tenkai whitehat)")

	// "whitehat" as a command in any terminal, as on Linux and macOS: every
	// message of the program says "run: whitehat ...".
	command := "& '" + exe + "'"
	if _, err := machinePath(func(p string) (string, bool) { return setup.PathWith(p, dest) }); err != nil {
		fmt.Printf("  Terminal          the command \"whitehat\" NOT set up (%v); use the full path below\n", err)
	} else {
		command = "whitehat"
		fmt.Println("  Terminal          \"whitehat\" is a command in every new terminal window")
	}

	// An older run of the PowerShell installer from a 32-bit shell left a copy
	// here. The folder comes from Windows, never from the environment: this
	// removes a folder, with administrator rights.
	if pfs := winps.ProgramFolders(); len(pfs) > 1 {
		stale := filepath.Join(pfs[1], "whitehat")
		if !strings.EqualFold(stale, dest) {
			if _, err := os.Stat(stale); err == nil {
				if err := os.RemoveAll(stale); err != nil {
					fmt.Printf("  could not remove the older copy in %s: %v\n", stale, err)
				} else {
					fmt.Printf("  removed the older copy in %s\n", stale)
				}
			}
		}
	}

	// whitehat's own folder in ProgramData (the decoy list, the log of runs
	// without an environment folder): made, or taken over from the account
	// an earlier version made it as, so that only administrators can change
	// it (see admindir).
	if d := admindir.Dir(); d != "" {
		if err := admindir.Ensure(d); err != nil {
			fmt.Printf("  %s NOT made safe: %v\n", d, err)
		} else {
			fmt.Printf("  %s only administrators can change\n", d)
		}
	}

	restartLong(dest)
	tellOpen(dest, started)
	if _, err := shortcut(startMenuPath(), exe, false); err != nil {
		fmt.Printf("  Start menu        entry NOT added (%v); open whitehat from a terminal instead\n", err)
	} else {
		fmt.Println("  Start menu        entry added (whitehat)")
	}
	doDesktop(exe, want.Desktop)

	if out, err := exec.Command(exe, "version").CombinedOutput(); err == nil {
		fmt.Printf("\nInstalled: %s", out)
	}
	runs := doStartup(exe, want.Start, asker)
	doUpdates(exe, want.Updates, asker, in != nil)
	doAlone(exe, want.Alone, asker, in != nil)
	if !runs {
		fmt.Println("\nNothing was started and no service was installed.")
	}
	fmt.Printf(`
To open whitehat: Start menu > whitehat.
The first time, it makes your environment folder ("whitehat" in your own
folder) with a CHARTER.md already filled in for this computer. You do not
need to make a folder or a file yourself.

Or from a terminal window you open after this (PowerShell):
  %[1]s doctor      check the setup
  %[1]s ui          open the button page
A folder of your own choice is optional, on any drive: add -env <folder> to
"init" once, then to every other command.
To remove: Settings > Apps > Installed apps > Tenkai whitehat.
`, command)
	if want.Taskbar {
		fmt.Print(`
To keep whitehat on the taskbar:
  1. Press the Windows key and type: whitehat
  2. Right-click "whitehat" in the list and choose "Pin to taskbar".
`)
	}
	// Scheduled tasks from an earlier setup may still start another copy of
	// whitehat, which this install does not reach. The installed program
	// reads the task list (it changes nothing) and says so here, where the
	// person is looking; it prints nothing when all is well.
	if out, err := exec.Command(exe, "tasks", "-quiet").CombinedOutput(); err == nil && len(strings.TrimSpace(string(out))) > 0 {
		fmt.Printf("\nPLEASE READ:\n%s", out)
	}
	return nil
}

// account is the account this program runs as, as Windows names it.
func account() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// present looks at what is there before the install, for the questions.
func present(exe, asker string) setup.Present {
	var p setup.Present
	if _, err := os.Stat(exe); err == nil {
		p.Installed = true
	}
	if lnk := desktopPath(); lnk != "" {
		_, err := os.Lstat(lnk)
		p.Desktop = err == nil
	}
	if me := account(); asker != "" && !strings.EqualFold(asker, me) {
		p.Other = me
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tasks, err := health.ReadTasks(ctx)
	if err != nil {
		p.Updates, p.Alone = setup.UpdatesUnknown, setup.AloneUnknown
		return p
	}
	env := environment(tasks, exe)
	p.Updates, p.Alone = setup.UpdatesIn(env), setup.AloneIn(env)
	for _, t := range tasks {
		if t.Name != health.WatchTask {
			continue
		}
		switch {
		case strings.EqualFold(t.State, "Disabled"):
			p.Start = setup.StartsOff
		case t.FromStart():
			p.Start = setup.StartsPowerOn
		default:
			p.Start = setup.StartsSignIn
		}
	}
	return p
}

// environment is the folder whose charter counts here: the one whitehat's
// tasks look after, else the person's own, else "".
func environment(tasks []health.Task, exe string) string {
	if env, _, _ := health.Set(tasks, exe); env != "" {
		return env
	}
	if env := strings.TrimSpace(os.Getenv("WHITEHAT_ENV")); env != "" {
		return env
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, "whitehat")
	}
	return ""
}

// doDesktop puts the shield on the desktop or takes it away. One that is
// there is left as it is, with whatever its owner changed in it.
func doDesktop(exe string, do setup.Do) {
	switch do {
	case setup.Add:
		switch kept, err := shortcut(desktopPath(), exe, true); {
		case err != nil:
			fmt.Printf("  desktop           shield NOT added (%v); use the Start menu entry\n", err)
		case kept:
			fmt.Println("  desktop           shield already there (Tenkai Security); left as it is")
		default:
			fmt.Println("  desktop           shield added (Tenkai Security)")
		}
	case setup.Remove:
		if removeDesktop(exe) {
			fmt.Println("  desktop           shield removed")
		} else {
			fmt.Println("  desktop           no shield of whitehat there to remove")
		}
	}
}

// doStartup has the installed program register or remove its own scheduled
// tasks ("whitehat tasks"), and reports whether whitehat runs now because of
// it. A failure does not undo the install: the program says what is wrong,
// and the page has the same button.
func doStartup(exe string, do setup.Do, asker string) (started bool) {
	var args []string
	switch do {
	case setup.Add:
		args = []string{"tasks", "-register"}
		if asker != "" {
			args = append(args, "-for", asker)
		}
		fmt.Println("\nHaving whitehat start with this computer; this takes up to a minute ...")
	case setup.Remove:
		args = []string{"tasks", "-remove"}
		fmt.Println("\nStopping whitehat from starting by itself ...")
	default:
		return false
	}
	cmd := exec.Command(exe, args...)
	cmd.Env = winps.Env(os.Environ())
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println("\nThat did not work; the line above says why. whitehat itself is installed.")
		fmt.Println("To try again: open whitehat and press \"Start with this computer\".")
		return false
	}
	return do == setup.Add
}

// doUpdates has the installed program write the one row of the charter that
// says whether whitehat keeps itself up to date ("whitehat update -auto"). On
// a sealed charter that asks for the passphrase of the seal, when a person is
// there to type it.
func doUpdates(exe string, do setup.Do, asker string, attended bool) {
	answer := map[setup.Do]string{setup.Add: "yes", setup.Remove: "no"}[do]
	if answer == "" {
		return
	}
	fmt.Println()
	if me := account(); asker != "" && !strings.EqualFold(asker, me) {
		fmt.Printf("Whether whitehat keeps itself up to date was not changed: Windows was approved by\n%s, and the charter is the other account's. Open whitehat and use Settings, Updates.\n", me)
		return
	}
	cmd := exec.Command(exe, "update", "-auto", answer)
	cmd.Env = winps.Env(os.Environ())
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if attended {
		cmd.Stdin = os.Stdin
	}
	if err := cmd.Run(); err != nil {
		fmt.Println("That did not work; the line above says why. whitehat itself is installed.")
		fmt.Println("To try again: open whitehat, then Settings, Updates.")
	}
}

// doAlone has the installed program write the rows of the charter that let
// whitehat take care of the safe things by itself, or take that back
// ("whitehat alone -recommended"). On a sealed charter that asks for the
// passphrase of the seal, when a person is there to type it.
func doAlone(exe string, do setup.Do, asker string, attended bool) {
	answer := map[setup.Do]string{setup.Add: "yes", setup.Remove: "no"}[do]
	if answer == "" {
		return
	}
	fmt.Println()
	if me := account(); asker != "" && !strings.EqualFold(asker, me) {
		fmt.Printf("What whitehat does by itself was not changed: Windows was approved by %s,\nand the charter is the other account's. Open whitehat and use Settings, What whitehat does alone.\n", me)
		return
	}
	cmd := exec.Command(exe, "alone", "-recommended", answer)
	cmd.Env = winps.Env(os.Environ())
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if attended {
		cmd.Stdin = os.Stdin
	}
	if err := cmd.Run(); err != nil {
		fmt.Println("That did not work; the line above says why. whitehat itself is installed.")
		fmt.Println("To try again: open whitehat, then Settings, What whitehat does alone.")
	}
}

func installOsquery(dst string) error {
	fmt.Printf("  osqueryi.exe      downloading osquery %s ...\n", setup.OsqueryVersion)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	// The archive and the program stay in memory from the hash check to the
	// install. A staged copy in %TEMP% could be swapped by any program the
	// person runs without elevation, between the check and the copy.
	archive, err := setup.Fetch(ctx, &http.Client{}, setup.OsqueryURL(), setup.OsquerySHA256)
	if err != nil {
		return err
	}
	fmt.Println("  osqueryi.exe      SHA-256 matches " + setup.OsquerySHA256[:12] + "...")
	data, err := setup.OsqueryiFrom(archive)
	if err != nil {
		return err
	}
	// Windows checks a signature on a file, so the bytes go to a file next
	// to the destination, inside Program Files, where only administrators
	// can write. The bytes installed are the ones in memory, not re-read.
	check := dst + ".check"
	if err := os.WriteFile(check, data, 0o755); err != nil {
		return err
	}
	defer os.Remove(check)
	status, signer, err := authenticode(check)
	if err != nil {
		return fmt.Errorf("could not check the signature: %w", err)
	}
	if status != "Valid" {
		return fmt.Errorf("the signature on osqueryi.exe is %q, not Valid; it was not installed", status)
	}
	fmt.Println("  osqueryi.exe      signature Valid: " + signer)
	if err := setup.ReplaceFile(dst, data); err != nil {
		return err
	}
	fmt.Println("  osqueryi.exe      installed")
	return nil
}

// authenticode asks Windows PowerShell for the file's signature status. The
// path travels in an environment variable, never in the command text.
func authenticode(file string) (status, signer string, err error) {
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command",
		winps.Prefix+"$s = Get-AuthenticodeSignature -LiteralPath $env:WHITEHAT_SETUP_FILE; $s.Status; $s.SignerCertificate.Subject")
	// PSModulePath is left out: set by a newer PowerShell the setup was
	// started from, it can keep Windows PowerShell from loading the module
	// that holds Get-AuthenticodeSignature, and the answer is then empty.
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_SETUP_FILE="+file)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(string(out)) == "" {
		said := strings.Join(strings.Fields(stderr.String()), " ")
		if len(said) > 300 {
			said = said[:300]
		}
		return "", "", fmt.Errorf("Windows PowerShell gave no answer about the signature (%s)", said)
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(out), "\r", "")), "\n")
	status = strings.TrimSpace(lines[0])
	if len(lines) > 1 {
		signer = strings.TrimSpace(lines[1])
	}
	return status, signer, nil
}

// longTasks are the scheduled tasks whose whitehat keeps running: the live
// watch and the threat news round every few minutes. Match picks out the
// program by its command line.
var longTasks = []struct{ task, match, label string }{
	{"whitehat live watch", `\swatch(\s|$)`, "live watch"},
	{"whitehat threat news", `\sagent\s.*-news(\s|$)`, "threat news"},
}

// restartScript restarts one of the longTasks when it is running from the
// install folder. A running program keeps the copy it was started with
// (Windows renames the file under it), so without this an update leaves the
// old version running until the next sign-in, and that copy cannot be removed
// by the next update. The folder, the task and the match travel in
// environment variables, never in the command text. The setup program always
// runs with administrator rights, so it can see the command lines.
const restartScript = `$ErrorActionPreference = 'Stop'
$name = $env:WHITEHAT_SETUP_TASK
$match = $env:WHITEHAT_SETUP_MATCH
if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { 'none'; exit 0 }
$dir = $env:WHITEHAT_SETUP_DIR
$old = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'whitehat.exe%'" | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir + '\', 'OrdinalIgnoreCase') -and $_.CommandLine -match $match })
if (-not $old) { 'idle'; exit 0 }
$ids = @($old | ForEach-Object { $_.ProcessId })
Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
foreach ($p in $old) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
Start-ScheduledTask -TaskName $name
$new = $dir + '\whitehat.exe'
foreach ($try in 1..15) {
  if (Get-CimInstance Win32_Process -Filter "Name='whitehat.exe'" | Where-Object { $_.ExecutablePath -eq $new -and $_.CommandLine -match $match -and $ids -notcontains $_.ProcessId }) { 'restarted'; exit 0 }
  Start-Sleep -Seconds 1
}
'unconfirmed'`

// restartLong never fails the install: the new program is in place either way.
func restartLong(dest string) {
	for _, t := range longTasks {
		cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+restartScript)
		cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_SETUP_DIR="+dest, "WHITEHAT_SETUP_TASK="+t.task, "WHITEHAT_SETUP_MATCH="+t.match)
		out, err := cmd.Output()
		head := fmt.Sprintf("  %-17s ", t.label)
		pad := strings.Repeat(" ", len(head))
		switch last := lastLine(string(out)); {
		case err == nil && last == "restarted":
			fmt.Println(head + "restarted, so it runs this version")
		case err == nil && (last == "none" || last == "idle"):
			// Not registered, or not running from this folder: nothing to do.
		case err == nil && last == "unconfirmed":
			fmt.Println(head + "stopped and started again, but it was not seen running within 15 seconds.")
			fmt.Printf("%sStart it: Start-ScheduledTask '%s'\n", pad, t.task)
		default:
			fmt.Println(head + "could NOT be restarted; it still runs the older version.")
			fmt.Printf("%sRestart it: Stop-ScheduledTask '%s'; Start-ScheduledTask '%s'\n", pad, t.task, t.task)
		}
	}
}

// openScript lists the whitehat programs from the install folder that were
// started before this install and so still run an older copy, such as a page
// or a Fix this window left open. The setup does not close them: someone may
// be using them. A page goes over to the new program by itself, unless it is
// of a version before 0.3.65.
const openScript = `$dir = $env:WHITEHAT_SETUP_DIR
$since = [DateTimeOffset]::FromUnixTimeSeconds([int64]$env:WHITEHAT_SETUP_SINCE).LocalDateTime
Get-CimInstance Win32_Process -Filter "Name LIKE 'whitehat.exe%'" | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir + '\', 'OrdinalIgnoreCase') -and $_.CreationDate -lt $since } | ForEach-Object {
  $kind = if ($_.CommandLine -match '\sui(\s|$)') { 'page' } elseif ($_.CommandLine -match '\sfix\s') { 'fix' } else { 'other' }
  '{0}|{1}' -f $kind, $_.CreationDate.ToString('yyyy-MM-dd HH:mm')
}`

func tellOpen(dest string, since time.Time) {
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+openScript)
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_SETUP_DIR="+dest, fmt.Sprintf("WHITEHAT_SETUP_SINCE=%d", since.Unix()))
	out, err := cmd.Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r", ""), "\n") {
		kind, when, ok := strings.Cut(strings.TrimSpace(line), "|")
		if !ok {
			continue
		}
		switch kind {
		case "page":
			fmt.Printf("  still open        the whitehat page opened %s goes on with this version by itself.\n", when)
			fmt.Println("                    If the version at the top of it is still the older one in a minute,")
			fmt.Println("                    close its window and open whitehat from the Start menu again.")
		case "fix":
			fmt.Printf("  still open        a Fix this window from %s; press Enter in it or close it.\n", when)
		default:
			fmt.Printf("  still running     a whitehat program started %s, on the older version until it ends.\n", when)
		}
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(s, "\r", "")), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func runUninstall() error {
	dest, err := destDir()
	if err != nil {
		return err
	}
	fmt.Println("Removing whitehat from", dest)
	// The tasks are ended first, so that none starts whitehat again while its
	// programs are being closed; they are removed only once nothing of
	// whitehat runs any more (see removeProgram).
	for _, t := range taskNames {
		sys("schtasks.exe", "/End", "/TN", t)
	}
	// This program is removed last, by cmd.exe below; its older copies here.
	// whitehat.exe goes last of the files: when one of the others stays, the
	// program is still whole and the removal can be run again.
	var files, last []string
	for _, name := range []string{setupName, "osqueryi.exe", "whitehat.exe"} {
		p := filepath.Join(dest, name)
		files = append(files, setup.OldCopies(p)...)
		switch name {
		case "osqueryi.exe":
			files = append(files, p)
		case "whitehat.exe":
			last = append(last, p)
		}
	}
	self, _ := os.Executable()
	if err := removeProgram(os.Stdout, dest, append(files, last...), os.Getpid(), self, func() {
		for _, t := range taskNames {
			if _, err := sys("schtasks.exe", "/Delete", "/TN", t, "/F"); err == nil {
				fmt.Println("  removed the scheduled task:", t)
			}
		}
	}); err != nil {
		return err
	}
	fmt.Println("  removed whitehat.exe and osqueryi.exe")
	if lnk := startMenuPath(); lnk != "" && os.Remove(lnk) == nil {
		fmt.Println("  removed the Start menu entry")
	}
	if removeDesktop(filepath.Join(dest, "whitehat.exe")) {
		fmt.Println("  removed the desktop shield (Tenkai Security)")
	}
	sys("reg.exe", "delete", uninstallKey, "/f", "/reg:64")
	fmt.Println("  removed the Installed apps entry")
	if gone, err := machinePath(func(p string) (string, bool) { return setup.PathWithout(p, dest) }); err != nil {
		fmt.Printf("  could not take %s out of the computer's search path: %v\n", dest, err)
	} else if gone {
		fmt.Println("  removed the \"whitehat\" command from the computer's search path")
	}

	// This program may be the copy inside the folder, and a running program
	// cannot delete itself; a short-lived cmd.exe removes the folder afterwards.
	// rmdir without /s removes the folder only if nothing else is left in it.
	keep := filepath.Join(dest, setupName)
	c := exec.Command(filepath.Join(winps.System32(), "cmd.exe"))
	c.Env = winps.Env(os.Environ())
	c.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:    fmt.Sprintf(`/d /c "ping -n 4 127.0.0.1 >nul & del /f /q "%s" & rmdir "%s""`, keep, dest),
		HideWindow: true,
	}
	c.Dir = winps.Root()
	if err := c.Start(); err != nil {
		fmt.Printf("  could not schedule removal of %s: %v; delete that folder by hand\n", dest, err)
	}
	fmt.Println("\nYour environment folders and downloaded threat data were left alone.")
	return nil
}

// sys runs a Windows tool from System32 by its full path.
// startMenuPath is the Start menu entry for every user of this computer.
func startMenuPath() string {
	pd := winps.ProgramData()
	if pd == "" {
		return ""
	}
	return filepath.Join(pd, "Microsoft", "Windows", "Start Menu", "Programs", "whitehat.lnk")
}

// desktopName is the shield on the desktop every account of the computer sees.
const desktopName = "Tenkai Security.lnk"

// desktopPath is that shortcut; "" when Windows does not name the Public folder.
func desktopPath() string {
	if pub := winps.Public(); pub != "" {
		return filepath.Join(pub, "Desktop", desktopName)
	}
	return ""
}

// shieldIcon is Windows' own green shield with a tick.
func shieldIcon() string { return filepath.Join(winps.System32(), "imageres.dll") + ",101" }

// The paths reach the script through the environment, never through its
// text. With WHITEHAT_LNK_KEEP, a shortcut that is already there is left as
// it is, so whatever its owner changed in it survives updates.
const shortcutScript = `if ($env:WHITEHAT_LNK_KEEP -and (Test-Path -LiteralPath $env:WHITEHAT_LNK)) { 'kept'; exit 0 }
$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:WHITEHAT_LNK); $s.TargetPath = $env:WHITEHAT_EXE; $s.Arguments = 'ui'; $s.Description = 'Open whitehat on this computer'; $s.IconLocation = $env:WHITEHAT_ICON; $s.Save(); 'made'`

// shortcut makes lnk open the page: "whitehat ui" with no folder named, which
// opens the person's own environment (WHITEHAT_ENV, or "whitehat" in their
// home folder, made the first time). It runs as whoever clicks it, not as an
// administrator. kept reports a shortcut that was there and left alone.
func shortcut(lnk, exe string, keep bool) (kept bool, err error) {
	if lnk == "" {
		return false, errors.New("Windows did not say where the folder is")
	}
	if err := os.MkdirAll(filepath.Dir(lnk), 0o755); err != nil {
		return false, err
	}
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+shortcutScript)
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_LNK="+lnk, "WHITEHAT_EXE="+exe, "WHITEHAT_ICON="+shieldIcon())
	if keep {
		cmd.Env = append(cmd.Env, "WHITEHAT_LNK_KEEP=1")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, fmt.Errorf("%v %s", err, lastLine(string(out)))
	}
	if _, err := os.Stat(lnk); err != nil {
		return false, errors.New("the shortcut was not written")
	}
	return lastLine(string(out)) == "kept", nil
}

// removeDesktop removes the desktop shield only when it opens the whitehat
// of this install folder; a shortcut of the same name made for anything else
// stays.
const removeDesktopScript = `if (-not (Test-Path -LiteralPath $env:WHITEHAT_LNK)) { exit 0 }
$t = (New-Object -ComObject WScript.Shell).CreateShortcut($env:WHITEHAT_LNK).TargetPath
if ($t -and $t -ieq $env:WHITEHAT_EXE) { Remove-Item -LiteralPath $env:WHITEHAT_LNK -Force; 'removed' }`

func removeDesktop(exe string) bool {
	lnk := desktopPath()
	if lnk == "" {
		return false
	}
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+removeDesktopScript)
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_LNK="+lnk, "WHITEHAT_EXE="+exe)
	out, err := cmd.Output()
	return err == nil && lastLine(string(out)) == "removed"
}

func sys(tool string, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(winps.System32(), tool), args...)
	cmd.Env = winps.Env(os.Environ())
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// isElevated: opening a physical drive for reading succeeds only with
// administrator rights (same test as internal/collect).
// hasDesktop reports whether a person can see this program's window. Started
// over SSH or by a service it runs in session 0, where no one can press
// Enter, and waiting there would leave the program open for good.
func hasDesktop() bool {
	k := syscall.NewLazyDLL("kernel32.dll")
	pid, _, _ := k.NewProc("GetCurrentProcessId").Call()
	var session uint32
	r, _, _ := k.NewProc("ProcessIdToSessionId").Call(pid, uintptr(unsafe.Pointer(&session)))
	return r == 0 || session != 0
}

func isElevated() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

// relaunchElevated starts this program again through the Windows consent
// prompt, with the same arguments and the account that asked.
func relaunchElevated(asker string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var quoted []string
	for _, a := range append([]string{"-as", asker}, os.Args[1:]...) {
		quoted = append(quoted, syscall.EscapeArg(a))
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, err := syscall.UTF16PtrFromString(self)
	if err != nil {
		return err
	}
	args, err := syscall.UTF16PtrFromString(strings.Join(quoted, " "))
	if err != nil {
		return err
	}
	const swShowNormal = 1
	r, _, callErr := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW").Call(
		0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(file)), uintptr(unsafe.Pointer(args)), 0, swShowNormal)
	if r <= 32 {
		return fmt.Errorf("Windows did not start the installer with administrator rights (%v)", callErr)
	}
	return nil
}
