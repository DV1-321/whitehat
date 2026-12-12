//go:build windows

// whitehat-setup installs whitehat on a Windows computer, the same way
// scripts/Install-Whitehat.ps1 does, from one file:
//   - copies whitehat.exe (carried inside this program) to C:\Program Files\whitehat,
//     where only administrators can change it,
//   - downloads the osquery portable zip from osquery's GitHub releases, checks
//     its SHA-256 against a value fixed in this program and its Authenticode
//     signature, and copies only osqueryi.exe next to whitehat.exe,
//   - adds an entry to "Installed apps" so it can be removed.
//
// It installs no service and starts nothing. Environments (CHARTER.md,
// snapshots, reports) and downloaded threat data are never touched, by the
// install or by the removal.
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
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"whitehat/internal/admindir"
	"whitehat/internal/setup"
	"whitehat/internal/winps"
)

// Version is set at build time by build.ps1.
var Version = "0.3.51-dev"

//go:embed payload
var payload embed.FS

const (
	uninstallKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\whitehat`
	setupName    = "whitehat-setup.exe"
)

// Scheduled tasks that scripts/Schedule-Reports.ps1 may have registered. The
// Settings page and "whitehat alone" register the last one too.
var taskNames = []string{"whitehat daily report", "whitehat weekly report", "whitehat monthly report", "whitehat auto remediation", "whitehat live watch", "whitehat agent round", "whitehat threat news", "whitehat updates as you"}

func main() {
	uninstall := flag.Bool("uninstall", false, "remove whitehat from this computer")
	skipOsquery := flag.Bool("skip-osquery", false, "do not download osquery (collection will not work until osqueryi.exe is installed)")
	quiet := flag.Bool("quiet", false, "do not wait for Enter at the end")
	flag.Parse()

	if !isElevated() {
		fmt.Println("Administrator rights are needed; asking Windows for them...")
		if err := relaunchElevated(); err != nil {
			fmt.Fprintln(os.Stderr, "whitehat-setup:", err)
			os.Exit(1)
		}
		return
	}
	var err error
	if *uninstall {
		err = runUninstall()
	} else {
		err = runInstall(*skipOsquery)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "\nwhitehat-setup: stopped:", err)
	}
	if !*quiet && hasDesktop() {
		fmt.Print("\nPress Enter to close.")
		bufio.NewReader(os.Stdin).ReadString('\n')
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

func runInstall(skipOsquery bool) error {
	dest, err := destDir()
	if err != nil {
		return err
	}
	fmt.Printf("Installing whitehat %s to %s\n", Version, dest)

	bin, err := payload.ReadFile("payload/whitehat.exe")
	if err != nil {
		return errors.New("this setup program was built without whitehat.exe inside it; build it with build.ps1")
	}
	if err := setup.ReplaceFile(filepath.Join(dest, "whitehat.exe"), bin); err != nil {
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

	restartWatch(dest)
	if err := startMenu(filepath.Join(dest, "whitehat.exe")); err != nil {
		fmt.Printf("  Start menu        entry NOT added (%v); open whitehat from a terminal instead\n", err)
	} else {
		fmt.Println("  Start menu        entry added (whitehat)")
	}

	if out, err := exec.Command(filepath.Join(dest, "whitehat.exe"), "version").CombinedOutput(); err == nil {
		fmt.Printf("\nInstalled: %s", out)
	}
	exe := filepath.Join(dest, "whitehat.exe")
	fmt.Printf(`
Nothing was started and no service was installed.

To open whitehat: Start menu > whitehat.
The first time, it makes your environment folder ("whitehat" in your own
folder) with a CHARTER.md already filled in for this computer. You do not
need to make a folder or a file yourself.

Or from an ordinary PowerShell:
  & '%[1]s' doctor      check the setup
  & '%[1]s' ui          open the button page
A folder of your own choice is optional, on any drive: add -env <folder> to
"init" once, then to every other command.
To remove: Settings > Apps > Installed apps > Tenkai whitehat.
`, exe)
	// Scheduled tasks from an earlier setup may still start another copy of
	// whitehat, which this install does not reach. The installed program
	// reads the task list (it changes nothing) and says so here, where the
	// person is looking; it prints nothing when all is well.
	if out, err := exec.Command(exe, "tasks", "-quiet").CombinedOutput(); err == nil && len(strings.TrimSpace(string(out))) > 0 {
		fmt.Printf("\nPLEASE READ:\n%s", out)
	}
	return nil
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

// watchScript restarts the live watch when one is running from the install
// folder. A running watch keeps the program it was started with (Windows
// renames the file under it), so without this an update leaves the old
// version watching until the next sign-in. The folder travels in an
// environment variable, never in the command text. The setup program always
// runs with administrator rights, so it can see the watch's command line.
const watchScript = `$ErrorActionPreference = 'Stop'
$name = 'whitehat live watch'
if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { 'none'; exit 0 }
$dir = $env:WHITEHAT_SETUP_DIR
$old = @(Get-CimInstance Win32_Process -Filter "Name LIKE 'whitehat.exe%'" | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir + '\', 'OrdinalIgnoreCase') -and $_.CommandLine -match '\swatch(\s|$)' })
if (-not $old) { 'idle'; exit 0 }
Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
foreach ($p in $old) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
Start-ScheduledTask -TaskName $name
$new = $dir + '\whitehat.exe'
foreach ($try in 1..15) {
  if (Get-CimInstance Win32_Process -Filter "Name='whitehat.exe'" | Where-Object { $_.ExecutablePath -eq $new -and $_.CommandLine -match '\swatch(\s|$)' }) { 'restarted'; exit 0 }
  Start-Sleep -Seconds 1
}
'unconfirmed'`

// restartWatch never fails the install: the new program is in place either way.
func restartWatch(dest string) {
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+watchScript)
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_SETUP_DIR="+dest)
	out, err := cmd.Output()
	switch last := lastLine(string(out)); {
	case err == nil && last == "restarted":
		fmt.Println("  live watch        restarted, so it runs this version")
	case err == nil && (last == "none" || last == "idle"):
		// No watch registered, or none running from this folder: nothing to do.
	case err == nil && last == "unconfirmed":
		fmt.Println("  live watch        stopped and started again, but no new watch was seen within 15 seconds.")
		fmt.Println("                    Check it: whitehat watch -status -env <folder>")
	default:
		fmt.Println("  live watch        could NOT be restarted; a watch that is running still uses the old version.")
		fmt.Println("                    Restart it: Stop-ScheduledTask 'whitehat live watch'; Start-ScheduledTask 'whitehat live watch'")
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
	for _, t := range taskNames {
		sys("schtasks.exe", "/End", "/TN", t)
		if _, err := sys("schtasks.exe", "/Delete", "/TN", t, "/F"); err == nil {
			fmt.Println("  removed the scheduled task:", t)
		}
	}
	for _, name := range []string{"whitehat.exe", "whitehat.exe.old", "osqueryi.exe", "osqueryi.exe.old", setupName + ".old"} {
		p := filepath.Join(dest, name)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("could not remove %s (is whitehat still running?): %w", p, err)
		}
	}
	fmt.Println("  removed whitehat.exe and osqueryi.exe")
	if lnk := startMenuPath(); lnk != "" && os.Remove(lnk) == nil {
		fmt.Println("  removed the Start menu entry")
	}
	sys("reg.exe", "delete", uninstallKey, "/f", "/reg:64")
	fmt.Println("  removed the Installed apps entry")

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

// The paths reach the script through the environment, never through its text.
const shortcutScript = `$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:WHITEHAT_LNK); $s.TargetPath = $env:WHITEHAT_EXE; $s.Arguments = 'ui'; $s.Description = 'Open whitehat on this computer'; $s.Save()`

// startMenu adds the entry that opens the page: "whitehat ui" with no folder
// named, which makes the person's own environment the first time. It runs as
// whoever clicks it, not as an administrator.
func startMenu(exe string) error {
	lnk := startMenuPath()
	if lnk == "" {
		return errors.New("the ProgramData folder was not found")
	}
	cmd := exec.Command(winps.PowerShell(), "-NoProfile", "-NonInteractive", "-Command", winps.Prefix+shortcutScript)
	cmd.Env = append(winps.Env(os.Environ()), "WHITEHAT_LNK="+lnk, "WHITEHAT_EXE="+exe)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v %s", err, lastLine(string(out)))
	}
	if _, err := os.Stat(lnk); err != nil {
		return errors.New("the shortcut was not written")
	}
	return nil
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
// prompt, with the same arguments.
func relaunchElevated() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	var quoted []string
	for _, a := range os.Args[1:] {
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
