package remediate

import (
	"context"
	"strings"

	"whitehat/internal/wording"
)

// Updaters.
//
// Before the owner chooses which updaters whitehat may run, whitehat says
// which ones a computer has. Find looks for the package managers and updaters
// it knows: on Windows by their folders and the registry, on Linux by where
// their programs are. It runs none of them, changes nothing and uses no
// network. What it finds travels with the inventory (UpdatersTable), so the
// overview on another of the owner's computers can show it too.

// Updater is one package manager or updater whitehat knows.
type Updater struct {
	ID   string
	Name string
	// OS is "windows", "linux", or "" for both. An ID may appear once for
	// each system.
	OS string
	// You: it lives in the account's own folder and installs for that account
	// alone. whitehat runs such an updater only as that account, never with
	// administrator rights (see Control.You).
	You bool
	// Control is the control that checks it and installs its updates; ""
	// when whitehat installs nothing through it, and Note says why.
	Control string
	Note    string
}

// notYet is the note of an updater whitehat finds and does not run yet.
const notYet = "whitehat finds it, and does not install updates through it yet."

// Updaters is every updater whitehat looks for, in the order pages show them.
var Updaters = []Updater{
	{ID: "windows-update", Name: "Windows Update", OS: "windows", Control: "windows-updates"},
	{ID: "defender", Name: "Microsoft Defender's signatures", OS: "windows", Control: "defender-signatures"},
	{ID: "winget", Name: "winget", OS: "windows", Control: "program-updates"},
	{ID: "chocolatey", Name: "Chocolatey", OS: "windows", Control: "choco-updates"},
	{ID: "tailscale", Name: "Tailscale's own updater", OS: "windows", Control: "maker-updates"},
	{ID: "docker-desktop", Name: "Docker Desktop's own updater", OS: "windows", Control: "maker-updates"},
	{ID: "google-updater", Name: "Google's updater (Google Chrome)", OS: "windows", Control: "maker-updates"},
	{ID: "scoop", Name: "scoop", OS: "windows", You: true, Control: "scoop-updates"},
	{ID: "npm", Name: "npm (programs installed with npm install -g)", OS: "windows", You: true, Control: "npm-updates"},
	{ID: "store", Name: "Microsoft Store", OS: "windows", Note: "The Store updates the apps it installed by itself."},
	{ID: "pip", Name: "pip (Python packages)", You: true, Note: "whitehat does not update Python packages: they are parts of your projects, and updating them all at once breaks some. Update them in each project."},
	{ID: "pipx", Name: "pipx", You: true, Note: notYet},
	{ID: "uv", Name: "uv (its tools)", You: true, Note: notYet},
	{ID: "cargo", Name: "cargo (Rust programs)", You: true, Note: notYet},
	{ID: "rustup", Name: "rustup (the Rust toolchain)", You: true, Note: notYet},
	{ID: "dotnet-tools", Name: ".NET tools", OS: "windows", You: true, Note: notYet},
	{ID: "psgallery", Name: "PowerShell Gallery modules", OS: "windows", You: true, Note: notYet},
	{ID: "wsl", Name: "Linux in WSL", OS: "windows", You: true, Note: "Each Linux there has its own package manager. whitehat installed inside that Linux finds it there."},
	{ID: "apt", Name: "apt", OS: "linux", Control: "linux-updates"},
	{ID: "dnf", Name: "dnf", OS: "linux", Control: "linux-updates"},
	{ID: "yum", Name: "yum", OS: "linux", Note: notYet},
	{ID: "zypper", Name: "zypper", OS: "linux", Note: notYet},
	{ID: "pacman", Name: "pacman", OS: "linux", Note: notYet},
	{ID: "apk", Name: "apk", OS: "linux", Note: notYet},
	{ID: "snap", Name: "snap", OS: "linux", Note: "snapd updates the snaps by itself, several times a day."},
	{ID: "flatpak", Name: "Flatpak", OS: "linux", Note: notYet},
	{ID: "brew", Name: "Homebrew", OS: "linux", You: true, Note: notYet},
	{ID: "npm", Name: "npm (programs installed with npm install -g)", OS: "linux", You: true, Note: notYet},
}

// UpdaterFor returns the updater of that ID for that system ("windows" or
// "linux").
func UpdaterFor(osName, id string) (Updater, bool) {
	for _, u := range Updaters {
		if u.ID == id && (u.OS == osName || u.OS == "") {
			return u, true
		}
	}
	return Updater{}, false
}

// Managed reports the control through which whitehat may install this
// updater's updates on that system, if there is one the owner can tick.
func (u Updater) Managed(osName string) (Control, bool) {
	if u.Control == "" {
		return Control{}, false
	}
	for _, c := range Controls {
		if c.ID == u.Control && c.Also && (c.OS == osName || (c.OS == "" && osName == "windows")) {
			return c, true
		}
	}
	return Control{}, false
}

// ThisOS is the system whitehat was built for, as Updater.OS names it: "windows",
// "linux", or "" where it checks nothing.
func ThisOS() string { return thisOS }

// ForThisSystem reports whether the control of that ID checks and fixes
// anything on this computer's system.
func ForThisSystem(id string) bool {
	for _, c := range Controls {
		if c.ID == id {
			return c.here()
		}
	}
	return false
}

// Found is an updater found on a computer.
type Found struct {
	Updater
	Where   string // the folder or program it was found at, the computer's words; "" for a part of the system
	Problem string // why whitehat would not run it there, or ""
}

// Said says what was found, and where when that is a place.
func (f Found) Said() string {
	if f.Where == "" {
		return f.Name
	}
	return f.Name + ", at " + f.Where
}

// findWindows reads folders and the registry. It runs none of the updaters:
// winget, Chocolatey and scoop are found as their checks find them (see
// winget, chocoAt, scoopAt), the rest by their usual folders.
const findWindows = winget + `else { }; ` +
	`$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'; ` +
	`function Say([string]$i, [string]$w, [string]$p) { 'u:' + $i + '|' + ($w -replace '[|\r\n]', ' ') + '|' + ($p -replace '[|\r\n]', ' ') }; ` +
	`$pf = [Environment]::GetFolderPath('ProgramFiles'); $hm = [Environment]::GetFolderPath('UserProfile'); $ad = [Environment]::GetFolderPath('ApplicationData'); ` +
	`$la = [Environment]::GetFolderPath('LocalApplicationData'); $dc = [Environment]::GetFolderPath('MyDocuments'); ` +
	`Say 'windows-update' '' ''; ` +
	`$wd = Get-Service -Name WinDefend -ErrorAction SilentlyContinue; if ($wd) { Say 'defender' '' $(if ("$($wd.Status)" -ne 'Running') { 'Microsoft Defender is not running here; another antivirus may be in charge' }) }; ` +
	`if ($w) { Say 'winget' $w $(if ($ww.Count) { 'the folder winget is in can be changed by others than the system, so whitehat does not run it' }) }; ` +
	chocoAt + `if ($c) { Say 'chocolatey' $cr $(if ($cw.Count) { $cwSaid }) }; ` +
	scoopAt + `if (Test-Path -LiteralPath $s) { Say 'scoop' $sh '' }; ` +
	`if (Test-Path -LiteralPath (Join-Path $pf 'Tailscale\tailscale.exe')) { Say 'tailscale' (Join-Path $pf 'Tailscale') '' }; ` +
	`if (Test-Path -LiteralPath (Join-Path $pf 'Docker\cli-plugins\docker-desktop.exe')) { Say 'docker-desktop' (Join-Path $pf 'Docker') '' }; ` +
	`foreach ($q in @($pf, [Environment]::GetFolderPath('ProgramFilesX86'))) { $gd = Join-Path $q 'Google\Chrome\Application'; if ($q -and (Test-Path -LiteralPath (Join-Path $gd 'chrome.exe'))) { Say 'google-updater' $gd ''; break } }; ` +
	`$np = Join-Path $ad 'npm'; if ((Test-Path -LiteralPath (Join-Path $pf 'nodejs\node.exe')) -or (Test-Path -LiteralPath (Join-Path $np 'node_modules'))) { Say 'npm' $np '' }; ` +
	`if (Get-AppxPackage -Name Microsoft.WindowsStore -ErrorAction SilentlyContinue) { Say 'store' '' '' }; ` +
	`$py = @(@((Join-Path $la 'Programs\Python'), $pf) | ForEach-Object { Get-ChildItem -LiteralPath $_ -Directory -Filter 'Python3*' -ErrorAction SilentlyContinue } | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'python.exe') } | ForEach-Object { $_.FullName }); ` +
	`if ($py.Count) { Say 'pip' ($py -join ', ') '' }; ` +
	`foreach ($d in @((Join-Path $hm 'pipx\venvs'), (Join-Path $la 'pipx\pipx\venvs'))) { if (Test-Path -LiteralPath $d) { Say 'pipx' $d ''; break } }; ` +
	`if (Test-Path -LiteralPath (Join-Path $hm '.local\bin\uv.exe')) { Say 'uv' (Join-Path $hm '.local\bin') '' }; ` +
	`$ch = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $hm '.cargo' }; ` +
	`if (Test-Path -LiteralPath (Join-Path $ch 'bin\cargo.exe')) { Say 'cargo' (Join-Path $ch 'bin') '' }; ` +
	`if (Test-Path -LiteralPath (Join-Path $ch 'bin\rustup.exe')) { Say 'rustup' (Join-Path $ch 'bin') '' }; ` +
	`$dt = Join-Path $hm '.dotnet\tools'; if (@(Get-ChildItem -LiteralPath $dt -Filter '*.exe' -File -ErrorAction SilentlyContinue).Count) { Say 'dotnet-tools' $dt '' }; ` +
	`$pg = @(foreach ($m in @((Join-Path $dc 'WindowsPowerShell\Modules'), (Join-Path $dc 'PowerShell\Modules'), (Join-Path $pf 'WindowsPowerShell\Modules'), (Join-Path $pf 'PowerShell\Modules'))) { ` +
	`if (@(Get-ChildItem -LiteralPath $m -Filter 'PSGetModuleInfo.xml' -File -Recurse -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 1).Count) { $m } }); ` +
	`if ($pg.Count) { Say 'psgallery' ($pg -join ', ') '' }; ` +
	`$ds = @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DistributionName } | Where-Object { $_ }); ` +
	`if ($ds.Count) { Say 'wsl' ($ds -join ', ') '' }; $global:LASTEXITCODE = 0`

// findLinux asks the shell where the package managers' programs are, on the
// fixed path Local gives (the folders only root can write to), and looks in
// the account's home folder for the ones that live there. It runs none of
// them. Where dnf is, yum is dnf under its old name.
const findLinux = `say() { printf 'u:%s|%s|%s\n' "$1" "$2" "$3"; }; ` +
	`for m in apt-get:apt dnf:dnf zypper:zypper pacman:pacman apk:apk snap:snap flatpak:flatpak; do p=$(command -v "${m%%:*}" 2>/dev/null) && say "${m#*:}" "$p" ''; done; ` +
	`if ! command -v dnf >/dev/null 2>&1; then p=$(command -v yum 2>/dev/null) && say yum "$p" ''; fi; ` +
	`for b in /home/linuxbrew/.linuxbrew/bin/brew "$HOME/.linuxbrew/bin/brew"; do if [ -x "$b" ]; then say brew "$b" ''; break; fi; done; ` +
	`for t in npm pip3 pipx; do p=$(command -v "$t" 2>/dev/null) && say "${t%3}" "$p" ''; done; ` +
	`if [ -x "$HOME/.local/bin/uv" ]; then say uv "$HOME/.local/bin" ''; fi; ` +
	`if [ -x "$HOME/.cargo/bin/cargo" ]; then say cargo "$HOME/.cargo/bin" ''; fi; ` +
	`if [ -x "$HOME/.cargo/bin/rustup" ]; then say rustup "$HOME/.cargo/bin" ''; fi; ` +
	`exit 0`

// Find looks for the updaters of this computer's system. It changes nothing.
func Find(ctx context.Context, run Runner) ([]Found, error) {
	script := ""
	switch thisOS {
	case "windows":
		script = findWindows
	case "linux":
		script = findLinux
	default:
		return nil, nil
	}
	out, err := run(ctx, script, "")
	if err != nil {
		return nil, err
	}
	return parseFound(thisOS, out), nil
}

// parseFound reads the lines "u:<id>|<where>|<problem>". A line that names
// no updater of that system, or one already read, is dropped.
func parseFound(osName, out string) []Found {
	var found []Found
	seen := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(l), "u:")
		if !ok {
			continue
		}
		parts := strings.SplitN(rest, "|", 3)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		u, known := UpdaterFor(osName, parts[0])
		if !known || seen[u.ID] {
			continue
		}
		seen[u.ID] = true
		found = append(found, Found{Updater: u, Where: clip(parts[1]), Problem: clip(parts[2])})
	}
	return found
}

func clip(s string) string {
	s = oneLine(s)
	if len(s) > 200 {
		s = wording.Cut(s, 200)
	}
	return s
}

// UpdatersTable is the snapshot table in which the updaters found on a
// computer travel with its inventory.
const UpdatersTable = "whitehat_updaters"

// FoundRows renders what Find found for a snapshot.
func FoundRows(found []Found) []map[string]string {
	rows := make([]map[string]string, 0, len(found))
	for _, f := range found {
		rows = append(rows, map[string]string{"id": f.ID, "where": f.Where, "problem": f.Problem})
	}
	return rows
}

// FoundFromRows reads those rows back, on the side that only has the
// inventory. They are that computer's word: a row that names no updater
// whitehat knows for its system is dropped, and the rest is cut to one short
// line each.
func FoundFromRows(osName string, rows []map[string]string) []Found {
	var b strings.Builder
	for i, r := range rows {
		if i >= len(Updaters) {
			break
		}
		b.WriteString("u:" + strings.NewReplacer("|", " ", "\n", " ", "\r", " ").Replace(r["id"]) + "|" +
			strings.NewReplacer("|", " ", "\n", " ", "\r", " ").Replace(r["where"]) + "|" +
			strings.NewReplacer("|", " ", "\n", " ", "\r", " ").Replace(r["problem"]) + "\n")
	}
	return parseFound(osName, b.String())
}
