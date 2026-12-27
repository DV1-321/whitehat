package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// A targeted fix acts on one named thing a finding pointed at: a service, a
// scheduled task or a startup entry that runs from a folder any user can
// write to. It differs from a Control in one way: the name comes from a
// finding, and so from data a host reported. That data is not trusted, so:
//   - the name must match the kind's pattern before anything runs;
//   - it reaches the command in an environment variable, never as text of the
//     command itself;
//   - the command is still compiled in, and it looks at the computer itself:
//     it only acts when the named thing exists there AND runs from such a
//     folder. A false or forged finding that names something else (the
//     antivirus service, say) gets the answer "skip" and nothing is changed;
//   - a fix only disables. It deletes nothing, and Undo puts it back.
//
// One fix goes further, because its owner asked for it in one press: it
// replaces a line of Python releases that gets no more Windows installers
// with the newest Python, and removes the old line (python-line). It removes
// only a Python installed for the person's own account, by that Python's own
// uninstaller, and only after the new one is installed and starts. It runs
// only as that person, without administrator rights (Kind.AsYou), and it
// cannot be undone (Undo is nil).

// Another installs an update that winget does not have yet, from the
// program's maker (node-line, Kind.Update): the newest Node.js of the
// installed line, from nodejs.org. Nothing of it comes from the finding but
// the line's number. The address is fixed here; the installer must match the
// checksum nodejs.org publishes and carry a valid signature of the OpenJS
// Foundation, and it is kept in a folder only administrators can write to
// from the download to the install. It removes nothing, and like every
// update it cannot be undone.

// Kind is one sort of targeted fix.
type Kind struct {
	ID    string
	Title string // with %s for the target
	Does  string // what the fix changes, in plain words
	Valid *regexp.Regexp
	Check string // prints ok, bad:<detail> or skip:<reason>; changes nothing
	Fix   string // may print "was:<state>", which Undo is given back, and "now:<what it left>"
	// Undo is nil for a fix whitehat cannot undo.
	Undo func(was string) string
	// AsYou: the fix works on what lives in the person's own folder, which
	// any program running as them can change, so it runs only as them,
	// without administrator rights: with them, such a program could take
	// them. Its command refuses them itself, and only a person's press starts
	// it, on the computer itself (fix.Plan.AsYou); a model never chooses it.
	AsYou bool
	// Update: the fix installs a newer release of a program that is there, as
	// an updater does. It takes nothing away, and it cannot be undone (Undo is
	// nil), so it needs no second press.
	Update bool
	// Minutes is how long the fix may take when it needs more than three
	// minutes.
	Minutes int
}

// Updates reports whether a fix of that kind installs an update (Kind.Update).
func Updates(kind string) bool {
	k, ok := KindByID(kind)
	return ok && k.Update
}

// AsYou reports whether a fix of that kind runs only as the person.
func AsYou(kind string) bool {
	k, ok := KindByID(kind)
	return ok && k.AsYou
}

// pyBundles finds the Python of one line of releases (WHITEHAT_TARGET, such
// as 3.12) that python.org's installer put there, by the installer's own entry
// in Windows' list of programs ("Python 3.12.10 (64-bit)"): installed for
// this account ($mine) and for every account ($all).
const pyBundles = `$n = $env:WHITEHAT_TARGET; $pat = '^Python ' + [regex]::Escape($n) + '\.\d+ \((\d+-bit|ARM64)\)$'; ` +
	`function Get-PyEntry($keys) { foreach ($k in $keys) { Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue | ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue } | Where-Object { "$($_.DisplayName)" -match $pat } } }; ` +
	`$mine = @(Get-PyEntry @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall')); ` +
	`$all = @(Get-PyEntry @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')); `

// pyFind returns the registration of an installed Python of a line ($t,
// such as 3.15) whose program is there (PEP 514), for this account or every
// account.
const pyFind = `function Find-Py($t) { foreach ($s in @($t, ($t + '-arm64'), ($t + '-32'))) { foreach ($r in @('HKCU:\Software\Python\PythonCore\', 'HKLM:\SOFTWARE\Python\PythonCore\')) { ` +
	`$ip = Get-ItemProperty -LiteralPath ($r + $s + '\InstallPath') -ErrorAction SilentlyContinue; if ($ip -and "$($ip.ExecutablePath)" -and (Test-Path -LiteralPath "$($ip.ExecutablePath)" -PathType Leaf)) { return $ip } } } }; `

// pyPath reads the account's own Path as it is written ($pv), and $ek, the
// key it is kept in.
const pyPath = `$pv = "$($ek.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))"; `

// pythonLine replaces one line of Python releases with the newest one winget
// offers. In order, and stopping at the first thing that is not as it should
// be:
//   - it refuses administrator rights (Kind.AsYou), and a Python installed
//     for every account, which it leaves to the person;
//   - it finds the newest line of plain releases (no alpha, beta or release
//     candidate) in winget's community source, as program-updates does, and
//     installs it for this account, unless it is there already;
//   - it runs the new Python and sees it answer with its version;
//   - only then it runs the old line's own uninstaller, quietly, from where
//     Windows' list of programs says it is;
//   - when the old Python was on the account's Path, the new one takes its
//     place there.
const pythonLine = `$ErrorActionPreference = 'Continue'; ` + isAdmin +
	`if ($adm) { throw 'whitehat changes a Python installed for your account only as you, without administrator rights: with them, a program that changed its files could take them. Press Fix this on whitehat''s page, which starts it that way' }; ` +
	pyBundles + pyFind +
	`if ($all.Count) { throw ('Python ' + $n + ' was installed for every account on this computer, and whitehat removes only a Python installed for your own account. Nothing was changed') }; ` +
	`if ($mine.Count) { ` +
	`$wsay = @(` + winget + `else { 'go' }); if ("$wsay" -ne 'go') { throw (("$wsay" -replace '^skip:', '') + '. Nothing was changed') }; ` +
	`$mn = [int]($n -split '\.')[1]; $best = 0; $seen = 0; ` +
	`foreach ($l in @(& $w search --id 'Python.Python.3.' --source winget --disable-interactivity --accept-source-agreements 2>$null)) { if ("$l" -match 'Python\.Python\.3\.') { $seen++ }; ` +
	`if ("$l" -match '(?<![\w.])Python\.Python\.3\.(\d{1,2})\s+3\.(\d{1,2})\.\d{1,3}(\s|$)' -and $Matches[1] -eq $Matches[2] -and [int]$Matches[1] -gt $best) { $best = [int]$Matches[1] } }; ` +
	`if (-not $seen) { throw ('winget could not look up Python (it ended with ' + $LASTEXITCODE + '); is this computer online? Nothing was changed') }; ` +
	`if ($best -le $mn) { throw ('winget offers no Python newer than ' + $n + '. Nothing was changed') }; $nl = '3.' + $best; ` +
	`$od = @(foreach ($s in @($n, ($n + '-arm64'), ($n + '-32'))) { $ip = Get-ItemProperty -LiteralPath ('HKCU:\Software\Python\PythonCore\' + $s + '\InstallPath') -ErrorAction SilentlyContinue; if ($ip -and "$($ip.'(default)')") { "$($ip.'(default)')".TrimEnd('\') } }); ` +
	`$want = @(foreach ($d in $od) { $d; ($d + '\Scripts') }); $ek = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true); ` + pyPath +
	`$had = @($pv -split ';' | Where-Object { $want -contains [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') }).Count -gt 0; ` +
	`$np = Find-Py $nl; if (-not $np) { & $w install --id ('Python.Python.' + $nl) --exact --source winget --scope user --silent --disable-interactivity --accept-source-agreements 2>$null | Out-Null; $code = $LASTEXITCODE; $np = Find-Py $nl; ` +
	`if (-not $np) { throw ('the newest Python, ' + $nl + ', did not install (winget ended with ' + $code + '). Python ' + $n + ' was left as it is') } }; ` +
	`$px = "$($np.ExecutablePath)"; $ver = "$(& $px -c 'import sys; print(sys.version.split()[0])' 2>$null)".Trim(); ` +
	`if ($ver -notmatch ('^3\.' + $best + '\.\d+$')) { throw ('Python ' + $nl + ' is installed but does not start. Python ' + $n + ' was left as it is') }; ` +
	`foreach ($b in $mine) { $exe = "$($b.BundleCachePath)"; if (-not $exe -and "$($b.QuietUninstallString)" -match '^"([^"]+)"') { $exe = $Matches[1] }; ` +
	`if (-not $exe -or (Split-Path -Leaf $exe) -notmatch '^python-3\.\d{1,2}\.\d{1,3}(-amd64|-arm64)?\.exe$' -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw ('the uninstaller of ' + $b.DisplayName + ' is not where Windows says it is. Python ' + $ver + ' is installed; remove the old one in Settings, Apps, Installed apps') }; ` +
	`$pr = Start-Process -FilePath $exe -ArgumentList '/uninstall', '/quiet' -Wait -PassThru -WindowStyle Hidden; ` +
	`if (@(0, 1641, 3010) -notcontains $pr.ExitCode) { throw ('removing ' + $b.DisplayName + ' ended with ' + $pr.ExitCode + '. Python ' + $ver + ' is installed next to it; remove the old one in Settings, Apps, Installed apps') } }; ` +
	`if ($had) { ` + pyPath + `$mp = [Environment]::GetEnvironmentVariable('Path', 'Machine'); $nd = "$($np.'(default)')".TrimEnd('\'); ` +
	`$on = @(@($pv -split ';') + @("$mp" -split ';') | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') }); $add = @(@(($nd + '\Scripts'), $nd) | Where-Object { $on -notcontains $_ }); ` +
	`if ($add.Count) { $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString; if ($ek.GetValueNames() -contains 'Path') { $kind = $ek.GetValueKind('Path') }; ` +
	`$ek.SetValue('Path', ((@($add | ForEach-Object { $_ + '\' }) + @($pv -split ';' | Where-Object { $_ })) -join ';'), $kind); [Environment]::SetEnvironmentVariable('WHITEHAT_PATH_CHANGED', $null, 'User') } }; ` +
	`'now:Python ' + $ver + ' is installed in its place' }`

// nodeFind sets $ne to the versions of Node.js of one line (WHITEHAT_TARGET,
// such as 24) that nodejs.org's installer put there for the whole computer,
// by the installer's own entry in Windows' list of programs, $cur to the one
// version when there is exactly one, and $x64: whether this is a 64-bit
// Intel or AMD computer, the only kind this fix installs for.
const nodeFind = `$n = $env:WHITEHAT_TARGET; $ne = @(); ` +
	`$bk = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64).OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'); ` +
	`if ($bk) { foreach ($s in $bk.GetSubKeyNames()) { $k = $bk.OpenSubKey($s); if ($k -and "$($k.GetValue('DisplayName'))" -ceq 'Node.js' -and "$($k.GetValue('DisplayVersion'))" -match ('^' + $n + '\.\d{1,3}\.\d{1,3}$') -and "$($k.GetValue('WindowsInstaller'))" -eq '1') { $ne += "$($k.GetValue('DisplayVersion'))" } } }; ` +
	`$cur = if ($ne.Count -eq 1) { $ne[0] } else { '' }; ` +
	`$x64 = [Environment]::Is64BitOperatingSystem -and @(Get-CimInstance Win32_Processor | Where-Object { $_.Architecture -ne 9 }).Count -eq 0; `

// nodeAsk asks nodejs.org for the newest release of that line: $new, and
// $sha, the SHA-256 checksum nodejs.org publishes for its 64-bit installer.
// It reads one small list, over TLS, from an address fixed here.
const nodeAsk = `[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; ` +
	`$base = 'https://nodejs.org/dist/latest-v' + $n + '.x/'; $wc = New-Object Net.WebClient; ` +
	`try { $sums = $wc.DownloadString($base + 'SHASUMS256.txt') } catch { throw ('nodejs.org could not be asked for the newest Node.js ' + $n + ' (' + $_.Exception.Message + '); is this computer online?') }; ` +
	`$new = ''; $sha = ''; foreach ($l in @($sums -split '\r?\n')) { if ($l.Trim() -cmatch ('^([0-9a-f]{64})\s+node-v(' + $n + '\.\d{1,3}\.\d{1,3})-x64\.msi$')) { $sha = $Matches[1]; $new = $Matches[2] } }; ` +
	`if (-not $new) { throw ('nodejs.org lists no Windows installer of Node.js ' + $n) }; `

// nodeLine installs that release over the one that is there. In order, and
// stopping at the first thing that is not as it should be: it makes a folder
// only administrators and the system can write to, downloads the installer
// into it, compares its SHA-256 with the published one, has Windows check its
// signature and reads who signed it, and only then runs Windows' own
// installer on it, quietly. The folder is removed afterwards.
const nodeLine = nodeFind + isAdmin +
	`if (-not $adm) { throw 'installing Node.js for the whole computer needs administrator rights' }; ` +
	`if (-not $cur -or -not $x64) { throw 'Node.js is not as the check saw it. Nothing was changed' }; ` + nodeAsk +
	`if ([version]$new -le [version]$cur) { throw ('nodejs.org has nothing newer than Node.js ' + $cur + '. Nothing was changed') }; ` +
	`$d = Join-Path ([Environment]::GetFolderPath('Windows')) ('Temp\whitehat-node-' + [guid]::NewGuid().ToString('N')); ` +
	`$sec = New-Object Security.AccessControl.DirectorySecurity; $sec.SetSecurityDescriptorSddlForm('O:BAG:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'); [void][IO.Directory]::CreateDirectory($d, $sec); ` +
	`try { $msi = Join-Path $d ('node-v' + $new + '-x64.msi'); ` +
	`try { $wc.DownloadFile($base + 'node-v' + $new + '-x64.msi', $msi) } catch { throw ('the installer of Node.js ' + $new + ' could not be downloaded from nodejs.org (' + $_.Exception.Message + '). Nothing was changed') }; ` +
	`if ("$((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash)" -ne $sha) { throw ('the installer of Node.js ' + $new + ' does not match the checksum nodejs.org publishes for it. Nothing was changed') }; ` +
	`$sig = Get-AuthenticodeSignature -LiteralPath $msi; $who = "$($sig.SignerCertificate.Subject)"; ` +
	`if ("$($sig.Status)" -ne 'Valid' -or $who -notmatch '(^|, )CN=OpenJS Foundation(, |$)' -or $who -notmatch '(^|, )O=OpenJS Foundation(, |$)') { throw ('the installer of Node.js ' + $new + ' does not carry a valid signature of the OpenJS Foundation, Node.js''s maker. Nothing was changed') }; ` +
	`$pr = Start-Process -FilePath (Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe') -ArgumentList ('/i "' + $msi + '" /qn /norestart') -Wait -PassThru -WindowStyle Hidden; ` +
	`if (@(0, 1641, 3010) -notcontains $pr.ExitCode) { throw ('the installer of Node.js ' + $new + ' ended with ' + $pr.ExitCode + '. Node.js ' + $cur + ' is as it was') }; ` +
	`'now:Node.js ' + $new + ' is installed' + $(if ($pr.ExitCode -ne 0) { '; restart Windows to finish, because a program was using Node.js' } else { '' }) ` +
	`} finally { try { [IO.Directory]::Delete($d, $true) } catch { } }`

// loose matches a program path in a folder any user can write to. It is the
// PowerShell twin of assess.UserFolderService and assess.RunsFromTemp.
const loose = `'(?i)\\(appdata|temp|tmp|downloads)\\|\\users\\public\\|%(temp|tmp|appdata|localappdata)%'`

const (
	findService = `$n = $env:WHITEHAT_TARGET; $s = @(Get-CimInstance Win32_Service | Where-Object { $_.Name -eq $n -or $_.DisplayName -eq $n }); `
	findTask    = `$n = $env:WHITEHAT_TARGET; $t = @(Get-ScheduledTask | Where-Object { ($_.TaskPath + $_.TaskName) -eq $n }); `
	// A startup entry is a value under a Run key. Windows (Task Manager,
	// Settings) disables one by writing a marker under StartupApproved, and
	// leaves the entry itself in place; this does the same.
	findStartup = `$k, $v = $env:WHITEHAT_TARGET -split '\|', 2; $run = 'Registry::' + $k; ` +
		`$ap = 'Registry::' + ($k -replace '(?i)\\CurrentVersion\\Run$', '\CurrentVersion\Explorer\StartupApproved\Run'); ` +
		`$p = Get-ItemProperty -LiteralPath $run -Name $v -ErrorAction SilentlyContinue; $cmd = if ($p) { "$($p.$v)" } else { '' }; ` +
		`$a = Get-ItemProperty -LiteralPath $ap -Name $v -ErrorAction SilentlyContinue; $b = if ($a) { $a.$v } else { $null }; $off = [bool]($b -and ($b[0] -band 1)); ` +
		`$dated = [bool]($b -and $b.Count -ge 12 -and @($b[4..11] | Where-Object { $_ }).Count); `
	// The marker is the one Task Manager writes: 3 and the time it was
	// switched off, or 2 and no time for on. Windows looks at the first byte
	// only; osquery, and so whitehat's own inventory, counts an entry as off
	// only when the time is there too.
	markStartup = `if (-not (Test-Path -LiteralPath $ap)) { New-Item -Path $ap -Force | Out-Null }; Set-ItemProperty -LiteralPath $ap -Name $v -Type Binary -Value `
	markOff     = markStartup + `([byte[]](@(3, 0, 0, 0) + [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc())))`
	markOn      = markStartup + `([byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))`
)

// The sign-in notice whitehat sets. The words are fixed here; a person who
// wants other words sets them by hand (Local Security Policy).
const (
	NoticeTitle = "Private system"
	NoticeText  = "Private system. Authorised use only. Activity is logged."
	findNotice  = `$k = ` + uacKey + `; $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; $now = if ($p -and "$($p.legalnoticetext)" -match '[\p{L}\p{N}]') { "$($p.legalnoticetext)".Trim() } else { '' }; `
	setNotice   = `Set-ItemProperty -LiteralPath $k -Name legalnoticecaption -Value '%s'; Set-ItemProperty -LiteralPath $k -Name legalnoticetext -Value '%s'`
)

// serviceStart maps what Windows reports as a service's start mode to the
// fixed command that restores it. Only these two can be restored.
var serviceStart = map[string]string{"Auto": "Automatic", "Manual": "Manual"}

// Kinds is the whole list of targeted fixes (Windows; see Supported).
var Kinds = []Kind{
	{
		ID: "service-disable", Title: "Disable the service %s",
		Does:  "sets the service's start type to Disabled and stops it. The program file is left where it is.",
		Valid: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._$()+-]{0,99}$`),
		Check: findService + `if ($s.Count -ne 1) { 'skip:there is no single service of that name on this computer' } ` +
			`elseif ($s[0].StartMode -eq 'Disabled') { 'ok' } ` +
			`elseif ($s[0].PathName -notmatch ` + loose + `) { 'skip:it does not run from a temporary or per-user folder (' + $s[0].PathName + '), so whitehat leaves it alone' } ` +
			`else { 'bad:start type ' + $s[0].StartMode + ', runs ' + $s[0].PathName }`,
		Fix: findService + `if ($s.Count -ne 1 -or $s[0].PathName -notmatch ` + loose + `) { throw 'the service is not as the check saw it' }; ` +
			`'was:' + $s[0].StartMode; Set-Service -Name $s[0].Name -StartupType Disabled; Stop-Service -Name $s[0].Name -Force -ErrorAction SilentlyContinue`,
		Undo: func(was string) string {
			mode, ok := serviceStart[was]
			if !ok {
				return ""
			}
			return findService + `if ($s.Count -ne 1) { throw 'there is no single service of that name' }; Set-Service -Name $s[0].Name -StartupType ` + mode
		},
	},
	{
		ID: "task-disable", Title: "Disable the scheduled task %s",
		Does:  "disables the scheduled task, as Task Scheduler's Disable does. The task and its program are left in place.",
		Valid: regexp.MustCompile(`^\\[A-Za-z0-9 ._{}()\\-]{1,200}$`),
		Check: findTask + `if ($t.Count -ne 1) { 'skip:there is no scheduled task of that name on this computer' } ` +
			`elseif ("$($t[0].State)" -eq 'Disabled') { 'ok' } ` +
			`else { $x = (@($t[0].Actions | ForEach-Object { "$($_.Execute) $($_.WorkingDirectory)" }) -join '; '); ` +
			`if ($x -notmatch ` + loose + `) { 'skip:it does not run from a temporary or per-user folder (' + $x + '), so whitehat leaves it alone' } else { 'bad:enabled, runs ' + $x } }`,
		// The fix looks again, as the one for a service does: between the
		// check and this, the task may have been given another program.
		Fix: findTask + `$x = if ($t.Count -eq 1) { (@($t[0].Actions | ForEach-Object { "$($_.Execute) $($_.WorkingDirectory)" }) -join '; ') } else { '' }; ` +
			`if ($t.Count -ne 1 -or $x -notmatch ` + loose + `) { throw 'the task is not as the check saw it' }; $t[0] | Disable-ScheduledTask | Out-Null`,
		Undo: func(string) string {
			return findTask + `if ($t.Count -ne 1) { throw 'there is no scheduled task of that name' }; $t[0] | Enable-ScheduledTask | Out-Null`
		},
	},
	{
		ID: "startup-disable", Title: "Disable the startup entry %s",
		Does:  "marks the startup entry as disabled, as Task Manager's Startup apps does. The entry and its program are left in place.",
		Valid: regexp.MustCompile(`(?i)^HKEY_(USERS\\S-1-[0-9-]{1,80}|LOCAL_MACHINE)\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\|[A-Za-z0-9][A-Za-z0-9 ._{}()+-]{0,99}$`),
		// An entry marked off without the time (as whitehat before 0.3.55
		// did) is off for Windows but reads as on in the inventory, so it is
		// marked again.
		Check: findStartup + `if (-not $cmd) { 'skip:there is no startup entry of that name on this computer' } elseif ($off -and $dated) { 'ok' } ` +
			`elseif ($cmd -notmatch ` + loose + `) { 'skip:it does not run from a temporary or per-user folder (' + $cmd + '), so whitehat leaves it alone' } ` +
			`elseif ($off) { 'bad:marked as disabled without the time Task Manager writes with it, so the inventory still reads it as enabled' } else { 'bad:enabled, runs ' + $cmd }`,
		// An entry that was off already (marked without the time) is only
		// marked again. Undo must not switch that one on: it was not on
		// before whitehat came.
		Fix: findStartup + `if (-not $cmd -or $cmd -notmatch ` + loose + `) { throw 'the startup entry is not as the check saw it' }; ` +
			`'was:' + $(if ($off) { 'off' } else { 'on' }); ` + markOff,
		Undo: func(was string) string {
			if was == "off" {
				return `throw 'this startup entry was switched off before whitehat marked it, so there is nothing to switch back on. To switch it on yourself: Task Manager, Startup apps'`
			}
			return findStartup + `if (-not $cmd) { throw 'there is no startup entry of that name any more' }; ` + markOn
		},
	},
	{
		// Not about a named thing: the only target is "default", the words
		// above. It never replaces a notice that is already there, and Undo
		// only clears the one whitehat set.
		ID: "signin-notice", Title: "Show a warning notice before sign-in (%s wording)",
		Does: "sets the notice Windows shows before sign-in to the title \"" + NoticeTitle + "\" and the text \"" + NoticeText +
			"\". From then on everyone who signs in at this computer must press OK on it first.",
		Valid: regexp.MustCompile(`^default$`),
		Check: findNotice + `if ($now) { 'ok' } else { 'bad:no notice is shown before sign-in' }`,
		Fix:   findNotice + `if ($now) { throw 'a notice is already set; whitehat does not replace it' }; ` + fmt.Sprintf(setNotice, NoticeTitle, NoticeText),
		Undo: func(string) string {
			return findNotice + `if ($now -ne '` + NoticeText + `') { throw 'the notice is not the one whitehat set; change it by hand' }; ` + fmt.Sprintf(setNotice, "", "")
		},
	},
	{
		// The target is a line of releases (3.12), never a name or a path:
		// the command finds the Python of that line on the computer itself.
		ID: "python-line", Title: "Install the newest Python and remove Python %s",
		Does: "installs the newest Python for your account with winget, the package manager that comes with Windows, checks that it starts, and only then removes the old Python with its own uninstaller. " +
			"If the old one was on your Path, the new one takes its place there. Projects set up with the old Python (virtual environments, packages installed with pip) need setting up again with the new one. whitehat cannot put the old Python back.",
		Valid: regexp.MustCompile(`^3\.[0-9]{1,2}$`),
		Check: pyBundles + `if ($all.Count) { 'skip:Python ' + $n + ' was installed for every account on this computer, and whitehat removes only a Python installed for your own account. Install the newest Python from python.org, then remove Python ' + $n + ' in Settings, Apps, Installed apps' } ` +
			`elseif ($mine.Count) { 'bad:' + ((@($mine) | ForEach-Object { $_.DisplayName }) -join ', ') + ' is installed' } else { 'ok' }`,
		Fix:     pythonLine,
		AsYou:   true,
		Minutes: 20,
	},
	{
		// The target is a line of releases (24), never a name or a path: the
		// command finds the Node.js of that line on the computer itself.
		ID: "node-line", Title: "Update Node.js %s with nodejs.org's own installer",
		Does: "asks nodejs.org, Node.js's maker, for the newest release of the same line, downloads its installer, checks it against the checksum nodejs.org publishes and that it carries a valid signature of the OpenJS Foundation, and installs it over the Node.js that is there. " +
			"winget's list often has a new Node.js days later. A program that is running Node.js keeps the old one until it is restarted. Only a Node.js installed for the whole computer by nodejs.org's installer is updated this way.",
		Valid: regexp.MustCompile(`^[0-9]{1,2}$`),
		Check: nodeFind + `if (-not $ne.Count) { 'skip:no Node.js ' + $n + ' installed for the whole computer by nodejs.org''s installer was found here; update it the way it was installed' } ` +
			`elseif (-not $cur) { 'skip:more than one Node.js ' + $n + ' is installed for the whole computer, so whitehat leaves them alone' } ` +
			`elseif (-not $x64) { 'skip:whitehat updates Node.js this way only on 64-bit Intel and AMD computers; get the installer from nodejs.org' } ` +
			`else { ` + nodeAsk + `if ([version]$new -gt [version]$cur) { 'bad:Node.js ' + $cur + ' is installed, and nodejs.org has ' + $new } else { 'ok' } }`,
		Fix:     nodeLine,
		Update:  true,
		Minutes: 15,
	},
}

// KindByID returns one kind of targeted fix.
func KindByID(id string) (Kind, bool) {
	for _, k := range Kinds {
		if k.ID == id {
			return k, true
		}
	}
	return Kind{}, false
}

// Ongoing reports whether a fix is one that installs what makers keep
// publishing (Control.Repeats), offered for only part of a finding (partial):
// winget for the programs a finding names. Such a finding stays after the fix
// for what the fix cannot do, so its being there again says nothing against
// the fix, and an owner's "expected" on it is about what is left, not a
// reason to stop the updates.
func Ongoing(kind, target string, partial bool) bool {
	if kind != "control" || !partial {
		return false
	}
	for _, c := range Controls {
		if c.ID == target {
			return c.Repeats
		}
	}
	return false
}

// Describe says what a fix would do, for the confirmation a person reads. It
// is an error when whitehat has no such fix or the target does not look as
// that kind's targets must.
func Describe(kind, target string) (title, does string, err error) {
	if kind == "control" {
		for _, c := range Controls {
			if c.ID == target && !c.NeedsTarget && c.OS == "" {
				return c.Title, c.DoesText(), nil
			}
		}
		return "", "", fmt.Errorf("whitehat has no protection called %q that it can fix this way", target)
	}
	k, ok := KindByID(kind)
	if !ok {
		return "", "", fmt.Errorf("whitehat has no fix of kind %q", kind)
	}
	if !k.Valid.MatchString(target) {
		return "", "", fmt.Errorf("%q is not a name whitehat will pass to the %s fix", target, kind)
	}
	shown := target
	if i := strings.LastIndex(target, "|"); i >= 0 {
		shown = target[i+1:] + " (" + target[:i] + ")"
	}
	return fmt.Sprintf(k.Title, shown), "It " + k.Does, nil
}

// DoesText is what the fix of c does, in words: its own Does, or a sentence
// that fits every protection whose title already says it.
func (c Control) DoesText() string {
	switch {
	case c.Does != "":
		return c.Does
	case c.Undo != "":
		return "It puts this right with a fixed command of whitehat's own, which can be undone."
	}
	return "It puts this right with a fixed command of whitehat's own."
}

// Undoable reports whether whitehat can reverse a fix of this kind and
// target. An update that was installed cannot be.
func Undoable(kind, target string) bool {
	if kind == "control" {
		for _, c := range Controls {
			if c.ID == target {
				return c.Undo != ""
			}
		}
		return false
	}
	k, ok := KindByID(kind)
	return ok && k.Undo != nil
}

// Lasting says, in words that can follow "Every change is written to the
// log.", why whitehat cannot reverse a fix of this kind and target. Empty:
// it can.
func Lasting(kind, target string) string {
	if Undoable(kind, target) {
		return ""
	}
	if kind == "control" {
		for _, c := range Controls {
			if c.ID == target && c.Safe {
				return "a protection it switches on stays on until you switch it off yourself"
			}
			if c.ID == target {
				return "an update, once installed, stays: whitehat cannot take it back"
			}
		}
	}
	if Updates(kind) {
		return "an update, once installed, stays: whitehat cannot take it back"
	}
	return "whitehat cannot undo it"
}

// Command is the exact command a fix runs, for a person who asks to read it
// (whitehat fix -commands). A targeted fix gets its target in the variable
// WHITEHAT_TARGET, never inside the command.
func Command(kind, target string) string {
	if kind == "control" {
		for _, c := range Controls {
			if c.ID == target {
				return c.Fix
			}
		}
		return ""
	}
	if k, ok := KindByID(kind); ok {
		return "$env:WHITEHAT_TARGET = '" + strings.ReplaceAll(target, "'", "''") + "'; " + k.Fix
	}
	return ""
}

// ApplyOne carries out one fix a finding offered: a control from the
// catalogue or a targeted fix. where names the computer, for the log.
func ApplyOne(ctx context.Context, run Runner, kind, target, where string, opt Options) Result {
	if _, _, err := Describe(kind, target); err != nil {
		return Result{Control: Control{ID: kind}, State: "error", Detail: err.Error()}
	}
	if kind == "control" {
		o := opt
		o.Only, o.Target, o.Where, o.one = []string{target}, "", where, true
		for _, r := range Apply(ctx, run, o) {
			if r.ID == target {
				return r
			}
		}
		return Result{Control: Control{ID: target}, State: "error", Detail: "the protection was not checked"}
	}
	k, _ := KindByID(kind)
	c := Control{ID: kind, Title: fmt.Sprintf(k.Title, target), Check: k.Check, Fix: k.Fix}
	if k.Undo != nil {
		defer Hold(ctx)()
	}
	r := check(ctx, run, c, target)
	if r.State == "bad" && opt.alone() {
		if at, ok := LoadUndone(opt.LogDir).Leaves(!opt.Away, where, kind, target); ok {
			r.State, r.Detail = "left", r.Detail+"; left as it is: "+TookBack(at)
			return r
		}
	}
	if r.State != "bad" {
		if r.State == "ok" {
			// Already as the fix would leave it: worth a line, so the page
			// can stop showing the finding as open (see Settled).
			appendLog(opt.LogDir, logEntry{At: opt.Now, ID: kind, Target: target, Where: where, Action: "fix", Outcome: "already", Mode: opt.Mode, Finding: opt.Finding, Local: !opt.Away})
		}
		return r
	}
	was := r.Detail
	fctx := ctx
	if k.Minutes > 0 {
		fctx = context.WithValue(ctx, minutesKey{}, k.Minutes)
	}
	out, err := run(fctx, k.Fix, target)
	prior, now := fixSaid(out)
	if err != nil {
		r.State, r.Detail = "failed", was+"; the fix failed: "+failWords(err)
	} else if again := check(ctx, run, c, target); again.State == "ok" {
		r.State, r.Detail = "fixed", "was: "+was+now
	} else {
		r.State, r.Detail = "failed", was+"; the fix ran but the check still says: "+again.Detail
	}
	appendLog(opt.LogDir, logEntry{At: opt.Now, ID: kind, Target: target, Where: where, Was: prior, Action: "fix", Outcome: r.State, Detail: r.Detail, Mode: opt.Mode, Finding: opt.Finding, Local: !opt.Away})
	return r
}

// UndoOne reverses the last targeted fix the log shows whitehat made to that
// target on that computer.
func UndoOne(ctx context.Context, run Runner, kind, target, where string, opt Options) error {
	k, ok := KindByID(kind)
	if !ok || !k.Valid.MatchString(target) {
		return fmt.Errorf("whitehat has no fix %s for %q to undo", kind, target)
	}
	if k.Update {
		return fmt.Errorf("whitehat cannot undo this: an update, once installed, stays. If something needs the release that was there before, install that one from its maker")
	}
	if k.Undo == nil {
		return fmt.Errorf("whitehat cannot undo this: what it removed is gone. If something still needs it, install it again from its maker")
	}
	defer Hold(ctx)()
	e, ok := lastTargeted(opt.LogDir, kind, target, where)
	if !ok {
		return fmt.Errorf("%s does not show that whitehat made that fix on %s, so there is nothing of its own to undo", LogWords, where)
	}
	command := k.Undo(e.Was)
	if command == "" {
		return fmt.Errorf("the log does not say how %q was set before, so whitehat cannot put it back; set it by hand", target)
	}
	_, err := run(ctx, command, target)
	outcome := "undone"
	if err != nil {
		outcome = "undo failed"
	}
	appendLog(opt.LogDir, logEntry{At: opt.Now, ID: kind, Target: target, Where: where, Action: "undo", Outcome: outcome, Mode: opt.Mode, Local: !opt.Away})
	return err
}

// fixSaid reads what a fix printed: how things were before it ("was:"), for
// Undo, and what it left in their place ("now:"), for the person.
func fixSaid(out string) (prior, now string) {
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "was:"); ok {
			prior = v
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "now:"); ok {
			now = "; now: " + oneLine(v)
		}
	}
	return prior, now
}

// failWords is what a failed command said, without the exit status before it
// and the place in the command PowerShell adds after a thrown message.
func failWords(err error) string {
	s := err.Error()
	if rest, ok := strings.CutPrefix(s, "exit status "); ok {
		if _, after, found := strings.Cut(rest, ": "); found {
			s = after
		}
	}
	if i := strings.Index(s, "At line:"); i > 0 {
		s = s[:i]
	}
	return oneLine(s)
}

// Settled reports whether the log shows that one fix of a finding holds on
// that host: the last entry about it, later than since, is a fix that the
// check afterwards confirmed (or that found nothing left to do), and it was
// not undone; an undo that did not work changed nothing. since is when the host was last collected: an older entry says
// nothing, because the newer inventory speaks for itself.
func Settled(dir, where, kind, target string, since time.Time) (time.Time, bool) {
	b, err := readLog(dir, false)
	if err != nil {
		return time.Time{}, false
	}
	id, tg := kind, target
	if kind == "control" {
		id, tg = target, ""
	}
	var at time.Time
	ok := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == id && e.Target == tg && !e.failedUndo() && (e.Where == where || (e.Action == "undo" && e.Where == "")) {
			at, ok = e.At, e.Action == "fix" && (e.Outcome == "fixed" || e.Outcome == "already") && e.At.After(since)
		}
	}
	return at, ok
}

// NothingNewer reports whether each of these updaters (controls, by ID), the
// last time the log speaks of it on that host, found nothing to install: its
// own check said everything was up to date, so nothing ran. Every one of those
// entries must be later than since. It gives the newest of their times. An
// updater that installed something, failed, was stuck or was undone after
// that, or that the log does not name since then, makes it false: then
// nothing says that there is nothing newer.
func NothingNewer(dir, where string, ids []string, since time.Time) (time.Time, bool) {
	if len(ids) == 0 {
		return time.Time{}, false
	}
	b, err := readLog(dir, false)
	if err != nil {
		return time.Time{}, false
	}
	last := map[string]logEntry{}
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.Target == "" && (e.Where == where || (e.Action == "undo" && e.Where == "")) {
			last[e.ID] = e
		}
	}
	var newest time.Time
	for _, id := range ids {
		e, ok := last[id]
		if !ok || e.Action != "fix" || e.Outcome != "already" || !e.At.After(since) {
			return time.Time{}, false
		}
		if e.At.After(newest) {
			newest = e.At
		}
	}
	return newest, true
}

// Looked reports whether the last time the log speaks of one targeted fix on
// that host, later than since, its own check found nothing to do: for a fix
// that installs an update (Kind.Update), that its maker has nothing newer.
func Looked(dir, where, kind, target string, since time.Time) (time.Time, bool) {
	b, err := readLog(dir, false)
	if err != nil {
		return time.Time{}, false
	}
	var last logEntry
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == kind && e.Target == target && e.Where == where {
			last, found = e, true
		}
	}
	if !found || last.Action != "fix" || last.Outcome != "already" || !last.At.After(since) {
		return time.Time{}, false
	}
	return last.At, true
}

func lastTargeted(dir, kind, target, where string) (logEntry, bool) {
	// An undo with administrator rights goes only by what such a run wrote.
	b, err := readLog(dir, elevated())
	if err != nil {
		return logEntry{}, false
	}
	var last logEntry
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		var e logEntry
		// A press that found it already done changed nothing, and neither did an
		// undo that failed: the fix before it is still the one to undo.
		if json.Unmarshal([]byte(line), &e) == nil && e.ID == kind && e.Target == target && e.Where == where && e.changed() {
			last, found = e, e.Action == "fix" && e.Outcome == "fixed"
		}
	}
	return last, found
}
