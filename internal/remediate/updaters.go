package remediate

// The pieces of PowerShell that the updaters choco-updates, scoop-updates and
// maker-updates share (see Controls). Each sets $ErrorActionPreference to
// Continue first: these tools write progress and warnings to their error
// stream, and Local runs every command with Stop, under which Windows
// PowerShell turns the first such line into a failure. Whether a tool worked
// is read from what it says and from the check that follows, never from that
// stream.

// isAdmin sets $adm: whether the command runs with administrator rights (an
// elevated prompt, or the scheduled task, which has them).
const isAdmin = `$adm = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); `

// chocoAt sets $c to Chocolatey's choco.exe, or $null, and $cw to the parts
// of Chocolatey's folder that an account other than the system,
// administrators and TrustedInstaller can change.
//
// The folder is the one the machine's environment in the registry names; the
// account's own variables, which any program running as you can change, are
// not read, and there is no default: where Chocolatey is not installed, a
// choco.exe in the shared application data folder may have been put there by
// any account. Whitehat runs Chocolatey with administrator rights, and
// Chocolatey runs the scripts of its packages, so the folder, its program,
// its helpers, its settings (which name the package sources) and the
// packages' own folder must be changeable by administrators only; when one is
// not, whitehat does not run it. Chocolatey's installer sets the folder so
// itself. choco.exe itself takes its folder from the variable
// ChocolateyInstall, which the account's own environment may set to another;
// for this command it is set to the machine's.
const chocoAt = `$ErrorActionPreference = 'Continue'; $c = $null; $cw = @(); ` +
	`$cr = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name ChocolateyInstall -ErrorAction SilentlyContinue).ChocolateyInstall; ` +
	`if ($cr -and (Test-Path -LiteralPath (Join-Path $cr 'bin\choco.exe'))) { $c = Join-Path $cr 'bin\choco.exe'; $env:ChocolateyInstall = $cr; ` +
	`$okSid = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'); $sid = [Security.Principal.SecurityIdentifier]; ` +
	`foreach ($p in @($cr) + @('bin', 'bin\choco.exe', 'choco.exe', 'lib', 'helpers', 'extensions', 'config', 'config\chocolatey.config', 'tools' | ForEach-Object { Join-Path $cr $_ })) { ` +
	`if (-not (Test-Path -LiteralPath $p)) { continue }; $acl = Get-Acl -LiteralPath $p -ErrorAction SilentlyContinue; ` +
	`if (-not $acl) { $cw += $p + ' (its permissions could not be read)'; continue }; ` +
	`if ($okSid -notcontains $acl.GetOwner($sid).Value) { $cw += $p + ' (its owner)'; continue }; ` +
	`if (@($acl.GetAccessRules($true, $true, $sid) | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0046) -and -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and ($okSid -notcontains $_.IdentityReference.Value) }).Count) { $cw += $p } } }; ` +
	`$cwSaid = 'Chocolatey''s folder can be changed by accounts that are not administrators (' + ((@($cw) | Select-Object -First 2) -join '; ') + '), so whitehat does not run it with administrator rights; Chocolatey''s installer sets the folder to administrators only'; `

// chocoRows sets $pk to the packages Chocolatey's own listing says are out of
// date and not pinned. The listing asks the package source. Chocolatey exits
// with 0 also when it could not reach the source, and then lists nothing, so
// what it says is read: a source it could not reach, or an exit code that is
// neither "none" (0) nor "some" (2, where enhanced exit codes are on), means
// it could not ask, and that is said instead of "ok".
const chocoRows = `$o = @(@(& $c outdated --limit-output --ignore-pinned --ignore-unfound 2>&1) | ForEach-Object { "$_".Trim() }); $code = $LASTEXITCODE; ` +
	`$srcErr = @($o | Where-Object { $_ -match 'unable to (connect to|load the service index for) source|not able to contact source|error retrieving packages from source' }); ` +
	`if ($srcErr.Count) { throw ('Chocolatey could not reach its package source: ' + $srcErr[0]) }; ` +
	`if ($code -ne 0 -and $code -ne 2) { throw ('Chocolatey could not list what is out of date (exit ' + $code + '): ' + ((@($o | Where-Object { $_ }) | Select-Object -Last 1) -join '')) }; ` +
	`$pk = @($o | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]*\|[^|]+\|[^|]+\|false$' } | ForEach-Object { ($_ -split '\|')[0] }); `

// scoopAt sets $s to scoop's own script, in the account's scoop folder.
const scoopAt = `$ErrorActionPreference = 'Continue'; ` +
	`$sh = if ($env:SCOOP) { $env:SCOOP } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) 'scoop' }; $s = Join-Path $sh 'apps\scoop\current\bin\scoop.ps1'; `

// scoopRows sets $pk to the programs scoop's lists, as they are now, have
// another version of, and $lu to when scoop last refreshed those lists (its
// setting last_update), or $null. It reads scoop's own files and runs none
// of scoop's code, as "scoop status -l" would compare them: for each program
// the version in apps\<name>\current\scoop-manifest.json against the one in
// the manifest of the bucket scoop-install.json names. (Older scoop
// wrote manifest.json and install.json; those are read where the new ones
// are missing, as scoop itself does.) A program scoop holds at its version
// ("scoop hold") is left out, as scoop leaves it.
const scoopRows = `$cf = Join-Path $(if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.config' }) 'scoop\config.json'; ` +
	`$lu = $null; try { $lu = (Get-Content -LiteralPath $cf -Raw -ErrorAction Stop | ConvertFrom-Json).last_update } catch { }; ` +
	`if ($lu -and $lu -isnot [DateTime]) { try { $lu = [DateTime]::Parse("$lu", [Globalization.CultureInfo]::InvariantCulture) } catch { $lu = $null } }; ` +
	`$bk = Join-Path $sh 'buckets'; $pk = @(); ` +
	`foreach ($a in @(Get-ChildItem -LiteralPath (Join-Path $sh 'apps') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'scoop' })) { ` +
	`$cur = Join-Path $a.FullName 'current'; ` +
	`$mf = Join-Path $cur 'scoop-manifest.json'; if (-not (Test-Path -LiteralPath $mf)) { $mf = Join-Path $cur 'manifest.json' }; ` +
	`$nf = Join-Path $cur 'scoop-install.json'; if (-not (Test-Path -LiteralPath $nf)) { $nf = Join-Path $cur 'install.json' }; ` +
	`try { $iv = (Get-Content -LiteralPath $mf -Raw -ErrorAction Stop | ConvertFrom-Json).version; $ij = Get-Content -LiteralPath $nf -Raw -ErrorAction Stop | ConvertFrom-Json } catch { continue }; ` +
	`if ($ij.hold -or -not $ij.bucket -or "$($ij.bucket)" -notmatch '^[A-Za-z0-9._-]+$') { continue }; ` +
	`$m = Join-Path $bk ($ij.bucket + '\bucket\' + $a.Name + '.json'); if (-not (Test-Path -LiteralPath $m)) { $m = Join-Path $bk ($ij.bucket + '\' + $a.Name + '.json') }; ` +
	`try { $lv = (Get-Content -LiteralPath $m -Raw -ErrorAction Stop | ConvertFrom-Json).version } catch { continue }; ` +
	`if ($lv -and $iv -and "$lv" -ne "$iv") { $pk += $a.Name } }; `

// youSaid is why an updater of the account's own folder was not run: the
// command had administrator rights (see Control.You). It is a PowerShell
// string.
const youSaid = `'whitehat runs this only as you, without administrator rights: it lives in your own folder, which any program running as you can change. The task "whitehat updates as you" runs it, or start it from an ordinary window, not one opened as administrator'`

// npmAt sets $n to npm (npm.cmd) as the account's own path finds it, or
// $null. The account's path may decide: npm runs as that account only, never
// with administrator rights (the commands refuse those first).
// It also defines Newer: whether version a is newer than version b (a
// version without a pre-release tag is newer than the same with one).
const npmAt = `$ErrorActionPreference = 'Continue'; $n = $null; $nc = @(Get-Command -Name npm.cmd -CommandType Application -ErrorAction SilentlyContinue); if ($nc.Count) { $n = $nc[0].Source }; ` +
	`function Newer([string]$a, [string]$b) { try { $x = [version](($a -split '[-+]')[0]); $y = [version](($b -split '[-+]')[0]) } catch { return $false }; ($x -gt $y) -or ($x -eq $y -and $b -match '-' -and $a -notmatch '-') }; `

// npmRows reads npm's own listing of the programs installed with -g that have
// a newer version ("npm outdated -g"; it exits 1 when there are some). It sets
// $od (each in words, a new major version marked), $ol (name, current, latest,
// whether the latest is a new major version) and $mj (those whose latest is a
// new major version). A new major version is one npm's caret would not take:
// a new first number, and below 1.0.0 a new second one (and below 0.1.0 any
// change). A name or version not of the forms npm uses is left out, and so is
// a latest that is not newer than what is installed.
//
// npm also exits 1 when it fails, and then writes {"error": ...} in place of
// the list (an expired token, a registry or proxy that does not answer): that
// is a failure to look, never "up to date".
//
// npm compares every program installed with -g with the registry's program of
// the same name, also one that came from somewhere else: a folder of the
// person's own (npm link, a link in npm's folder), or git, a file or another
// registry, which npm's own record (node_modules\.package-lock.json, when npm
// keeps one) says. Installing the registry's would replace it with another
// program, so those are left out and named in $nr.
const npmRows = `$j = (@(& $n outdated -g --json 2>$null) | ForEach-Object { "$_" }) -join ' '; $code = $LASTEXITCODE; ` +
	`if ($code -ne 0 -and $code -ne 1) { throw ('npm could not list what is out of date (exit ' + $code + ')') }; ` +
	`$od = @(); $ol = @(); $mj = @(); $nr = @(); $o = $null; $lk = $null; $lkr = $false; $rg = @{}; ` +
	`if ($j.Trim()) { try { $o = $j | ConvertFrom-Json -ErrorAction Stop } catch { throw ('npm''s listing could not be read: ' + $_.Exception.Message) } }; ` +
	`if ($o -and $o.PSObject.Properties['error'] -and "$($o.error.code)" -and -not $o.error.PSObject.Properties['current']) { throw ('npm could not list what is out of date: ' + ("$($o.error.code) $($o.error.summary)".Trim())) }; ` +
	`if ($code -eq 1 -and -not $o) { throw 'npm could not list what is out of date: it ended with an error and listed nothing' }; ` +
	`if ($o) { foreach ($q in $o.PSObject.Properties) { $nm = "$($q.Name)"; $cu = "$($q.Value.current)"; $lt = "$($q.Value.latest)"; ` +
	`if ($nm -notmatch '^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]{0,213}$' -or $cu -notmatch '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$' -or $lt -notmatch '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$' -or -not (Newer $lt $cu)) { continue }; ` +
	`$loc = "$($q.Value.location)"; $own = $false; ` +
	`if ($loc) { try { $own = [bool]((Get-Item -LiteralPath $loc -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) } catch { }; ` +
	`if (-not $lkr -and $loc.Replace('\', '/').EndsWith('/' + $nm, [StringComparison]::OrdinalIgnoreCase)) { $lkr = $true; try { $lk = Get-Content -Raw -LiteralPath ($loc.Substring(0, $loc.Length - $nm.Length) + '.package-lock.json') -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { $lk = $null } } }; ` +
	`if (-not $own -and $lk -and $lk.packages) { $e = $lk.packages.PSObject.Properties['node_modules/' + $nm]; if ($e) { $e = $e.Value; $sc = if ($nm.StartsWith('@')) { $nm.Split('/')[0] } else { '' }; ` +
	`if (-not $rg.ContainsKey($sc)) { $r = "$(& $n config get $(if ($sc) { $sc + ':registry' } else { 'registry' }) 2>$null)".Trim(); if (-not $r -or $r -eq 'undefined') { $r = "$(& $n config get registry 2>$null)".Trim() }; $rg[$sc] = $r.TrimEnd('/') + '/' }; ` +
	`$own = [bool]$e.link -or ("$($e.resolved)" -and -not "$($e.resolved)".StartsWith($rg[$sc], [StringComparison]::OrdinalIgnoreCase)) } }; ` +
	`if ($own) { $nr += $nm; continue }; ` +
	`$cv = @($cu -split '[.+-]'); $lv = @($lt -split '[.+-]'); ` +
	`$big = if ([int]$cv[0] -gt 0) { [int]$cv[0] -ne [int]$lv[0] } elseif ([int]$cv[1] -gt 0) { [int]$lv[0] -ne 0 -or [int]$cv[1] -ne [int]$lv[1] } else { [int]$lv[0] -ne 0 -or [int]$lv[1] -ne 0 -or [int]$cv[2] -ne [int]$lv[2] }; ` +
	`$od += $nm + ' ' + $lt + $(if ($big) { ' (a new major version)' } else { '' }); ` +
	`$ol += [pscustomobject]@{ n = $nm; cu = $cu; lt = $lt; big = $big }; if ($big) { $mj += $nm + ' ' + $lt } } }; `

// npmPlan sets $pk to what the fix installs: for each program of $ol, the
// newest version within the major version it has. Where the latest is in the
// same major version, that is it; otherwise npm is asked for the versions of
// that major ("1.x"; for 0.y, "0.y.x", as npm's caret reads it), and the
// newest of those without a pre-release tag is taken. (A caret is not passed:
// npm is a batch file, and the command shell would take it out. Windows
// PowerShell keeps a JSON list as one item, so it is unrolled.)
const npmPlan = `$pk = @(); foreach ($q in $ol) { $to = ''; if (-not $q.big) { $to = $q.lt } else { ` +
	`$cv = @($q.cu -split '[.+-]'); $rg = if ([int]$cv[0] -gt 0) { $cv[0] + '.x' } elseif ([int]$cv[1] -gt 0) { '0.' + $cv[1] + '.x' } else { '' }; ` +
	`if ($rg) { $vj = (@(& $n view ($q.n + '@' + $rg) version --json 2>$null) | ForEach-Object { "$_" }) -join ' '; $vv = @(); try { $vv = @($vj | ConvertFrom-Json -ErrorAction Stop | ForEach-Object { $_ }) } catch { }; ` +
	`$vv = @($vv | ForEach-Object { "$_" } | Where-Object { $_ -match '^\d+\.\d+\.\d+$' } | Sort-Object { [version]$_ } -Descending); if ($vv.Count) { $to = $vv[0] } } }; ` +
	`if ($to -and $to -match '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$' -and (Newer $to $q.cu)) { $pk += [pscustomobject]@{ n = $q.n; to = $to } } }; `

// googleAsk defines GoogleAsk, which asks Google's own updater about Google
// Chrome installed for the whole computer, through what Chrome's About page
// uses: the "Update3Web" COM class that Google's updater serves from its
// Windows service, which runs as the system. GoogleAsk $false only asks
// whether a newer build is out (checkForUpdate). GoogleAsk $true has the
// updater fetch and install it (install, on a request of its own, which
// checks again first), with the signature checks it always makes; an open
// Chrome finishes the update when it is next started. It answers with the
// state the updater ended in (4 a newer build, 14 installed, 16 nothing
// newer, 17 an error, 0 no answer in time), the newer version, and on an
// error the updater's code and words.
//
// The class is made by its number, never by a name, and only while this
// account registers nothing of that number of its own (HKCU): such a
// registration could send this command, which may run with administrator
// rights, to a program of the account's choosing. The computer's own
// registration must hand the class to Google's updater service. $gs says why
// Google's updater is not asked, or is "".
const googleAsk = `$gc = '{8A1D4361-2C08-4700-A351-3EAA9CBFF5E4}'; $gs = ''; ` +
	`foreach ($k in @("HKCU:\Software\Classes\CLSID\$gc", "HKCU:\Software\Classes\WOW6432Node\CLSID\$gc", "HKCU:\Software\Classes\AppID\$gc", "HKCU:\Software\Classes\WOW6432Node\AppID\$gc")) { ` +
	`if (Test-Path -LiteralPath $k) { $gs = 'your account registers its own program under the number of Google''s updater, so whitehat does not ask it' } }; ` +
	`if (-not $gs) { $ls = "$((Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Classes\AppID\$gc" -Name LocalService -ErrorAction SilentlyContinue).LocalService)"; ` +
	`if ($ls -notmatch '^GoogleUpdaterService[0-9.]+$') { $gs = 'Google''s updater is not set up as a service on this computer' } }; ` +
	`function GoogleAsk([bool]$install) { $r = [pscustomobject]@{ v = 0; to = ''; err = '' }; ` +
	`$b = [Activator]::CreateInstance([type]::GetTypeFromCLSID($gc)).createAppBundleWeb(); [void]$b.initialize(); [void]$b.createInstalledApp('{8A69D345-D564-463C-AFF1-A69D9E530F96}'); ` +
	`if ($install) { [void]$b.install(); $end = (Get-Date).AddMinutes(12); $stop = @(14, 16, 17) } else { [void]$b.checkForUpdate(); $end = (Get-Date).AddMinutes(2); if ($lookEnd -and $end -gt $lookEnd) { $end = $lookEnd }; $stop = @(4, 16, 17) }; ` +
	`do { Start-Sleep -Seconds 1; $s = $b.appWeb(0).currentState; $v = [int]$s.stateValue } until ($stop -contains $v -or (Get-Date) -gt $end); ` +
	`if ($stop -contains $v) { $r.v = $v }; if ($v -eq 4) { $r.to = "$($s.availableVersion)" }; if ($v -eq 17) { $r.err = ("$($s.errorCode) $($s.completionMessage)").Trim() }; ` +
	`[void][Runtime.InteropServices.Marshal]::ReleaseComObject($b); $r }; `

// makerAsk defines MakerAsk, which runs one program with its arguments and
// waits for it no longer than the seconds given. It answers with the lines
// the program wrote (l: its output, then its errors, trimmed, empty ones
// left out) or with late set, when the program did not end in time; it is
// stopped then. The program is started directly, with this command's
// environment as it is at that moment, no window and no shell; what it
// writes is read while it runs, so a long answer cannot block it. A program
// that could not be started answers one line that says so. Nothing is
// written to disk, and how the program ended is not looked at: its words
// are (as before, when "& program 2>&1" was read the same way).
const makerAsk = `function MakerAsk([string]$exe, [string]$arg, [int]$sec) { $r = [pscustomobject]@{ late = $false; l = @() }; $p = $null; ` +
	`try { $si = New-Object System.Diagnostics.ProcessStartInfo; $si.FileName = $exe; $si.Arguments = $arg; $si.UseShellExecute = $false; $si.CreateNoWindow = $true; ` +
	`$si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true; $p = New-Object System.Diagnostics.Process; $p.StartInfo = $si; [void]$p.Start(); ` +
	`$so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync(); ` +
	`if ($p.WaitForExit($sec * 1000) -and [Threading.Tasks.Task]::WaitAll(@($so, $se), 5000)) { ` +
	`$r.l = @(("$($so.Result)` + "`n" + `$($se.Result)" -split "` + "`r?`n" + `") | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) } ` +
	`else { $r.late = $true; try { $p.Kill() } catch { } } } ` +
	`catch { $r.l = @('could not be started: ' + $_.Exception.GetBaseException().Message) } finally { if ($p) { $p.Dispose() } }; $r }; `

// makerLook asks Tailscale's and Docker Desktop's own updaters, run from
// their folders under Program Files, and Google's updater (googleAsk) about
// a Google Chrome installed for the whole computer, whether their makers
// have a newer build. It sets $hasTs, $hasDd and $hasCh (installed), $tsNew,
// $ddNew and $chNew (a newer build is out), $tsTo (Tailscale's newer
// version), $new (what is newer, in words), $ans (which of them answered),
// $not (what could not be asked, and why) and $off (Docker Desktop could not
// be asked because it is not running, which is no failure to ask: it is
// updated when it runs).
//
// Both read settings from the environment, which under the scheduled task is
// the account's own: Tailscale's Windows updater installs the file a
// variable of its own names, whatever else it is told. So every TS_ and
// DOCKER_ variable is taken out of this command's environment first.
//
// Tailscale answers "Current: X, Latest: Y." when there is a newer build and
// "... no update needed" when there is not; it answers only with
// administrator rights. Docker Desktop answers "... is already the latest
// version" when there is none, and only while it runs; any other answer that
// names a version and no error is read as a newer build, by the last version
// it names.
//
// Each of the two gets 40 seconds to answer (makerAsk). One that hangs is
// stopped and named in $not, and the others are still read: before, one
// hanging updater ran the whole check into its three minutes and the answers
// of the others were lost with it. Google's updater gets its two minutes, or
// what is left of 160 seconds since the start ($lookEnd), so that all three
// together stay inside the three minutes a check has.
const makerLook = `$ErrorActionPreference = 'Continue'; $lookEnd = (Get-Date).AddSeconds(160); ` +
	`Get-ChildItem Env: | Where-Object { $_.Name -like 'TS_*' -or $_.Name -like 'DOCKER_*' } | ForEach-Object { [Environment]::SetEnvironmentVariable($_.Name, $null, 'Process') }; ` +
	`$pf = [Environment]::GetFolderPath('ProgramFiles'); ` + isAdmin + makerAsk +
	`$ts = Join-Path $pf 'Tailscale\tailscale.exe'; $dd = Join-Path $pf 'Docker\cli-plugins\docker-desktop.exe'; ` +
	`$hasTs = Test-Path -LiteralPath $ts; $hasDd = Test-Path -LiteralPath $dd; $new = @(); $not = @(); $ans = @(); $off = $false; $tsNew = $false; $ddNew = $false; $tsTo = ''; ` +
	makerTs + makerDd +
	googleAsk + `$hasCh = $false; $chNew = $false; ` +
	`foreach ($q in @($pf, [Environment]::GetFolderPath('ProgramFilesX86'))) { if ($q -and (Test-Path -LiteralPath (Join-Path $q 'Google\Chrome\Application\chrome.exe'))) { $hasCh = $true; break } }; ` +
	`if ($hasCh) { if ($gs) { $not += 'Google Chrome (' + $gs + ')' } else { try { $g = GoogleAsk $false; ` +
	`if ($g.v -eq 4) { $chNew = $true; $new += 'Google Chrome ' + $g.to; $ans += 'Google Chrome' } elseif ($g.v -eq 16) { $ans += 'Google Chrome' } ` +
	`elseif ($g.v -eq 17) { $not += 'Google Chrome (Google''s updater answered with error ' + $g.err + ')' } else { $not += 'Google Chrome (Google''s updater did not answer in time)' } } ` +
	`catch { $not += 'Google Chrome (Google''s updater could not be asked: ' + $_.Exception.Message + ')' } } }; `

// makerTs asks Tailscale's updater, and makerDd Docker Desktop's; parts of
// makerLook, apart so that the tests can run each against a stand-in.
const makerTs = `if ($hasTs) { if (-not $adm) { $not += 'Tailscale (its updater answers only with administrator rights)' } else { ` +
	`$a = MakerAsk $ts 'update --dry-run' 40; $tl = @($a.l); $o = $tl -join ' '; ` +
	`if ($a.late) { $not += 'Tailscale (it did not answer within 40 seconds)' } ` +
	`elseif ($o -match 'Latest:\s*v?(\d+(\.\d+)+)') { $tsNew = $true; $tsTo = $Matches[1]; $new += 'Tailscale ' + $tsTo; $ans += 'Tailscale' } ` +
	`elseif ($o -match 'no update needed') { $ans += 'Tailscale' } ` +
	`else { $not += 'Tailscale (it said: ' + $(if ($tl.Count) { $tl[0] } else { 'nothing' }) + ')' } } }; `

const makerDd = `if ($hasDd) { $a = MakerAsk $dd 'desktop update --check-only' 40; $dl = @($a.l); $o = $dl -join ' '; ` +
	`if ($a.late) { $not += 'Docker Desktop (it did not answer within 40 seconds)' } ` +
	`elseif ($o -match 'already the latest') { $ans += 'Docker Desktop' } ` +
	`elseif ($o -match 'not running|not started|cannot connect') { $off = $true } ` +
	`elseif ($o -match 'error|fail|unable|could not|cannot|denied') { $not += 'Docker Desktop (it said: ' + $dl[0] + ')' } ` +
	`else { $v = @([regex]::Matches($o, '\d+\.\d+\.\d+') | ForEach-Object { $_.Value }); ` +
	`if ($v.Count) { $ddNew = $true; $new += 'Docker Desktop ' + $v[-1]; $ans += 'Docker Desktop' } else { $not += 'Docker Desktop (it said: ' + $(if ($dl.Count) { $dl[0] } else { 'nothing' }) + ')' } } }; `
