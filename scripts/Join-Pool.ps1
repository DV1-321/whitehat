# Joins a group that shares decisions about security findings, in general
# form: no host, user, address, folder, note or inventory row leaves this
# computer. One command, safe to run again.
#
# What it does, in order:
#   1. clones the group's private git repository (with your own git access),
#      unless the folder is already there;
#   2. "whitehat pool join": gives this environment a name and a key, and
#      prints exactly what others would read from you, and your code;
#   3. stops there if CHARTER.md does not say "share_decisions | pool".
#      Nothing has left the computer at that point. You add the row yourself
#      (or tick the box under Settings on the page instead of using this script) and run this again;
#   4. shares once, fetches what the others shared, and registers a daily task
#      that does the same (scripts\Schedule-Pool.ps1).
#
# It needs no administrator rights.
#
#   .\scripts\Join-Pool.ps1 -EnvDir C:\envs\home -Name ann -RepoUrl <the group's repository>
#
# Leave:  .\scripts\Schedule-Pool.ps1 -Remove   and set the rule to "off".
param(
  [Parameter(Mandatory = $true)][string]$EnvDir,
  [string]$Name = '',
  [string]$RepoUrl = '',
  [string]$Repo = '',
  [string]$Whitehat = '',
  [string]$At = '07:45'
)
$ErrorActionPreference = 'Stop'
if (-not $Whitehat) {
  # Program Files as the computer's registry names it, not as the environment
  # does: an account's own environment may name a folder of its own.
  $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir', $null) }
  $Whitehat = Join-Path $pf 'whitehat\whitehat.exe'
}
if (-not (Test-Path $Whitehat)) { throw "whitehat.exe not found at $Whitehat; pass -Whitehat <path>" }
if (-not (Test-Path (Join-Path $EnvDir 'CHARTER.md'))) { throw 'pass -EnvDir <folder that holds CHARTER.md>' }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is not installed or not on the PATH' }
$EnvDir = (Resolve-Path $EnvDir).Path
if (-not $Repo) { $Repo = $EnvDir.TrimEnd('\', '/') + '-pool' }

if (-not (Test-Path (Join-Path $Repo '.git'))) {
  if (-not $RepoUrl) { throw "there is no clone at $Repo yet; pass -RepoUrl <the group's private repository>" }
  if ($RepoUrl.StartsWith('-')) { throw '-RepoUrl is an address, not an option' }
  git clone --quiet -- $RepoUrl $Repo
  if ($LASTEXITCODE -ne 0) { throw 'git clone failed; check the address and your access to it' }
}
$Repo = (Resolve-Path $Repo).Path

$join = @('pool', 'join', '-env', $EnvDir, '-repo', $Repo)
if ($Name) { $join += @('-name', $Name) }
& $Whitehat @join
if ($LASTEXITCODE -ne 0) { throw 'whitehat pool join failed; nothing was shared' }

if ((Get-Content (Join-Path $EnvDir 'CHARTER.md') -Raw) -notmatch '(?m)^\|\s*share_decisions\s*\|\s*pool\s*\|') {
  Write-Host ''
  Write-Host 'Stopped before sharing. Read the list above, add the row to CHARTER.md, then run this command again.'
  return
}
$schedule = Join-Path $PSScriptRoot 'Schedule-Pool.ps1'
& $schedule -EnvDir $EnvDir -Repo $Repo -Whitehat $Whitehat -RunOnce
& $schedule -EnvDir $EnvDir -Repo $Repo -Whitehat $Whitehat -At $At
Write-Host ''
Write-Host "You are in. Trust each member once, with the code they tell you:  whitehat pool trust -env $EnvDir -name <name> -code <code>"
Write-Host "See where you stand any time:  whitehat pool status -env $EnvDir"
