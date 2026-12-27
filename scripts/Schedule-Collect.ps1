# Registers one scheduled task that collects the inventory of THIS computer
# every day at 06:45, so the look-back (whitehat hunt) has a point per day.
#
# What it does and does not do:
#   - it runs "whitehat collect -scheduled": the same read-only collector you
#     start by hand, with administrator rights so the inventory is complete;
#   - it collects only the computer it is registered on. It holds no
#     credentials and reaches no other host;
#   - it runs only while CHARTER.md in the environment folder says
#     "scheduled_collection | daily". Set that to off and the task does nothing;
#   - the snapshot is written to the environment folder's inventory;
#   - it runs as you whether or not you are signed in, without your network
#     sign-in: an environment folder on a network or mapped drive is not
#     reached. Keep it on a local disk.
#
# On a second computer (one whose snapshots you fetch over SSH), give it a
# folder of its own holding a copy of CHARTER.md, and pass that as -EnvDir.
# Its snapshots collect there until you fetch them.
#
# Run from an elevated PowerShell:
#   .\scripts\Schedule-Collect.ps1 -EnvDir C:\envs\home -HostName pc1
# Remove the task:
#   .\scripts\Schedule-Collect.ps1 -Remove
param(
  [string]$EnvDir = '',
  [string]$HostName = '',
  [string]$Whitehat = '',
  [string]$At = '06:45',
  [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$name = 'whitehat scheduled collection'
if ($Remove) {
  Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host "Removed the task '$name'."
  return
}
if ($HostName -and $HostName -notmatch '^[a-z0-9][a-z0-9._-]{0,62}$') { throw '-HostName must be a host name as written in the charter (lowercase letters, digits, dot, dash, underscore)' }
if ($At -notmatch '^\d{2}:\d{2}$') { throw '-At must be a time like 06:45' }
if (-not $Whitehat) {
  # Program Files as the computer's registry names it, not as the environment
  # does: an account's own environment may name a folder of its own.
  $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir', $null) }
  $Whitehat = Join-Path $pf 'whitehat\whitehat.exe'
}
if (-not (Test-Path $Whitehat)) { throw "whitehat.exe not found at $Whitehat; pass -Whitehat <path>" }
if (-not $EnvDir -or -not (Test-Path (Join-Path $EnvDir 'CHARTER.md'))) { throw 'pass -EnvDir <folder that holds CHARTER.md>' }
$EnvDir = (Resolve-Path $EnvDir).Path
if ($EnvDir -match "'" -or $Whitehat -match "'") { throw 'paths with a single quote are not supported' }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'run this from an elevated PowerShell: the task needs administrator rights for a complete inventory' }
if ((Get-Content (Join-Path $EnvDir 'CHARTER.md') -Raw) -notmatch '(?m)^\|\s*scheduled_collection\s*\|\s*(daily|hosts)\s*\|') {
  Write-Warning "CHARTER.md does not say 'scheduled_collection | daily' (or 'hosts'). The task is registered, and does nothing until you add that row to the Rules table."
}

# whitehat.exe itself, never through PowerShell: PowerShell is a .NET program,
# and .NET loads a profiler that the account's own environment names
# (COR_PROFILER and its kin, which any program running as the account can
# set), which would then run with administrator rights each day, without a
# prompt. The folder goes in double quotes, a trailing backslash doubled so
# that it does not escape the closing quote.
$arg = 'collect -scheduled -env "' + ($EnvDir -replace '(\\+)$', '$1$1') + '"'
if ($HostName) { $arg += " -host $HostName" }
$action = New-ScheduledTaskAction -Execute $Whitehat -Argument $arg
# On battery too: an unplugged laptop would otherwise leave a gap in the
# look-back for every day it is not on mains power in the morning.
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 20) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
# S4U: as you, whether or not you are signed in, with no stored password and
# no window. Such a sign-in has no network credentials, so the environment
# folder must be on a local disk.
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType S4U -RunLevel Highest
Register-ScheduledTask -TaskName $name -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At $At) -Settings $settings -Principal $principal -Force | Out-Null
Write-Host "registered: $name (daily at $At, whether or not you are signed in; runs only while the charter says scheduled_collection: daily)"
Write-Host "Snapshots will appear in $(Join-Path $EnvDir 'inventory')."
Write-Host "Try it now:  Start-ScheduledTask -TaskName '$name'"
