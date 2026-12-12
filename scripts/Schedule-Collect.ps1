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
#   - the snapshot is written to the environment folder's inventory.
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
if ((Get-Content (Join-Path $EnvDir 'CHARTER.md') -Raw) -notmatch '(?m)^\|\s*scheduled_collection\s*\|\s*daily\s*\|') {
  Write-Warning "CHARTER.md does not say 'scheduled_collection | daily'. The task is registered, and does nothing until you add that row to the Rules table."
}

$ps = "& '$Whitehat' collect -scheduled -env '$EnvDir'"
if ($HostName) { $ps += " -host $HostName" }
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -Command `"$ps`""
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 20)
Register-ScheduledTask -TaskName $name -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At $At) -Settings $settings -RunLevel Highest -Force | Out-Null
Write-Host "registered: $name (daily at $At; runs only while the charter says scheduled_collection: daily)"
Write-Host "Snapshots will appear in $(Join-Path $EnvDir 'inventory')."
Write-Host "Try it now:  Start-ScheduledTask -TaskName '$name'"
