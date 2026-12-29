# Shares your decisions, in general form, with the people you trust, and
# fetches theirs: once a day, through a private git repository the group has.
#
# What it does and does not do:
#   - git moves the files, with your own git access. whitehat opens no
#     connection for this and holds no credentials;
#   - "whitehat pool sync" writes one signed file with your decisions in
#     general form (no host, user, address, note or inventory row) and reads
#     the signed files of the members you trusted with "whitehat pool trust".
#     See exactly what leaves:  whitehat pool preview -env <folder>
#   - it runs only while CHARTER.md says "share_decisions | pool";
#   - it needs no administrator rights and runs as you.
#
# New here? scripts\Join-Pool.ps1 does every step, this one included.
#
# Register the daily task:   .\scripts\Schedule-Pool.ps1 -EnvDir C:\envs\home -Repo C:\pool
# Run it once, now:          .\scripts\Schedule-Pool.ps1 -EnvDir C:\envs\home -Repo C:\pool -RunOnce
# Remove the task:           .\scripts\Schedule-Pool.ps1 -Remove
param(
  [string]$EnvDir = '',
  [string]$Repo = '',
  [string]$Whitehat = '',
  [string]$At = '07:45',
  [switch]$RunOnce,
  [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$name = 'whitehat pool sync'
if ($Remove) {
  Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
  Write-Host "Removed the task '$name'."
  return
}
if ($At -notmatch '^\d{2}:\d{2}$') { throw '-At must be a time like 07:45' }
if (-not $Whitehat) {
  # Program Files as the computer's registry names it, not as the environment
  # does: an account's own environment may name a folder of its own.
  $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir', $null) }
  $Whitehat = Join-Path $pf 'whitehat\whitehat.exe'
}
if (-not (Test-Path $Whitehat)) { throw "whitehat.exe not found at $Whitehat; pass -Whitehat <path>" }
if (-not $EnvDir -or -not (Test-Path (Join-Path $EnvDir 'CHARTER.md'))) { throw 'pass -EnvDir <folder that holds CHARTER.md>' }
if (-not $Repo -or -not (Test-Path (Join-Path $Repo '.git'))) { throw 'pass -Repo <a clone of the group''s private git repository>' }
if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'git is not installed or not on the PATH' }
$EnvDir = (Resolve-Path $EnvDir).Path
$Repo = (Resolve-Path $Repo).Path
$Whitehat = (Resolve-Path $Whitehat).Path
foreach ($p in $EnvDir, $Repo, $Whitehat) { if ($p -match "['`"]") { throw 'paths with a quote are not supported' } }

if ($RunOnce) {
  # Fetch what the others shared, write ours, read theirs, send ours.
  # A repository nobody has written to yet has nothing to pull.
  $heads = git -C $Repo ls-remote --heads origin
  if ($LASTEXITCODE -ne 0) { throw 'the group''s repository cannot be reached; nothing was shared' }
  if ($heads) {
    git -C $Repo pull --quiet --rebase
    if ($LASTEXITCODE -ne 0) { throw 'git pull failed; nothing was shared' }
  }
  & $Whitehat pool sync -env $EnvDir -repo $Repo
  if ($LASTEXITCODE -ne 0) { throw 'whitehat pool sync refused or failed; nothing was sent' }
  git -C $Repo add -- members .gitattributes README.md
  git -C $Repo diff --cached --quiet
  if ($LASTEXITCODE -ne 0) {
    # The commit carries no name or mail address of yours. The service that
    # hosts the repository still records which account pushed.
    git -C $Repo -c user.name=whitehat -c user.email=whitehat@pool.invalid commit --quiet -m 'whitehat pool sync'
    if ($LASTEXITCODE -ne 0) { throw 'git commit failed' }
    git -C $Repo push --quiet -u origin HEAD
    if ($LASTEXITCODE -ne 0) { throw 'git push failed; your bundle is written but not sent' }
    Write-Host 'sent.'
  } else {
    Write-Host 'nothing new to send.'
  }
  return
}

$self = $PSCommandPath
$ps = "& '$self' -EnvDir '$EnvDir' -Repo '$Repo' -Whitehat '$Whitehat' -RunOnce"
$action = New-ScheduledTaskAction -Execute (Join-Path ([Environment]::SystemDirectory) 'conhost.exe') -Argument "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$ps`""
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $name -Action $action -Trigger (New-ScheduledTaskTrigger -Daily -At $At) -Settings $settings -Force | Out-Null
Write-Host "registered: $name (daily at $At; shares only while the charter says share_decisions: pool)"
if ((Get-Content (Join-Path $EnvDir 'CHARTER.md') -Raw) -notmatch '(?m)^\|\s*share_decisions\s*\|\s*pool\s*\|') {
  Write-Warning "CHARTER.md does not say 'share_decisions | pool'. The task is registered, and shares nothing until you add that row to the Rules table."
}
