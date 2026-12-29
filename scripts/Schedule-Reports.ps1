# Registers scheduled tasks that write whitehat's reports, with PDF copies:
#   daily    07:00            a new assessment, then the daily digest
#   weekly   Monday 07:15     the weekly digest
#   monthly  1st day 07:30    the monthly digest
# The tasks run as you, only read files in the environment folder and write to
# its reports folder. They do not collect from hosts: collection stays a step
# you start yourself, so a report is as fresh as the newest snapshot.
#
# Run from PowerShell:   .\scripts\Schedule-Reports.ps1 -EnvDir C:\envs\home
# Remove the tasks:      .\scripts\Schedule-Reports.ps1 -Remove
# The installed whitehat carries this script: "whitehat tasks -register", or
# "Start with this computer" on its page, runs it with -AutoRemediate -Watch
# -Agent for the folder and the computer it finds.
param(
  # Without it: the folder WHITEHAT_ENV names, else "whitehat" in your own
  # folder, which is where whitehat itself looks.
  [string]$EnvDir = $(if ($env:WHITEHAT_ENV) { $env:WHITEHAT_ENV } else { Join-Path $HOME 'whitehat' }),
  [string]$Whitehat = '',
  # Also register a task that runs "whitehat remediate -apply -auto" every
  # hour with administrator rights: whitehat acting alone. It acts only while
  # CHARTER.md says auto_actions: safe, only on this computer, and only on the
  # protections whitehat marks safe (whitehat remediate -list). Needs an
  # elevated PowerShell to register.
  [switch]$AutoRemediate,
  # Register only "whitehat updates as you", and nothing else: every hour
  # while you are signed in, as you and without administrator rights, it runs
  # the updaters that live in your own folder (scoop, npm), and only those you
  # ticked under Updates in Settings or with "whitehat alone". whitehat never
  # runs those with administrator rights, because any program running as you
  # can change them. Saving such a tick makes this task by itself; this is the
  # other way. Run it on its own, from a PowerShell that is not elevated:
  #   .\scripts\Schedule-Reports.ps1 -EnvDir C:\envs\home -UserUpdates
  [switch]$UserUpdates,
  # Also register the live watch: "whitehat watch" starts when the computer is
  # switched on, before anyone signs in, with administrator rights, and checks
  # this computer every minute. It shows a
  # message box on two or more signs of an attack, and cuts the network by
  # itself only while CHARTER.md says emergency_isolation: auto. Needs an
  # elevated PowerShell to register, and -HostName if this computer's name in
  # the charter differs from its own name.
  [switch]$Watch,
  [string]$HostName = '',
  # Also register the agent's round: "whitehat agent" every hour, as you, with
  # no administrator rights. A round fetches threat data, assesses and briefs
  # when they are due, opens a case file when a host shows signs of an attack,
  # and lists what it needs from you. A message box tells you when something
  # urgent is new. It reaches no host and fixes nothing, unless your charter
  # says scheduled_collection: hosts or remote_fixes: alone (docs/AGENT.md,
  # "Beyond its own folder"). With it comes the check for news: "whitehat agent -news" asks
  # CISA every 5 minutes, and Microsoft every hour, whether their lists of
  # weaknesses used in attacks changed, and runs a round at once when they did. -Model names the local model (Ollama) for the briefing and
  # for drafting checks; without it a round does neither. See docs/AGENT.md.
  [switch]$Agent,
  [string]$Model = '',
  # Also set up messages to your phone in one step: "whitehat notify -setup"
  # makes an address nobody can guess, writes the one charter row
  # notifications | urgent, and prints what to type into the ntfy app. An
  # address that is already set is kept. -NotifyServer names your own ntfy
  # server; without it the public ntfy.sh is used. See docs/NOTIFY.md.
  [switch]$Notify,
  [string]$NotifyServer = '',
  [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$names = 'whitehat daily report', 'whitehat weekly report', 'whitehat monthly report', 'whitehat auto remediation', 'whitehat live watch', 'whitehat agent round', 'whitehat threat news', 'whitehat updates as you', 'whitehat scheduled collection', 'whitehat pool sync'
if ($Model -and $Model -notmatch '^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$') { throw '-Model must be a model name as "ollama list" shows it' }
if ($HostName -and $HostName -notmatch '^[a-z0-9][a-z0-9._-]{0,62}$') { throw '-HostName must be a host name as written in the charter (lowercase letters, digits, dot, dash, underscore)' }
if ($Remove) {
  # The live watch and the check for news keep running until they are ended.
  foreach ($n in $names) {
    $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    if (-not $t) { continue }
    Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue
    $want = @{ 'whitehat live watch' = '\swatch\s+-popup\s'; 'whitehat threat news' = '\sagent\s+-news\s' }[$n]
    if ($want) { Get-CimInstance Win32_Process -Filter "Name='whitehat.exe'" | Where-Object { $_.CommandLine -match $want } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue } }
  }
  $left = @($names | Where-Object { Get-ScheduledTask -TaskName $_ -ErrorAction SilentlyContinue })
  if ($left) { throw "Not removed: $($left -join ', '). Open PowerShell with 'Run as administrator' and run this again." }
  Write-Host 'Removed the whitehat tasks. Nothing of whitehat starts by itself now.'
  return
}
if ($UserUpdates -and ($AutoRemediate -or $Watch -or $Agent -or $Notify)) {
  throw '-UserUpdates is run on its own, from a PowerShell that is not elevated: it registers only the task "whitehat updates as you". Nothing was registered.'
}
if ($AutoRemediate -or $Watch) {
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  if (-not $admin) { throw '-AutoRemediate and -Watch register tasks with administrator rights. Open PowerShell with "Run as administrator" and run this again. Nothing was registered.' }
}
if (-not $Whitehat) {
  # Program Files as the computer's registry names it, not as the environment
  # does: an account's own environment may name a folder of its own.
  $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir', $null) }
  $Whitehat = Join-Path $pf 'whitehat\whitehat.exe'
}
if (-not (Test-Path $Whitehat)) { throw "whitehat.exe not found at $Whitehat; pass -Whitehat <path>" }
if (-not $EnvDir -or -not (Test-Path (Join-Path $EnvDir 'CHARTER.md'))) { throw "no CHARTER.md in $EnvDir; pass -EnvDir <folder>" }
$EnvDir = (Resolve-Path $EnvDir).Path
$Whitehat = (Resolve-Path $Whitehat).Path
# Both go into every task's command between single quotes: a quote of any kind
# PowerShell knows (' and the typographic ones), or a line break, would end
# that string, and the task would fail each time it starts.
if ("$EnvDir$Whitehat" -match '[''"\r\n\u2018-\u201E]') { throw "The folder or the path of whitehat has a quote or a line break in it, which cannot be put into a task: $EnvDir, $Whitehat. Nothing was registered." }

# The tasks with administrator rights start whitehat.exe itself, never through
# PowerShell: PowerShell is a .NET program, and .NET loads a profiler that the
# account's own environment names (COR_PROFILER and its kin, which any program
# running as the account can set). Through PowerShell, that code would run
# with administrator rights at each start, without a prompt.
# One argument of such a command line: in double quotes, a trailing backslash
# doubled so that it does not escape the closing quote.
function Format-Arg([string]$s) { '"' + ($s -replace '(\\+)$', '$1$1') + '"' }
# The tasks that run in your session start PowerShell through Windows' own
# console host with --headless. Started by the task itself, PowerShell opens a
# console window before its -WindowStyle Hidden takes it away again, and a
# blank window comes and goes each time a task starts. Windows' folder is
# asked of Windows, not of the environment.
$conhost = Join-Path ([Environment]::SystemDirectory) 'conhost.exe'

if ($UserUpdates) {
  $ps = "& '$Whitehat' remediate -apply -auto -user -env '$EnvDir'"
  $action = New-ScheduledTaskAction -Execute $conhost -Argument "--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command `"$ps`""
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 60)
  $hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(40) -RepetitionInterval (New-TimeSpan -Hours 1)
  # Interactive and Limited: only while you are signed in, and never with
  # administrator rights, even when this script runs elevated.
  $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
  Register-ScheduledTask -TaskName $names[7] -Action $action -Trigger $hourly -Settings $settings -Principal $principal -Force | Out-Null
  Write-Host "registered: $($names[7]) (every hour while you are signed in, as you, without administrator rights; runs only the updaters of your own folder that you ticked)"
  return
}

# The live watch processes of this environment that are running now, whichever
# copy of whitehat.exe they were started from.
function Get-WatchProcess {
  $want = '\swatch\s.*-env\s+"?' + [regex]::Escape($EnvDir) + '"?(\s|$)'
  @(Get-CimInstance Win32_Process -Filter "Name='whitehat.exe'" | Where-Object { $_.CommandLine -match $want })
}

# What the watch itself last wrote about this environment, if it started at or
# after $since: its version and process id. This is the watch's own word, and
# it can be read without administrator rights.
function Get-WatchStatus([DateTime]$since) {
  try {
    $j = Get-Content -LiteralPath (Join-Path $EnvDir 'watch-status.json') -Raw -ErrorAction Stop | ConvertFrom-Json
    $st = $j.started
    if ($st -isnot [DateTime]) { $st = [DateTime]::Parse("$st", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
    if ($st.ToUniversalTime() -ge $since.ToUniversalTime()) { return $j }
  } catch { }
  return $null
}
function Add-ReportTask($name, $trigger, $commands, $only = '') {
  $ps = ($commands | ForEach-Object { "& '$Whitehat' $_ -env '$EnvDir' -pdf" }) -join '; '
  if ($only) { $ps = "if ($only) { $ps }" }
  $action = New-ScheduledTaskAction -Execute $conhost -Argument "--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command `"$ps`""
  # On battery too: a laptop that is unplugged for the day would otherwise
  # miss its reports until it is plugged in again.
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
  Write-Host "registered: $name"
}

Add-ReportTask $names[0] (New-ScheduledTaskTrigger -Daily -At '07:00') @('assess -popup', 'report -period daily')
Add-ReportTask $names[1] (New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At '07:15') @('report -period weekly')
# Task Scheduler's cmdlets have no monthly trigger, so the monthly task starts
# every day and writes the digest only on the 1st.
Add-ReportTask $names[2] (New-ScheduledTaskTrigger -Daily -At '07:30') @('report -period monthly') '(Get-Date).Day -eq 1'
if ($AutoRemediate) {
  # whitehat.exe itself (see Format-Arg); S4U shows it no window.
  $action = New-ScheduledTaskAction -Execute $Whitehat -Argument ('remediate -apply -auto -env ' + (Format-Arg $EnvDir))
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 60)
  $hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Hours 1)
  # S4U: the task runs as you whether or not you are signed in, with no stored
  # password and no network access. An always-on computer nobody is signed in
  # to would otherwise never run it.
  $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType S4U -RunLevel Highest
  Register-ScheduledTask -TaskName $names[3] -Action $action -Trigger $hourly -Settings $settings -Principal $principal -Force | Out-Null
  Write-Host "registered: $($names[3]) (every hour; acts only while the charter says auto_actions: safe)"
}
if ($Agent) {
  $ps = "& '$Whitehat' agent -popup -env '$EnvDir'"
  if ($Model) { $ps += " -model '$Model'" }
  $action = New-ScheduledTaskAction -Execute $conhost -Argument "--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command `"$ps`""
  # On battery too, like the live watch: Windows' default holds the round back
  # for as long as a laptop is unplugged, which can be all day, away from home.
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  $hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).Date.AddMinutes(20) -RepetitionInterval (New-TimeSpan -Hours 1)
  Register-ScheduledTask -TaskName $names[5] -Action $action -Trigger $hourly -Settings $settings -Force | Out-Null
  Write-Host "registered: $($names[5]) (every hour, without administrator rights; reaches another host only where your charter says so)"
  Write-Host "See its last round with: & '$Whitehat' agent -show -env '$EnvDir'"
  # The check for news is one program that keeps running and asks every 5
  # minutes. The task starts it every 5 minutes and never a second one beside
  # it, so it comes back by itself when it stops, and no window opens in between.
  $ps = "& '$Whitehat' agent -news -every 5m -popup -env '$EnvDir'"
  if ($Model) { $ps += " -model '$Model'" }
  $action = New-ScheduledTaskAction -Execute $conhost -Argument "--headless powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -Command `"$ps`""
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  $often = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 5)
  # And at once when you sign in: it shows whitehat's shield by the clock.
  $signIn = New-ScheduledTaskTrigger -AtLogOn -User ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
  # One that is already running keeps the program it was started with: stop it,
  # so that the one running afterwards is the program named here.
  if (Get-ScheduledTask -TaskName $names[6] -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $names[6] -ErrorAction SilentlyContinue }
  $want = '\sagent\s.*-news\s.*-env\s+["'']?' + [regex]::Escape($EnvDir) + '["'']?(\s|$)'
  Get-CimInstance Win32_Process -Filter "Name='whitehat.exe'" | Where-Object { $_.CommandLine -match $want } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Register-ScheduledTask -TaskName $names[6] -Action $action -Trigger $often, $signIn -Settings $settings -Force | Out-Null
  Start-ScheduledTask -TaskName $names[6]
  Write-Host "registered and started: $($names[6]) (asks CISA every 5 minutes and Microsoft every hour whether their lists changed; downloads data only, installs nothing; shows whitehat's shield by the clock from sign-in)"
}
if ($Watch) {
  # whitehat.exe itself (see Format-Arg). S4U: as you, from the moment the
  # computer is on, whether or not you are signed in, with no stored password
  # and no window. Such a sign-in has no network credentials, so the
  # environment folder must be on a local disk. The watch shows its message
  # boxes on the desktop of whoever is signed in.
  $wargs = 'watch -popup -env ' + (Format-Arg $EnvDir)
  if ($HostName) { $wargs += " -host $HostName" }
  $action = New-ScheduledTaskAction -Execute $Whitehat -Argument $wargs
  # No time limit; start again if it stops; keep running on battery.
  $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  # A watch that is already running keeps the program it was started with, and
  # the task will not start a second one beside it. Stop it first, so that the
  # watch running afterwards is the program named here.
  if (Get-ScheduledTask -TaskName $names[4] -ErrorAction SilentlyContinue) { Stop-ScheduledTask -TaskName $names[4] -ErrorAction SilentlyContinue }
  $old = Get-WatchProcess
  foreach ($p in $old) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
  if ($old) { Write-Host "stopped the live watch that was running ($($old.Count)), so the new one takes over" }
  # When the computer starts, and once more when you sign in, in case it could
  # not start before (a disk that was not there yet). It never runs twice.
  $when = (New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn -User $me)
  $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType S4U -RunLevel Highest
  Register-ScheduledTask -TaskName $names[4] -Action $action -Trigger $when -Settings $settings -Principal $principal -Force | Out-Null
  $since = [DateTime]::UtcNow.AddSeconds(-2)
  Start-ScheduledTask -TaskName $names[4]
  # The watch writes watch-status.json a few seconds after it starts.
  $st = $null
  foreach ($try in 1..30) {
    $st = Get-WatchStatus $since
    if ($st) { break }
    Start-Sleep -Seconds 1
  }
  $mine = "$(& $Whitehat version)" -replace '^whitehat\s+', ''
  if ($st -and "$($st.version)" -eq $mine) {
    Write-Host "registered and started: $($names[4]), whitehat $($st.version), process $($st.pid) (starts when the computer is switched on, before anyone signs in; cuts the network by itself only while the charter says emergency_isolation: auto)"
  } elseif ($st) {
    Write-Warning "registered: $($names[4]), but the watch that started says it is whitehat $($st.version), and $Whitehat is $mine. Check which program the task runs."
  } else {
    Write-Warning "registered: $($names[4]), but no watch has reported in after 30 seconds. It starts when the computer is switched on; to start it now: Start-ScheduledTask -TaskName '$($names[4])'"
  }
  Write-Host "Check it with: & '$Whitehat' watch -status -env '$EnvDir'"
}
if ($Notify) {
  $a = @('notify', '-setup', '-env', $EnvDir)
  if ($NotifyServer) { $a += @('-server', $NotifyServer) }
  if ($HostName -and $HostName.Length -le 31) { $a += @('-label', $HostName) }
  & $Whitehat @a
  if ($LASTEXITCODE -ne 0) { Write-Warning 'Messages to your phone were not set up; the tasks above are registered all the same.' }
}
Write-Host "Reports will appear in $(Join-Path $EnvDir 'reports')."
