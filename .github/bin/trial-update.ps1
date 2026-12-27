# trial-update.ps1 -Old <the release before> -New <the newest release>
#
# trial-update for Windows: installs the release before the newest with its own
# setup program on a runner of GitHub's, and has whitehat bring itself up to
# date as its hourly task does. Then "Start with this computer", and the way
# back. Never run it on a computer that has whitehat.
param([Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$New)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

if ($env:CI -ne 'true') { throw "this is for a runner of GitHub's only" }
$program = Join-Path $env:ProgramFiles 'whitehat\whitehat.exe'
if (Test-Path $program) { throw 'whitehat is installed here' }
$dir = Join-Path $HOME 'whitehat'
$charter = Join-Path $dir 'CHARTER.md'
$status = Join-Path $dir 'watch-status.json'
$work = New-Item -ItemType Directory -Force (Join-Path $env:RUNNER_TEMP 'trial-update')

function Write-Step($text) { Write-Host "`n== $text" }
function Get-Running { (& $program version) -replace '^whitehat ' }
# Wait-For <seconds> <what> <block>: the block has to say true within that time.
function Wait-For($seconds, $what, $block) {
  $end = (Get-Date).AddSeconds($seconds)
  while (-not (& $block)) {
    if ((Get-Date) -gt $end) { throw $what }
    Start-Sleep 2
  }
  Write-Host "ok: $what"
}
function Get-Published($version, $file) {
  foreach ($wait in 15, 45, 120, 0) {
    gh release download "v$version" --repo $env:GITHUB_REPOSITORY --pattern $file --dir $work --clobber
    if ($LASTEXITCODE -eq 0) { return Join-Path $work $file }
    Start-Sleep $wait
  }
  throw "$file of $version could not be fetched"
}
# Enter-NextHour says which list of releases whitehat went by, and makes it an
# hour older. whitehat keeps a list for 50 minutes, so its next hourly run asks
# GitHub again; a second run within the hour would only read the same list.
# GitHub does not tell everyone of a release at the same moment: a runner that
# asked 164 seconds after v0.3.81 was published still got the list without it,
# while another one got it in the same second.
function Enter-NextHour($list) {
  if (-not (Test-Path "$list.meta.json")) { Write-Host 'it has no list of releases'; return }
  $meta = [IO.File]::ReadAllText("$list.meta.json")
  $from = [regex]::Match($meta, '"url":\s*"([^"]+)"').Groups[1].Value
  $first = [regex]::Match([IO.File]::ReadAllText($list), '(?:"tag_name":\s*"v|whitehat-)(\d+\.\d+\.\d+)').Groups[1].Value
  Write-Host "the newest release in its list is $first, by $from"
  $ago = (Get-Date).ToUniversalTime().AddHours(-1).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
  $older = [regex]::Replace($meta, '("checked_at":\s*")[^"]+', '${1}' + $ago)
  if ($older -eq $meta) { throw 'the time of the list of releases was not found' }
  [IO.File]::WriteAllText("$list.meta.json", $older)
}
function Test-Watched($version) {
  (Test-Path $status) -and ((Get-Content $status -Raw) -match ('"version": "' + [regex]::Escape($version) + '"'))
}

try {
  Write-Step "install $Old"
  $setup = Get-Published $Old "whitehat-setup-$Old-windows-amd64.exe"
  $sums = Get-Published $New 'SHA256SUMS.txt'
  $p = Start-Process $setup -ArgumentList '-quiet' -NoNewWindow -Wait -PassThru
  if ($p.ExitCode -ne 0) { throw "the setup program ended with $($p.ExitCode)" }
  if ((Get-Running) -ne $Old) { throw "$Old is not installed" }
  if (-not (Test-Path $charter)) {
    & $program init -env $dir
    if ($LASTEXITCODE -ne 0) { throw 'no environment folder was made' }
  }
  if ($Old -eq '0.3.64') {
    # It had no command for this, and wanted auto_actions: safe beside it.
    $text = [IO.File]::ReadAllText($charter)
    $rows = $text -replace '(?m)^\| auto_actions \| none \|', "| auto_actions | safe |`n| self_update | alone |"
    if ($rows -eq $text) { throw 'the row auto_actions was not found' }
    [IO.File]::WriteAllText($charter, $rows)
  } else {
    & $program update -auto yes -env $dir
    if ($LASTEXITCODE -ne 0) { throw 'the charter could not be changed' }
  }
  & $program charter -env $dir -accept
  if ($LASTEXITCODE -ne 0) { throw 'the charter is not valid' }

  Write-Step 'the hourly run brings it up to date'
  foreach ($try in 1..8) {
    & $program remediate -apply -auto -env $dir
    if ((Get-Running) -eq $New) { break }
    # GitHub answers a runner with "too many requests" now and then, or with
    # the list as it was before the release.
    Write-Host "still $Old after try $try"
    Enter-NextHour (Join-Path $env:ProgramData 'whitehat\update\feeds\whitehat\releases.json')
    Start-Sleep 60
  }
  if ((Get-Running) -ne $New) { throw "whitehat did not update itself to $New" }
  $went = & $program update -env $dir
  $went
  if (-not ($went -match "from $([regex]::Escape($Old)) to $([regex]::Escape($New)) .* went well")) { throw 'the update did not go well' }

  Write-Step 'it is the program the owner signed'
  $is = (Get-FileHash $program -Algorithm SHA256).Hash.ToLower()
  $want = Get-Content $sums | ForEach-Object { $f = -split $_; if ($f[1] -eq 'whitehat-windows-amd64.exe') { $f[0] } }
  "here: $is"; "list: $want"
  if (-not $want -or $is -ne $want) { throw 'the installed program is not the one of the list' }

  Write-Step 'start with this computer'
  & $program tasks -register -env $dir
  if ($LASTEXITCODE -ne 0) { throw 'the tasks were not registered' }
  Start-ScheduledTask -TaskName 'whitehat live watch'
  Wait-For 120 "the live watch runs $New" { Test-Watched $New }
  $tasks = & $program tasks
  $tasks
  if (-not ($tasks -match 'starts when this computer is switched on')) { throw 'the live watch is not seen to start with the computer' }

  Write-Step 'and back again'
  & $program update -undo -env $dir
  if ((Get-Running) -ne $Old) { throw "$Old was not put back" }
  Write-Step 'all of it went well'
} catch {
  Write-Host "FAILED: $_"
  if (Test-Path $program) { & $program update -env $dir; & $program tasks }
  if (Test-Path $status) { Get-Content $status -Raw }
  exit 1
}
exit 0
