# Builds whitehat for Windows, Linux and macOS into .\bin and writes SHA256SUMS.txt.
# Run from the repository folder in PowerShell:  .\build.ps1
#
#   .\build.ps1 -Trial   builds the folder as it is, with changes that are not
#                        committed yet. The programs say <version>-trial, and
#                        whitehat-sign signs none of them.
param([switch]$Trial)
$ErrorActionPreference = 'Stop'
$version = '0.3.67'
Set-Location $PSScriptRoot

# A release is built from exactly what one commit holds, because the source of
# its tag must give the same programs on any computer. A file that is not
# committed, or one with other line endings than the repository's (git does not
# call that a change), ends up in the programs and nobody else could build them.
if (-not (Test-Path .git)) {
  Write-Warning 'this folder is not a git repository, so nothing can say which source this is: building a trial'
  $Trial = $true
}
if ($Trial) { $version += '-trial' } else {
  $commit = git rev-parse --verify HEAD
  if ($LASTEXITCODE -ne 0) { throw 'git could not name the commit; nothing was built' }
  $loose = @(git status --porcelain --untracked-files=all)
  if ($LASTEXITCODE -ne 0) { throw 'git could not compare the folder with the commit; nothing was built' }
  if ($loose) { throw "these files are not as commit $commit holds them; commit them, put them elsewhere, or use -Trial. Nothing was built:`n$($loose -join "`n")" }
  $endings = @(git ls-files --eol | Where-Object { $_ -match '\sw/(crlf|mixed)\s' })
  if ($LASTEXITCODE -ne 0) { throw 'git could not read the line endings; nothing was built' }
  if ($endings) { throw "these files have other line endings than the repository; delete them and run ""git checkout -- ."". Nothing was built:`n$($endings -join "`n")" }
}

# Secret scan: stop before building if a password, key or token is in the tree
# or anywhere in the git history. Skipped with a warning when gitleaks is not
# installed (scoop install gitleaks).
if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
  Write-Host 'Scanning for secrets (gitleaks)...'
  gitleaks git --no-banner --redact .
  if ($LASTEXITCODE -ne 0) { throw 'gitleaks found a secret in the git history; nothing was built' }
  # One folder per call: given several, gitleaks scans the whole tree instead,
  # including ignored folders that are not part of a release.
  foreach ($d in 'cmd', 'internal', 'scripts', 'skills', 'templates', 'docs', 'deploy', 'testdata', 'training') {
    gitleaks dir --no-banner --redact -c .gitleaks.toml $d
    if ($LASTEXITCODE -ne 0) { throw "gitleaks found a secret in the working files ($d); nothing was built" }
  }
} else { Write-Warning 'gitleaks is not installed; the secret scan was skipped' }

# Code signing (Windows programs only). Off unless one of these is set:
#   $env:WHITEHAT_SIGN_THUMBPRINT  the SHA-1 thumbprint of a code-signing
#                                  certificate in the certificate store (the
#                                  key may sit on a hardware token);
#   $env:WHITEHAT_SIGN_DLIB and $env:WHITEHAT_SIGN_METADATA
#                                  Microsoft's signing service: the path of its
#                                  Azure.CodeSigning.Dlib.dll and of the
#                                  metadata.json naming the account and profile.
# Optional: $env:WHITEHAT_SIGNTOOL (path of signtool.exe) and
# $env:WHITEHAT_SIGN_TIMESTAMP (an RFC 3161 timestamp server).
# No password, key or token is read by this script or kept in the repository.
# A release that was asked to be signed and could not be is not built.
$signing = [bool]($env:WHITEHAT_SIGN_THUMBPRINT -or $env:WHITEHAT_SIGN_DLIB)
$signtool = $null
if ($signing) {
  $signtool = $env:WHITEHAT_SIGNTOOL
  if (-not $signtool) { $signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source }
  if (-not $signtool) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
      Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
  }
  if (-not $signtool -or -not (Test-Path $signtool)) { throw 'signing was asked for, but signtool.exe was not found (install the Windows SDK, or set WHITEHAT_SIGNTOOL); nothing was built' }
  if ($env:WHITEHAT_SIGN_DLIB -and -not $env:WHITEHAT_SIGN_METADATA) { throw 'WHITEHAT_SIGN_DLIB needs WHITEHAT_SIGN_METADATA; nothing was built' }
} else { Write-Warning 'no signing certificate is configured; the Windows programs will not be signed' }

function Add-Signature([string]$file) {
  if (-not $signing) { return }
  if ($env:WHITEHAT_SIGN_DLIB) {
    $ts = if ($env:WHITEHAT_SIGN_TIMESTAMP) { $env:WHITEHAT_SIGN_TIMESTAMP } else { 'http://timestamp.acs.microsoft.com' }
    & $signtool sign /fd SHA256 /tr $ts /td SHA256 /dlib $env:WHITEHAT_SIGN_DLIB /dmdf $env:WHITEHAT_SIGN_METADATA $file
  } else {
    $ts = if ($env:WHITEHAT_SIGN_TIMESTAMP) { $env:WHITEHAT_SIGN_TIMESTAMP } else { 'http://timestamp.digicert.com' }
    & $signtool sign /fd SHA256 /tr $ts /td SHA256 /sha1 $env:WHITEHAT_SIGN_THUMBPRINT $file
  }
  if ($LASTEXITCODE -ne 0) { throw "signing failed for $file" }
  $s = Get-AuthenticodeSignature -LiteralPath $file
  if ($s.Status -ne 'Valid') { throw "the signature on $file is $($s.Status), not Valid" }
  Write-Host "signed $file ($($s.SignerCertificate.Subject))"
}

# The Go a release is built with: exactly the one of the toolchain line of
# go.mod. A program carries the Go standard library it was built with, so an
# older Go would ship a weakness that a newer Go release has fixed, and
# whitehat's own check of programs would then name whitehat. And with exactly
# this one anyone can build the same bytes again from the source, which
# .github/workflows/daily.yml does every day (whitehat-sign rebuild).
$minGo = (Select-String -Path go.mod -Pattern '^toolchain go(\d+\.\d+(?:\.\d+)?)\s*$' | Select-Object -First 1).Matches.Groups[1].Value
if (-not $minGo) { throw 'go.mod has no toolchain line; nothing was built' }
$env:GOTOOLCHAIN = "go$minGo"
# What this computer is set to must not change what is built.
$env:GOENV = 'off'
foreach ($n in 'GOFLAGS', 'GOOS', 'GOARCH', 'GOWORK', 'GOEXPERIMENT', 'GOAMD64', 'GOARM64', 'GOFIPS140') { Remove-Item "Env:$n" -ErrorAction SilentlyContinue }
function Assert-GoVersion([string]$file) {
  $line = go version $file
  if ($LASTEXITCODE -ne 0 -or "$line" -notmatch 'go(\d+\.\d+(?:\.\d+)?)\s*$') { throw "could not read which Go built $file; nothing more was built" }
  if ($Matches[1] -ne $minGo) { throw "$file was built with Go $($Matches[1]), not go$minGo of go.mod; nothing more was built" }
}

# A release is trusted by the signature of its owner (docs/RELEASING.md). A
# program without a release key inside it could check no later release, so
# none is built.
if (-not (Get-ChildItem internal\relsign\keys\*.pub -ErrorAction SilentlyContinue)) {
  throw 'there is no release key in internal\relsign\keys, so this build could never check a release; make one first (docs\RELEASING.md). Nothing was built'
}

# A line of the list of hashes. It ends in a line feed alone: with a carriage
# return before it, the tools of Linux take that as part of the file's name.
function Add-Sum([string]$list, [string]$line) { [IO.File]::AppendAllText((Join-Path $PSScriptRoot $list), "$line`n") }

Write-Host 'Running tests...'
go test ./...
if ($LASTEXITCODE -ne 0) { throw 'tests failed; nothing was built' }

New-Item -ItemType Directory -Force -Path bin | Out-Null
Remove-Item -ErrorAction SilentlyContinue bin\SHA256SUMS.txt
$targets = @(
  @{ os = 'windows'; arch = 'amd64'; ext = '.exe' },
  @{ os = 'linux';   arch = 'amd64'; ext = ''     },
  @{ os = 'linux';   arch = 'arm64'; ext = ''     },
  @{ os = 'darwin';  arch = 'amd64'; ext = ''     },   # Intel Macs
  @{ os = 'darwin';  arch = 'arm64'; ext = ''     }    # Apple silicon
)
foreach ($t in $targets) {
  $env:GOOS = $t.os; $env:GOARCH = $t.arch; $env:CGO_ENABLED = '0'
  $out = "bin\whitehat-$($t.os)-$($t.arch)$($t.ext)"
  go build -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=$version" -o $out .\cmd\whitehat
  if ($LASTEXITCODE -ne 0) { throw "build failed for $($t.os)/$($t.arch)" }
  Assert-GoVersion $out
  if ($t.os -eq 'windows') { Add-Signature $out }   # before the hash, the zip and the setup program take it
  $h = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
  Add-Sum bin\SHA256SUMS.txt "$h  $(Split-Path $out -Leaf)"
  Write-Host "built $out"
}
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
Get-Content bin\SHA256SUMS.txt

# Release packages: one zip per platform with everything a new environment
# needs. Threat data and environments are never included (see docs/SOURCES.md).
$dist = Join-Path $PSScriptRoot 'dist'
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $dist
New-Item -ItemType Directory -Force -Path $dist | Out-Null
$shared = 'skills', 'templates', 'docs', 'deploy', 'training', 'README.md', 'LICENSE', 'NOTICE'
go build -trimpath -o bin\whitehat-sign.exe .\cmd\whitehat-sign
if ($LASTEXITCODE -ne 0) { throw 'build failed for whitehat-sign' }
$commitTime = git log -1 --format=%cI
if ($LASTEXITCODE -ne 0) { throw 'could not read the time of the commit' }
foreach ($t in $targets) {
  $name = "whitehat-$version-$($t.os)-$($t.arch)"
  $stage = Join-Path $dist $name
  New-Item -ItemType Directory -Force -Path (Join-Path $stage 'scripts') | Out-Null
  Copy-Item "bin\whitehat-$($t.os)-$($t.arch)$($t.ext)" (Join-Path $stage "whitehat$($t.ext)")
  foreach ($item in $shared) { Copy-Item -Recurse $item $stage }
  Get-ChildItem $stage -Recurse -Filter '*.go' | Remove-Item   # source files are not part of a release
  $scripts = if ($t.os -eq 'windows') { 'scripts\*.ps1' } else { 'scripts\*.sh' }
  Copy-Item $scripts (Join-Path $stage 'scripts')
  # Not Compress-Archive: what it packs on Windows cannot be started on Linux or macOS.
  .\bin\whitehat-sign.exe pack -dir $stage -out "$stage.zip" -time $commitTime
  if ($LASTEXITCODE -ne 0) { throw "could not pack $name" }
  Remove-Item -Recurse -Force $stage
  $h = (Get-FileHash "$stage.zip" -Algorithm SHA256).Hash.ToLower()
  Add-Sum dist\SHA256SUMS.txt "$h  $name.zip"
  Write-Host "packaged dist\$name.zip"
}

# The programs themselves, as an installed copy holds them, so that
# "whitehat selfcheck" can compare its own file with the published one.
foreach ($line in Get-Content bin\SHA256SUMS.txt) { Add-Sum dist\SHA256SUMS.txt $line }

# Windows setup program: one file that carries whitehat.exe inside it.
$payload = 'cmd\whitehat-setup\payload\whitehat.exe'
Copy-Item 'bin\whitehat-windows-amd64.exe' $payload
try {
  $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
  $setup = "whitehat-setup-$version-windows-amd64.exe"
  go build -trimpath -buildvcs=false -ldflags "-s -w -X main.Version=$version" -o (Join-Path $dist $setup) .\cmd\whitehat-setup
  if ($LASTEXITCODE -ne 0) { throw 'build failed for the setup program' }
  Assert-GoVersion (Join-Path $dist $setup)
} finally {
  Remove-Item $payload -ErrorAction SilentlyContinue
  Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
}
Add-Signature (Join-Path $dist $setup)
$h = (Get-FileHash (Join-Path $dist $setup) -Algorithm SHA256).Hash.ToLower()
Add-Sum dist\SHA256SUMS.txt "$h  $setup"
Write-Host "built dist\$setup"

# winget manifest for this release, written next to the packages (a folder, so
# it is not uploaded with them). It names the setup program by the hash just
# computed. Sending it to github.com/microsoft/winget-pkgs is a person's step:
# see docs/RELEASING.md.
$repo = 'https://github.com/DV1-321/whitehat'
$wg = Join-Path $dist "winget\manifests\t\Tenkai\whitehat\$version"
New-Item -ItemType Directory -Force -Path $wg | Out-Null
$schema = '1.6.0'
$head = { param($kind) "# yaml-language-server: `$schema=https://aka.ms/winget-manifest.$kind.$schema.schema.json`n" }
Set-Content (Join-Path $wg 'Tenkai.whitehat.yaml') -Encoding utf8 ((& $head 'version') + @"
PackageIdentifier: Tenkai.whitehat
PackageVersion: $version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $schema
"@)
Set-Content (Join-Path $wg 'Tenkai.whitehat.installer.yaml') -Encoding utf8 ((& $head 'installer') + @"
PackageIdentifier: Tenkai.whitehat
PackageVersion: $version
InstallerType: exe
Scope: machine
InstallModes:
- silent
InstallerSwitches:
  Silent: -quiet
  SilentWithProgress: -quiet
UpgradeBehavior: install
ElevationRequirement: elevationRequired
AppsAndFeaturesEntries:
- DisplayName: Tenkai whitehat
  Publisher: Tenkai
  ProductCode: whitehat
Installers:
- Architecture: x64
  InstallerUrl: $repo/releases/download/v$version/$setup
  InstallerSha256: $($h.ToUpper())
ManifestType: installer
ManifestVersion: $schema
"@)
Set-Content (Join-Path $wg 'Tenkai.whitehat.locale.en-US.yaml') -Encoding utf8 ((& $head 'defaultLocale') + @"
PackageIdentifier: Tenkai.whitehat
PackageVersion: $version
PackageLocale: en-US
Publisher: Tenkai
PublisherUrl: $repo
PublisherSupportUrl: $repo/issues
PackageName: whitehat
PackageUrl: $repo
License: Apache-2.0
LicenseUrl: $repo/blob/main/LICENSE
ShortDescription: A defensive security agent for a home network or small lab.
Description: |-
  whitehat learns what each computer on a small network runs, keeps a local copy of public threat data, and writes a plain-English report of what to fix first.
  It is defensive only: its collectors are read-only, and it changes a computer only where its owner's charter allows.
  The setup program installs whitehat and downloads osquery, which it uses to take inventory.
Tags:
- security
- osquery
- home-lab
- hardening
ReleaseNotesUrl: $repo/releases/tag/v$version
ManifestType: defaultLocale
ManifestVersion: $schema
"@)
Write-Host "wrote the winget manifest to dist\winget (PackageIdentifier Tenkai.whitehat)"
Write-Host ''
if ($Trial) { Write-Host "A trial of $version, not for release."; return }

# The proof, before anything is published or signed: a fresh copy of the commit
# gives the same programs.
if ($signing) { Write-Warning 'the Windows programs are signed, so they were not compared with a build from a fresh copy' } else {
  Write-Host 'Building the same from a fresh copy of the commit...'
  $again = Join-Path ([IO.Path]::GetTempPath()) "whitehat-again-$PID"
  git clone --quiet --no-checkout . $again
  if ($LASTEXITCODE -ne 0) { throw 'could not copy the repository; do not release this' }
  try {
    git -C $again checkout --quiet --detach $commit
    if ($LASTEXITCODE -ne 0) { throw 'could not check the commit out; do not release this' }
    go -C $again run ./cmd/whitehat-sign rebuild -version $version -sums (Join-Path $dist 'SHA256SUMS.txt')
    if ($LASTEXITCODE -ne 0) { throw "commit $commit does not give these programs; do not release them" }
  } finally { Remove-Item -Recurse -Force -LiteralPath $again -ErrorAction SilentlyContinue }
}
Write-Host ''
Write-Host "Built from commit $commit. The release must be tagged on exactly that one."
Write-Host "Not signed yet. Next: add the container image to dist\SHA256SUMS.txt, then sign the list (docs\RELEASING.md)."
