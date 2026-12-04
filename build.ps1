# Builds whitehat for Windows, Linux and macOS into .\bin and writes SHA256SUMS.txt.
# Run from the repository folder in PowerShell:  .\build.ps1
$ErrorActionPreference = 'Stop'
$version = '0.3.17'
Set-Location $PSScriptRoot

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
  go build -trimpath -ldflags "-s -w -X main.Version=$version" -o $out .\cmd\whitehat
  if ($LASTEXITCODE -ne 0) { throw "build failed for $($t.os)/$($t.arch)" }
  $h = (Get-FileHash $out -Algorithm SHA256).Hash.ToLower()
  Add-Content bin\SHA256SUMS.txt "$h  $(Split-Path $out -Leaf)"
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
foreach ($t in $targets) {
  $name = "whitehat-$version-$($t.os)-$($t.arch)"
  $stage = Join-Path $dist $name
  New-Item -ItemType Directory -Force -Path (Join-Path $stage 'scripts') | Out-Null
  Copy-Item "bin\whitehat-$($t.os)-$($t.arch)$($t.ext)" (Join-Path $stage "whitehat$($t.ext)")
  foreach ($item in $shared) { Copy-Item -Recurse $item $stage }
  Get-ChildItem $stage -Recurse -Filter '*.go' | Remove-Item   # source files are not part of a release
  # The shell script installs osquery for Linux; a Mac uses osquery's own installer (see README).
  if ($t.os -eq 'windows') { Copy-Item 'scripts\*.ps1' (Join-Path $stage 'scripts') }
  elseif ($t.os -eq 'linux') { Copy-Item 'scripts\*.sh' (Join-Path $stage 'scripts') }
  elseif ($t.os -eq 'darwin') { Copy-Item 'scripts\pool-sync.sh' (Join-Path $stage 'scripts') }
  else { Remove-Item (Join-Path $stage 'scripts') }
  Compress-Archive -Path $stage -DestinationPath "$stage.zip"
  Remove-Item -Recurse -Force $stage
  $h = (Get-FileHash "$stage.zip" -Algorithm SHA256).Hash.ToLower()
  Add-Content (Join-Path $dist 'SHA256SUMS.txt') "$h  $name.zip"
  Write-Host "packaged dist\$name.zip"
}

# Windows setup program: one file that carries whitehat.exe inside it.
$payload = 'cmd\whitehat-setup\payload\whitehat.exe'
Copy-Item 'bin\whitehat-windows-amd64.exe' $payload
try {
  $env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
  $setup = "whitehat-setup-$version-windows-amd64.exe"
  go build -trimpath -ldflags "-s -w -X main.Version=$version" -o (Join-Path $dist $setup) .\cmd\whitehat-setup
  if ($LASTEXITCODE -ne 0) { throw 'build failed for the setup program' }
} finally {
  Remove-Item $payload -ErrorAction SilentlyContinue
  Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
}
$h = (Get-FileHash (Join-Path $dist $setup) -Algorithm SHA256).Hash.ToLower()
Add-Content (Join-Path $dist 'SHA256SUMS.txt') "$h  $setup"
Write-Host "built dist\$setup"
