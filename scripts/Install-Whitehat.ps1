<#
Installs the collector on a Windows host without installing an
osquery service:
  - downloads the osquery 5.24.1 portable zip from osquery's GitHub releases,
  - checks its SHA-256 and Authenticode signature,
  - copies only osqueryi.exe and whitehat.exe into C:\Program Files\whitehat,
    where only administrators can change them.
Nothing runs in the background afterwards.

Run in an elevated PowerShell:
  .\scripts\Install-Whitehat.ps1 -Binary .\bin\whitehat-windows-amd64.exe
#>
param(
  [Parameter(Mandatory)] [string] $Binary,
  [string] $OsqueryVersion = '5.24.1',
  # SHA-256 of osquery-5.24.1.windows_x86_64.zip as downloaded from GitHub on
  # 2026-11-30. Cross-check it against https://osquery.io/downloads before use.
  [string] $ExpectedSha256 = 'a71d6d3f57b9fb051988c341fd5186c548fcf83bc94f73cc2cc0a83d702391e9'
)
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this from an elevated (administrator) PowerShell.'
}
# A 32-bit PowerShell reports "Program Files (x86)" as ProgramFiles; always
# install to the 64-bit folder, and remove a copy an earlier run left in x86.
# Program Files as the computer's registry names it, not as the environment
# does: an account's own environment may name a folder of its own.
$pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramW6432Dir', $null); if (-not $pf) { $pf = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir', $null) }
$dest = Join-Path $pf 'whitehat'
# The x86 folder from the registry too: this script deletes it, as
# administrator, so the account's environment must not be able to name it.
$x86 = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion', 'ProgramFilesDir (x86)', $null)
$stale = if ($x86 -and $x86 -ne $pf) { Join-Path $x86 'whitehat' }
$name = "osquery-$OsqueryVersion.windows_x86_64.zip"
$url  = "https://github.com/osquery/osquery/releases/download/$OsqueryVersion/$name"
# The download is checked and unpacked in a folder inside $dest, which only
# administrators can change. In TEMP, which the account's own environment
# names and the account can write, a program running as the account could
# swap the zip after its hash was taken, or osqueryi.exe after it was
# unpacked, and this script copies it into Program Files.
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$tmp  = Join-Path $dest ('.staging-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Write-Host "Downloading $url"
  Invoke-WebRequest -Uri $url -OutFile (Join-Path $tmp $name) -UseBasicParsing
  $hash = (Get-FileHash (Join-Path $tmp $name) -Algorithm SHA256).Hash.ToLower()
  if ($hash -ne $ExpectedSha256.ToLower()) { throw "SHA-256 mismatch: got $hash, expected $ExpectedSha256. Stopping." }
  Write-Host "SHA-256 matches: $hash"
  Expand-Archive -Path (Join-Path $tmp $name) -DestinationPath $tmp
  $osqi = Get-ChildItem -Path $tmp -Recurse -Filter osqueryi.exe | Select-Object -First 1
  if (-not $osqi) { throw 'osqueryi.exe not found in the archive' }
  $sig = Get-AuthenticodeSignature $osqi.FullName
  Write-Host "Authenticode: $($sig.Status) $($sig.SignerCertificate.Subject)"
  if ($sig.Status -ne 'Valid') { throw "osqueryi.exe's signature is $($sig.Status), not Valid. Stopping; nothing was installed." }
  Copy-Item $osqi.FullName (Join-Path $dest 'osqueryi.exe') -Force
  Copy-Item $Binary (Join-Path $dest 'whitehat.exe') -Force
  Write-Host "Installed to $dest"
  if ($stale -and $stale -ne $dest -and (Test-Path -LiteralPath $stale)) {
    Remove-Item -LiteralPath $stale -Recurse -Force
    Write-Host "Removed the older copy in $stale"
  }
  & (Join-Path $dest 'whitehat.exe') version
  & (Join-Path $dest 'osqueryi.exe') --version
} finally {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
