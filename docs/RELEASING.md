# Releasing: signing and winget

`build.ps1` builds every package into `dist\`. Two parts of a Windows release
are covered here: signing the programs, and listing the release in winget.

## Signing the Windows programs

Unsigned, the setup program shows "Unknown publisher" and Windows SmartScreen
warns before it runs. Signed, it shows the publisher's name. SmartScreen can
still warn about a new certificate until enough people have run files signed
with it, so every release should be signed with the same certificate.

`build.ps1` signs `whitehat.exe` and the setup program when one of these is
set, and warns and builds unsigned when neither is:

| set this | for |
|---|---|
| `WHITEHAT_SIGN_THUMBPRINT` | a code-signing certificate in the Windows certificate store, named by its SHA-1 thumbprint. The key may sit on a hardware token; Windows asks for its PIN. |
| `WHITEHAT_SIGN_DLIB` and `WHITEHAT_SIGN_METADATA` | Microsoft's signing service: the path of its `Azure.CodeSigning.Dlib.dll`, and of the `metadata.json` that names the endpoint, account and certificate profile. Sign in first (`az login`). |

Microsoft's service is called Artifact Signing (before that, Trusted
Signing). Its `Azure.CodeSigning.Dlib.dll` comes with
`winget install -e --id Microsoft.Azure.ArtifactSigningClientTools`, and it
needs the .NET 8 runtime and a recent `signtool.exe` from the Windows SDK.
`metadata.json` holds three names and no secret:

```json
{
  "Endpoint": "https://eus.codesigning.azure.net",
  "CodeSigningAccountName": "<account>",
  "CertificateProfileName": "<profile>"
}
```

The endpoint must be the one for the region the account was made in. Its
certificates last three days, so the timestamp the script asks for is what
keeps a signature valid afterwards. Setup is in Microsoft's quickstart:
<https://learn.microsoft.com/azure/artifact-signing/quickstart>.

Optional: `WHITEHAT_SIGNTOOL` (the path of `signtool.exe`, otherwise it is
looked for on the PATH and in the Windows SDK) and `WHITEHAT_SIGN_TIMESTAMP`
(a timestamp server).

What the script keeps to:

- it reads no password, key or token, and none belongs in this repository;
- `whitehat.exe` is signed before its hash is taken and before it is packed
  into the zip and the setup program, so every copy is the signed one;
- after signing, Windows is asked whether the signature is valid. If signing
  was asked for and fails, the build stops.

Example, with a certificate in the store:

```powershell
$env:WHITEHAT_SIGN_THUMBPRINT = '<thumbprint>'
.\build.ps1
Get-AuthenticodeSignature dist\whitehat-setup-*-windows-amd64.exe
```

Not signed by this: the Linux and macOS programs. macOS has its own signing
and notarisation, which this script does not do.

## winget

Each build writes a manifest for the release to
`dist\winget\manifests\t\Tenkai\whitehat\<version>\` (three files). It names
the setup program by its download address on the release page and by the hash
of the file just built, so it is right only for that build.

The package is `Tenkai.whitehat`. Once it is accepted:

```powershell
winget install Tenkai.whitehat
winget upgrade Tenkai.whitehat
```

To list a release:

1. Publish the release first: the manifest's download address must work.
2. Check the manifest: `winget validate --manifest <folder>`, and try it on a
   test computer with `winget install --manifest <folder>` (this needs
   `winget settings --enable LocalManifestFiles`, once, as administrator).
3. Send the folder to <https://github.com/microsoft/winget-pkgs> as a pull
   request, under the same path (`manifests\t\Tenkai\whitehat\<version>\`).
   `wingetcreate submit <folder>` does the fork and the pull request.
4. Automated checks install the program on a clean Windows and scan it; a
   moderator then approves. The first submission of a new package takes
   longest.

What the checks will see: the setup program runs with `-quiet`, needs
administrator rights, installs to `C:\Program Files\whitehat`, and downloads
osquery during the install. An unsigned setup program is accepted by winget,
but is more likely to be held back by the scan.
