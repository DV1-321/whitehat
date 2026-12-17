# Releasing: the release key, signing and winget

`build.ps1` builds every package into `dist\`. The zips for Linux and macOS are
made by `whitehat-sign pack`, because their programs have to be marked as ones
that can be started, which Windows' own zip cannot do. This page covers the release
key that whitehat trusts, the order of a release, Windows code signing, and
listing the release in winget.

## The release key

An installed whitehat repairs itself (`self_repair`), updates itself
(`self_update`) and moves its collector in a cluster (`cluster_collector`)
from the release page. Files on that page can be changed by whoever can write
to the repository: a stolen token is enough. So whitehat does not believe the
page. It believes a signature: the owner signs the list of hashes of each
release (`SHA256SUMS.txt`) with a key only they hold, and the public half of
that key is compiled into whitehat. A list without a signature for exactly
that version is refused, and so is every file the list does not name.

There is no certificate authority in this, inside the house or outside it:
one more computer that could sign would be one more to attack.

Make the key once, from the folder of the repository:

```powershell
go run .\cmd\whitehat-sign keygen -name main  -out <a folder outside the repository>\whitehat-main.key
go run .\cmd\whitehat-sign keygen -name spare -out <a USB stick>\whitehat-spare.key
```

- The private half is written to the file you name, locked with a passphrase
  you type. Nothing stores the passphrase.
- The public half goes to `internal\relsign\keys\<name>.pub`. Commit it: it
  is no secret.
- Keep the spare somewhere else. When the main key or its passphrase is lost,
  sign with the spare; every installed whitehat knows both. When both are
  lost, every computer needs the next release installed by hand.
- When a key was stolen, remove its `.pub`, add a new one, and sign that
  release with the other key. Computers that already run whitehat trust the
  stolen key until they have that release.

## The order of a release

1. Set the version, commit, push, and let the checks pass.
2. `.\build.ps1`, on exactly that commit. It stops when the folder holds
   anything that the commit does not (a change, a file more, other line
   endings), and at the end it builds the programs once more from a fresh copy
   of the commit and compares. It names the commit: that one gets the tag in
   step 6, and no later one. It comes before the image, because it refuses
   what is not fit to be released, and a published image can never be
   replaced. (`.\build.ps1 -Trial` builds the folder as it is, to try
   something out. Those programs say `<version>-trial` and cannot be signed.)
3. Publish the container image of the same commit: Actions, "image", Run
   workflow, with the version. It prints the digest, and the SHA-256 of the
   program in the image for each processor. Those must be the two
   `whitehat-linux-...` lines of `dist\SHA256SUMS.txt`: the same source gives
   the same bytes there and here.
4. Add the image to the list:
   `go run .\cmd\whitehat-sign image -version <version> -digest sha256:<digest>`
5. Sign, in your own window. The tool checks first that `dist\` holds the
   files on the list and no other, then asks for the version and the
   passphrase. It cannot check the image; that was step 3. It refuses a key the
   last release does not carry, because no installed whitehat would take it:
   `go run .\cmd\whitehat-sign sign -version <version> -key <the key file>`
6. Publish the release `v<version>`, its tag on the commit of step 2, with
   every file of `dist\`, among them `SHA256SUMS.txt` and
   `SHA256SUMS.txt.sig`. Upload them to a draft and
   publish that, so that no computer sees a release that is half there.

If something has to be fixed after step 3, the fix needs a new version number:
an image and a list that come from different source do not belong together.

Every computer whose charter says `self_update` installs what you signed, so
the signature is the release. Nothing else is asked of anyone.

## What is checked every day

`.github/workflows/daily.yml` runs once a day and after each release. It
scans the code of `main` for known vulnerabilities, runs the code checks and
feeds garbage to everything that reads a file (fuzzing). It also checks the
newest release: the signature, the files against the list, the programs built
again from the source of the tag (`whitehat-sign rebuild`; the same source
and Go release give the same bytes on any computer), the image and the program
in it against the list, and what is known about it by now.

When something is wrong it opens an issue. What needs the network is tried
four times; when it still does not answer, the issue says that the check could
not be made, which is not the same, and the next check that goes through closes
it. The other issues stay open until you close them, and get a comment each day
it is still so. When a newer Go release fixes a vulnerability, it tries that
release out, puts the change on a branch and opens an issue with the link that
makes it a pull request. It merges and releases nothing: that stays with you. GitHub stops scheduled runs in a
repository without any activity for 60 days; press "Enable" on the Actions
page then.

`.github/workflows/update.yml` runs after each release and once a week. It
installs the release before the newest on Windows, Linux and macOS computers of
GitHub's and lets its hourly run bring it up to date, as it does for everyone
who said yes to that. Look at it before you count on a release arriving by
itself.

If the Windows programs are signed as described next, the bytes change with
the signature, and the daily rebuild would report them as different: compare
them without their signature before switching that on.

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
and notarisation, which this script does not do; the README says how to
download whitehat there without it. The list of hashes that the owner signs
covers them all the same, and an update on those systems goes by that.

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
