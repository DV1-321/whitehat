# Security review: findings and scope for an outside audit

This file has two parts. The first is an internal review of whitehat 0.3.14
(commit `1a9b0f4`, December 2026): what was looked at, what was found, and
what was changed. The second is a scope an outside auditor can work from.

The internal review is not a substitute for an outside one. It was done by
the project's own contributors, with access to a Linux build only: the
Windows paths were read, not run.

## Part 1: internal review

### What was looked at

| Area | Code | Why it matters |
|---|---|---|
| Elevated actions | `internal/fix`, `internal/remediate`, `internal/isolate`, `cmd/whitehat/fix.go` | They change the computer with administrator rights |
| The button page | `internal/ui`, `internal/auth` | A browser reaches it, and it starts the elevated actions |
| Fixes a model picks | `internal/fix/proposal.go`, `internal/llm` | The model reads text a host or feed controls |
| Windows setup program | `cmd/whitehat-setup`, `internal/setup` | Runs elevated and installs binaries that later run as SYSTEM or admin |
| Threat data | `internal/feeds` | Downloaded from the internet and parsed |
| Shared decisions | `internal/pool` | Files written by other people, fetched with git |

Not covered in depth: the assessment rules themselves (`internal/assess`), the
report and PDF writers, the live watch, decoys and log trimming. They were
skimmed for file writes and command execution only.

### What the code already does well

Most of the controls listed in [HARDENING.md](HARDENING.md) are present in
the code as described. In particular: the button page checks Host, a session
token, Origin and (optionally) a passkey or passphrase; each button runs a
fixed argument list; finding keys and proposal IDs are matched against
strict patterns before they reach a command line; a model's choice of a
built-in fix is stored with its SHA-256 and the elevated process refuses
anything else;
SSH destinations cannot start with `-` and scripts travel as
`-EncodedCommand`; feeds are HTTPS-only, size-limited and validated before
they replace the old copy; pool bundles are signed with Ed25519 and cleaned
on the way in; git runs with `core.symlinks=false`.

### Findings

Severity is for a home lab where the person running whitehat is an
administrator of the computer. "Same-user" attacks mean a program running as
that person without elevation, which Windows' User Account Control is meant
to keep from gaining administrator rights.

| # | Severity | Finding | State |
|---|---|---|---|
| 1 | High | Elevated actions trust the environment folder | Warning added; refusing is the owner's decision |
| 2 | Medium | Setup program checked osquery in `%TEMP%`, then copied it | Fixed |
| 3 | Medium | Elevated writes into the environment folder could follow a planted link | Fixed |
| 4 | Medium | Setup program copies itself from wherever it was started | Open: tied to code signing |
| 5 | Medium | The elevated program is started from wherever `whitehat` runs | Open |
| 6 | Low | `whitehat fix -propose` read `OLLAMA_HOST`, unlike every other command | Fixed |
| 7 | Low | The model address is not limited to this computer | Warning added |
| 8 | Low | The page's session token travels in the address once | Open |
| 9 | Low | Two reads have no size limit | Fixed |

**1. Elevated actions trust the environment folder.** `whitehat fix -yes`,
`remediate -apply` and `isolate` run elevated and read `CHARTER.md`, the
newest `reports/*-findings.json`, `proposals/*.json` and `isolation.json`
from the environment folder. Whoever can write there decides what those
elevated runs do, within the catalogue: for example by changing a finding's
fix target before the press (the elevated run reads a fresh copy of the
plan), or by turning on `model_fixes`. HARDENING.md
says to protect the folder, and the `env-acl` control checks it, but nothing
stops an elevated run when the check fails. Folders on a data drive such as
`D:\` let every signed-in user modify them by default, so this will be the
common case. Suggested change: on Windows, elevated `fix`, `remediate -apply`
and `isolate` run the `env-acl` check first and refuse (or, as a softer first
step, show a warning the person must accept) when it reports `bad`. This
changes behaviour for existing users, so the refusal is left for the owner.
Done so far: elevated `fix`, `remediate -apply` and `isolate` now run the
`env-acl` check first and print a warning, with the command that fixes it,
when it reports `bad` (`remediate.FolderWarning`). They still go ahead.

**2. Setup program checked osquery in `%TEMP%`, then copied it.** The
elevated setup program downloaded the osquery archive to a folder under
`%TEMP%`, checked its SHA-256, extracted `osqueryi.exe` beside it, checked
its signature and read it again to install it. `%TEMP%` belongs to the same
person, so an unelevated program could swap either file between a check and
the next step and have its own program installed in Program Files, where the
collector runs it with administrator or SYSTEM rights. Fixed: the archive and the program now stay in
memory from the hash check to the install, and the signature is checked on
a copy written inside Program Files (`internal/setup`: `Fetch`,
`OsqueryiFrom`).

**3. Elevated writes could follow a planted link.** With finding 1 in place,
someone who can write the environment folder can also put a link where an
elevated run writes a file, and make that write land on another file.
Fixed for `isolation.json` (`internal/isolate`) and the note of the last
run alone (`internal/remediate/alone.go`): both are now written under a
fresh random name and renamed into place, as snapshots already were.
The same pattern was then used everywhere a fixed temporary name was:
reports and their PDFs, digests, the live-watch status, threat-data notes,
decisions, decoy lists, the charter's sharing row, trimmed alerts and
`auth.json`. They now all go through one small package,
`internal/safefile`: `Write` (random name, then rename) and `Append`
(refuses anything but a plain file). The remediation, alert, decision and
charter-change logs use `Append`. Tests cover both.

**4. Setup program copies itself from wherever it was started.** To keep an
uninstaller, the elevated setup program reads its own file
(`os.Executable()`, usually in Downloads) and copies it into Program Files.
The Uninstall entry then runs that copy elevated. Windows lets a running
program's file be renamed, so an unelevated program could put another file
at that path before the copy is made. The setup program is also unsigned,
so the consent prompt cannot show who published it. Suggested change: sign
the setup program and `whitehat.exe`, and have the setup program check that
the copy it makes carries the same valid signature as itself before
registering it.

**5. The elevated program is started from wherever `whitehat` runs.** The
button page elevates `os.Executable()`. When that is the installed copy in
Program Files, all is well. When someone runs a copy they built themselves
from their own folder, a same-user program can replace it between the press
and the elevation. Suggested change: the page refuses to offer elevated
buttons, or warns, when its own program is in a location a non-administrator
can change, using the same check the collector already applies to osquery
(`collect.unsafeBinary`).

**6. `whitehat fix -propose` read `OLLAMA_HOST`.** Every other command reads
the model address from `OLLAMA_HOST_URL`. `OLLAMA_HOST` is Ollama's own
setting for where the server listens, often `0.0.0.0` or a value without a
scheme, so the fix command would have used a different, often broken,
address from the rest of whitehat. Fixed: it reads `OLLAMA_HOST_URL` too.

**7. The model address is not limited to this computer.** The findings sent
to the model are drawn from inventories. If `-ollama` or `OLLAMA_HOST_URL`
names another computer, they leave this one, over plain HTTP. That may be
intended (a model on another machine in the lab), but the docs promise a
local model. Done: whitehat now prints a note, once per address per run,
when the model is not on this computer, and says when the link is
unencrypted (`llm.Away`). It does not refuse, since a model on another
computer in the lab can be intended.

**8. The page's session token travels in the address once.** `whitehat ui`
prints `http://127.0.0.1:<port>/?t=<token>`; the page then moves it to a
cookie. The address stays in the browser's history while the page runs.
Anyone who can read that history is usually the same person, and the token
dies with the process, so this is low. Suggested change: make the token in
the address single-use and give the cookie a different, fresh value.

**9. Two reads have no size limit.** The EPSS file is gunzipped without a
cap (`feeds.ParseEPSS`), and a pool member's signature file is read whole
(`pool.receiveOne`). Both come from sources the person chose, so this is
low. Fixed: the unpacked EPSS file is capped at 256 MB and a larger one is
refused, not silently cut short; the signature file is read only up to
1 KB.

### Changes in this review

- `internal/setup`, `cmd/whitehat-setup`: finding 2.
- `internal/safefile` and its callers: finding 3.
- `internal/remediate` (`FolderWarning`), `cmd/whitehat`: finding 1 (warning).
- `cmd/whitehat/fix.go`: finding 6.
- `internal/llm` (`Away`): finding 7 (warning).
- `internal/feeds`, `internal/pool`: finding 9.

`go test ./...` passes on Linux. `GOOS=windows go vet ./...` and a macOS
build pass. The Windows setup program has not been run after the change; it
should be tried once on a Windows computer before release.

### A second review: the background updaters (after 0.3.51)

Also internal. It covered the changes made after 0.3.51 (December 2026):
the background updaters (`program-updates`, `choco-updates`,
`maker-updates`, and scoop and npm as the person), the Settings Updates
section, and the scheduled tasks that run them. This time on Windows: the
Windows paths were built and tested there, and the facts below about cmd,
ssh and folder permissions were tried on a Windows 11 computer.

Before it started, one change of the same kind was already made: Windows'
own folders (System32, Program Files, ProgramData) are read from Windows
and the machine's registry, never from environment variables, which any
program running as the person can set.

| # | Severity | Finding | State |
|---|---|---|---|
| 10 | High | Elevated PowerShell loaded a .NET profiler named in the person's environment | Fixed |
| 11 | Medium | `%ProgramData%\whitehat` could be changed without administrator rights | Fixed |
| 12 | Medium | Over SSH, `ssh` was found on `PATH` and read the account's own settings | Fixed |
| 13 | Medium | `Install-Whitehat.ps1` deleted a folder named by an environment variable | Fixed |
| 14 | Low | The live watch's failure stamp was written in `%TEMP%` | Fixed |
| 15 | Low | Long fixes over SSH went past cmd.exe's 8191-character line | Fixed |
| 16 | Low | Over SSH to a host whose shell is bash, PowerShell was not found | Fixed |

**10. .NET profiler.** Variables such as `COR_ENABLE_PROFILING`,
`COR_PROFILER_PATH`, `DOTNET_*` and `APPDOMAIN_MANAGER_*`, set in the
person's own environment (`HKCU\Environment`), make every .NET program they
start load a DLL of the setter's choice, and powershell.exe is one. The
elevated scheduled tasks ran whitehat through PowerShell, so a program
running as the person could have had code run with administrator rights
(ATT&CK T1574.012). Fixed: the elevated tasks start whitehat.exe directly
(collection and automatic remediation) or through `conhost.exe --headless`
(the live watch; since 0.3.65 it too is started directly, with the computer),
and every program whitehat starts gets an environment
without those variables (`winps.Env`). `whitehat tasks` names an elevated
task that still goes through PowerShell; tasks registered by earlier
versions must be registered again with this version's scripts.

**11. `%ProgramData%\whitehat`.** Windows lets any account add files to a
new folder under ProgramData, and earlier versions left the decoy list and
the machine's remediation log there, owned by the person. Elevated commands
act on both: `decoy remove` deletes the files the list names, and
`remediate -undo` sets controls back to what the log says they were. A
program running as the person could have added a record to either. Fixed
(`internal/admindir`): the folder is made, or taken over, with Administrators
as owner and only SYSTEM and Administrators allowed to change it, and links
are refused. Commands that write the decoy list now need an elevated
prompt. A list written by an earlier version is shown to the person, who
types `TRUST` before it is used (after the third review, also a list whose
note of what whitehat last wrote is missing or differs; see finding 18
below); an existing remediation log that could be
changed without administrator rights is refused, with advice. The setup
program takes the folder over when it installs.

**12. `ssh`.** With administrator rights, whitehat ran `ssh` found on
`PATH`, which the person's own account can change, and ssh read the
account's `~/.ssh/config`, which can name a command to run
(`ProxyCommand`). Fixed: whitehat runs Windows' own ssh, or one that passes
the same checks as the collector's osquery (`scan.SSHClient`), with
`-F none` when elevated, and with the cleaned environment.

**13. Install script.** The script removed a leftover
`${env:ProgramFiles(x86)}\whitehat` folder, recursively, as an
administrator; the variable can be set by the person's account. Fixed: the
folder comes from the machine's registry, is used only when it differs from
Program Files, and is passed with `-LiteralPath`.

**14. Failure stamp.** When the live watch could not start it showed one
message box, and noted that in a stamp file in `%TEMP%`. Elevated, that
write could follow a link planted there. Fixed: elevated, the stamp is kept
in `%ProgramData%\whitehat` and written with `safefile`; it is read only if
it is a plain file.

**15. Long fixes over SSH.** Windows' ssh server runs the command through
`cmd.exe /c`, which refuses lines over 8191 characters; several updater
fixes, sent as `-EncodedCommand`, were longer, and failed on the other host.
Fixed: the command line now carries only a short fixed starter, and the
script travels on standard input, base64-encoded.

**16. bash as the remote shell.** A host whose OpenSSH default shell is Git
Bash turned the PowerShell path's backslashes into nothing. Fixed: the path
is written with forward slashes, which cmd, bash and PowerShell all accept.

One suggestion was not taken at first: that `Install-Whitehat.ps1` stages
osquery in `%TEMP%` before checking it. The reasoning was that the person
chooses the files the script installs; but the script downloads osquery
itself, so that reasoning was wrong. See finding 21 below.

Not yet tried on a real host: the script-on-standard-input transport over
SSH (tested through `cmd.exe /c` on one computer), and the tests that need
administrator rights (`internal/admindir` `TestEnsure`), which skip
otherwise.

### A third review: the fixes of the second (before 0.3.52)

Also internal: three separate reviewers, each given the code of the three
commits above and not the reasoning behind them, on Windows. They looked at
the decoy list and the folder takeover, at the SSH transport and the
scheduled tasks, and at what an upgrade from 0.3.51 changes.

| # | Severity | Finding | State |
|---|---|---|---|
| 17 | High | `TRUST` wrote the decoy list as read a second time, not the records the person was shown | Fixed |
| 18 | Medium | A decoy list an earlier version had rewritten with administrator rights was taken without a question | Fixed |
| 19 | Medium | An elevated `ssh` still ran programs that variables of the person's environment name | Fixed |
| 20 | Medium | An elevated task that starts a build's copy (`whitehat-windows-amd64.exe`) was no longer judged | Fixed |
| 21 | Medium | `Install-Whitehat.ps1` checked osquery in `%TEMP%` and only warned on a bad signature | Fixed |
| 22 | Medium | On the other host, an administrator's SSH session is built from that account's own settings | Documented |
| 23 | Medium-low | A path in the decoy list could print as another file | Fixed |
| 24 | Medium-low | Collections went on using a decoy list that might not be whitehat's, and said nothing | Fixed |
| 25 | Low-medium | After an upgrade, tasks still started through PowerShell were called "not working" and urgent | Fixed |
| 26 | Low-medium | An elevated `ssh` reads no `~/.ssh/config`, and its error did not say so | Fixed (message), documented |
| 27 | Low | A remote script whose last statement failed reported success | Fixed |
| 28 | Low | The failure box's note was trusted whoever wrote it, and with a time in the future | Fixed |
| 29 | Low | A program that had the old folder open before the takeover keeps its rights | Documented |
| 30 | Low | `decoy plant`, now elevated, followed a junction in the folder named | Fixed (Windows) |
| 31 | Low | Smaller: an empty old list stopped `TRUST`; advice that lost `-HostName` and `-Model`; elevation and `-yes` not documented; a console host matched by name only | Fixed |
| 32 | Low | The live watch's task result is always 0; the daily collection has no network sign-in | Documented |

**17. What was shown is what is written.** The person read the list, typed
`TRUST`, and whitehat then read the file again and wrote that. Until it is
written anew, the old file can still be changed by a program running as the
person (an owner keeps the right to change a file's permissions), so a list
swapped while they read would have been written with administrator rights,
and `decoy remove` would have deleted what it named. Fixed: the records shown
are the records written.

**18. Lists rewritten by earlier versions.** From 0.3.26, `decoy account`,
`audit` and an elevated `remove` rewrote the list with administrator rights,
copying what they had read from the folder the person could change; such a
list passed the owner check without a question. Fixed: on Windows, whitehat
keeps a note of the SHA-256 of the list it wrote (`decoys.json.sha256`, in the
same folder). A list without the note, or different from it, is shown for
`TRUST` once.

**19. `ssh` helpers.** `-F none` keeps `~/.ssh/config` out, but `ssh` also
runs the program named in `SSH_ASKPASS` or `SSH_SK_HELPER` and loads the
library in `SSH_SK_PROVIDER`, and the person's account can set all three.
Fixed: with administrator rights they, and `DISPLAY`, are taken out.

**20. Task forms.** The second review's direct and console-host forms were
read only when the program was named exactly `whitehat.exe`, while the old
PowerShell form took any `*whitehat*.exe`. A task with administrator rights
that starts a build in a folder the person can write was then not judged at
all. Fixed: the same names are read in every form; a console host counts only
from Windows' own folder; PowerShell behind `conhost.exe` or `cmd.exe` counts
as PowerShell; and an elevated `whitehat *` task that cannot be read is said.

**21. Install script.** The zip's hash was taken in `%TEMP%`, the zip was
then read again to unpack it, and the unpacked `osqueryi.exe` was copied to
Program Files; a program running as the person could swap either in between,
and a bad signature was only a warning. Fixed: everything is checked and
unpacked in a folder inside `Program Files\whitehat`, and a signature that is
not valid stops the script.

**22. The other host's session.** Windows' SSH server builds an
administrator's session from that account's own environment variables, and
runs `cmd.exe` without `/d`, so its AutoRun command runs first. A program that
runs as that account there, without administrator rights, can therefore put
something in place that runs with them at the next SSH sign-in, whoever
starts it. Clearing variables in whitehat's command would come after AutoRun
and would not help. Documented in HARDENING.md, with the advice to use an
account for SSH that is not used for everyday work there.

**23 and 24. The list as shown, and as used.** A path may now hold no
control or formatting character and no `.` or `..` part: a carriage return
could hide what came before it on the screen, and Windows removes `\..`
before it looks at the rest. Collections still check the decoys on a list
that may not be whitehat's own, and the assessment raises a medium finding
that asks the person to run `whitehat decoy review`.

**25. Upgrade messages.** The second review asks for tasks still started
through PowerShell to be registered again. They run, so they are no longer
called "not working", urgent, or a reason for a phone message: they are a
to-do on the agent's list, a warning in doctor, and a note on the page. A
whitehat older than this code reads the problem from the other computer's
inventory with a detail line now.

**27. Exit status over SSH.** With the script on standard input, a last
statement that failed without stopping it (a program that exited with an
error, a written error) left the exit status at 0. Fixed: the script ends as
`-Command` did, with 1 in that case.

**29. Handles opened before the takeover.** A program that had
`%ProgramData%\whitehat` open, with the right to change its permissions, from
before whitehat took the folder over keeps that right until it closes the
folder. Taking over by making a new folder would lose the remediation log
that `-undo` reads. Documented: sign out or restart after the upgrade.

Not verified: whether a group policy that makes the creator, not
Administrators, the owner of what administrators create ("Default owner for
objects created by members of the Administrators group") makes whitehat's own
files fail the owner check; and, outside these commits, `whitehat pool`
finds `git` through `PATH`, which matters only if pool sync is ever run with
administrator rights (its task runs without them).

## Part 2: scope for an outside audit

### What whitehat is

A Go program (standard library only) that collects host inventories with
osquery, compares them with public threat data, and writes reports. With the
charter's permission it can also change computers: switch protections back
on, disable a service, task or startup item (also when a local model picked
that built-in fix and a person approved it), or cut the computer off the
network. It runs
on Windows, Linux and macOS; most changes are for Windows only today. On all
three it can start with the computer and update itself. See
[DESIGN.md](DESIGN.md) and [HARDENING.md](HARDENING.md).

### Assets

1. Administrator, SYSTEM or root rights on each computer whitehat runs on.
2. The person's SSH access to other hosts (used for remote fixes).
3. The environment folder: inventories (a map of the network's weak spots),
   the charter (what whitehat may do), and the sign-in state.
4. The integrity of reports: a hidden finding is a missed attack.
5. The key releases are signed with.

### Who could attack, and from where

| Attacker | Reaches whitehat through |
|---|---|
| A website the person visits | The browser, towards the button page on 127.0.0.1 |
| A program running as the person, unelevated | Files in the person's folders, `%TEMP%`, the environment folder, the button page's port |
| Another user of the same computer | The environment folder, if its permissions allow |
| A compromised host in the lab | Its inventory: names, versions, text that a model will read |
| A threat-data publisher, or someone between | Downloaded feeds |
| A member of a decision-sharing group | Their signed bundle, and the git repository |
| Someone who controls the place whitehat is published | The release's files, its list of hashes, the container image |

Out of scope: anyone who already has administrator rights on the computer;
flaws in osquery, Ollama, nmap, git or OpenSSH themselves.

### Questions for the auditor

1. **Elevation boundary.** Can a same-user, unelevated program get code to
   run with administrator rights through any whitehat path: the button page,
   the setup program, the files elevated runs read or write, scheduled tasks
   the scripts register? (See findings 1, 3, 4 and 5.)
2. **The button page.** Can another origin, DNS rebinding, a second local
   user, or a stolen cookie press a button? Is the WebAuthn verification in
   `internal/auth` correct (challenge binding, RP ID, flags, counter)?
3. **A model's pick of a built-in fix.** whitehat no longer runs a command a
   model wrote (the deny-list `fix.Screen` is gone). A model picks from a
   list whitehat makes (`fix.Suggest`) or names a fix (`fix.Choose`). Can
   text in an inventory steer either path to a harmful built-in fix?
4. **Command construction.** Is any value from a host, feed, model or the
   charter ever placed in PowerShell text, an ssh argument or a git argument
   without the checks the code claims? Start from every `exec.Command`.
5. **Parsing.** Snapshots, OSV, KEV, MSRC CVRF, EPSS, nmap XML and pool
   bundles: can any of them crash whitehat, exhaust memory, write outside
   the environment folder, or plant text that the report shows as a finding?
6. **Log trimming.** Can a crafted file name or link make `whitehat trim`
   remove something it does not own?
7. **Setup program, `whitehat install` and the install scripts.** Are the
   downloads, hash checks, signature checks and file permissions right on
   Windows, Linux and macOS? On Linux and macOS, can a program running as the
   person get root to write, or hand over, a file outside their environment
   folder (`internal/safefile/folder_unix.go`)?
8. **Updating itself.** whitehat can install its own newer releases
   (`self_update`) and put its files back (`self_repair`), with administrator
   rights and nobody watching. Can anything but a release signed with the
   owner's key get installed that way: an earlier one, one whose list was
   changed, one swapped between the check and the install? Can a failed update
   leave a computer without a working whitehat?

### Where to start

| Entry point | File |
|---|---|
| Command-line dispatch | `cmd/whitehat/main.go` |
| Button page handler | `internal/ui/ui.go` (`Handler`) |
| Sign-in | `internal/ui/signin.go`, `internal/auth/auth.go` |
| Fix flow | `internal/ui/fix.go` → `cmd/whitehat/fix.go` → `internal/fix` → `internal/remediate` |
| Emergency stop | `internal/ui/ui.go` (`emergency`) → `internal/isolate` |
| Setup program | `cmd/whitehat-setup/main_windows.go`, `internal/setup` |
| Feeds | `internal/feeds/feeds.go`, `sources.go`, `data.go`, `msrc.go` |
| Pool | `internal/pool/pool.go`, `git.go` |
| Collector | `internal/collect` |
| Release signatures, self-repair, self-update | `internal/relsign`, `internal/selfcheck`, `cmd/whitehat/update.go` |

`go test ./...` runs everywhere; `testdata/` holds a sample environment and
sample feeds. What reads a file or an answer from outside has a fuzz test
(`fuzz_test.go` in its package), which a workflow runs for a while every day:
`go test ./internal/snapshot -run '^$' -fuzz FuzzDecode`. `whitehat drill`
attacks test copies of whitehat's own files, charter, tasks and model. A Windows computer is needed for the elevated paths.

### What to send back

A list of findings with severity, steps to reproduce on a test environment,
and a suggested fix. Report privately as described in
[SECURITY.md](../SECURITY.md).
