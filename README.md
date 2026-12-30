# whitehat (working name)

[![checks](https://github.com/DV1-321/whitehat/actions/workflows/ci.yml/badge.svg)](https://github.com/DV1-321/whitehat/actions/workflows/ci.yml)

> **Take back your peace of mind.**
> Security used to belong to companies with budgets, while everyone else got
> the breach notice. We're banding together to fight back: open tools, plain
> English, your network, your rules. Help us shrink the old-world-order (OWO)
> threatscape, one home network at a time.

A defensive agent for a small environment such as a home lab. It learns what
each host runs, keeps a local copy of public threat data, and writes a
plain-English report of what needs attention. Every finding names the evidence
it rests on, and every report says what was not checked.

**What it does for you**

- **Checks your computers** (Windows, Linux and macOS, an Android phone on a
  cable, a Kubernetes cluster) and your home router: missing updates, programs
  with known weaknesses, open ports, weak settings, backups that stopped, and
  what changed since the last look.
- **Fixes what it finds.** Press **Fix this** on a problem, or **Fix all** for
  everything it can fix by itself. Most fixes are for Windows; see
  [the built-in fixes](#the-built-in-fixes).
- **Watches for an attack** every minute while the computer is on, tells you
  (on your phone too, if you set that up), and can block a known attacker's
  address by itself.
- **Looks after itself.** It installs its own newer releases, only ones signed
  with its owner's key, puts its own files back when something changed them, and
  tests every week that its alarms and your backup work.
- **Says how you stand.** One page with a score out of 100, a shield by the
  clock on Windows, and a daily, weekly and monthly report.
- **Keeps what it reads at home.** No account, and nothing about your computers
  goes to the internet unless you switch that on; see
  [Where your data goes](#where-your-data-goes).

**Collecting, assessing and reporting change nothing on any host.** What can
change a computer is a fixed list in the program, and each item on it is
either started by you or off until you allow it:

- **Fixes you press** (`whitehat fix`, `whitehat remediate`): switch a
  protection back on, install updates, disable (never delete) a service, task
  or startup entry that runs from a folder anyone can write to, close a port
  nobody uses, take an unused account out of the administrators, remove a
  forward from the router, or block one address.
- **What it may do by itself** on this computer: keep the basic protections on,
  install the updates you ticked, block a known attacker's address for 7 days,
  close unused ports, repair and update its own program, and once a week test
  its alarms with a harmless test file and a switched-off test account that it
  removes again. You switch each on with a press under **Settings** or with a
  question of the setup program. See
  [What whitehat does by itself](#what-whitehat-does-by-itself).
- **The emergency stop** (`whitehat isolate`) cuts a computer off the network.
  You start it. Only if you write it into the charter does the live watch do it
  by itself.
- **Decoys** (`whitehat decoy`): files, an account or a port that nobody has a
  reason to touch. Only you set them up.

The charter is the file with your rules. It is yours: whitehat writes a row of
it only at your press, answer or command, and what it may do on *another*
computer, or cutting the network by itself, is never a press: you type those
rows.

Each change is recorded, and most can be undone. Nothing a local model
suggests runs until you have read and approved it.

Its starting point: *know the environment, know the threats*.

## Install

No building, no command line on Windows. The rest of this page is for people
who want to know how it works; this part is all you need.

**Windows 10 or 11**

1. Open the [latest release](https://github.com/DV1-321/whitehat/releases/latest)
   and download `whitehat-setup-<version>-windows-amd64.exe`.
2. Double-click it. Windows may say "Windows protected your PC", because Tenkai
   cannot sign its programs yet: press **More info**, then **Run anyway**. When
   Windows asks whether the app may make changes, press **Yes**.
3. It asks five questions. Pressing Enter for each gives you the green shield
   on the desktop, whitehat starting with the computer, whitehat keeping itself
   up to date, and whitehat taking care of the safe things by itself: it
   switches your protections back on, repairs itself, tests its alarms and
   your backup each week, blocks known attackers' addresses and closes ports
   nobody uses. (One question is about the taskbar: Windows lets only you pin
   there, so the setup shows you how.) Each can be switched off later under
   **Settings**.
4. Double-click the green shield, **Tenkai Security**. The first time, whitehat
   sets itself up for this computer and asks how you want to sign in to its
   page. Then press **Check this computer**: Windows asks once for
   administrator approval, and a few minutes later the page shows what it found.
   Press a problem to open it; where whitehat can fix it, it has a **Fix this**
   button. **Fix all** on the Dashboard does everything whitehat can fix by
   itself, one after the other, with one Windows prompt, and then looks again.
   If you close the page, double-click the shield again and it comes back.

**Mac or Linux**

Open Terminal, paste these lines and press Enter. They download the newest
release for your computer, check it against the release's list of SHA-256
sums, and start the installer, which asks for your password and three
questions (press Enter for each). If anything goes wrong the last line says
so, and nothing is installed.

```sh
v=$(curl -fsSL https://api.github.com/repos/DV1-321/whitehat/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
[ -n "$v" ] || echo "Could not find the newest release. Wait a few minutes and paste the lines again."
os=$(uname -s | tr A-Z a-z); case $(uname -m) in x86_64|amd64) a=amd64;; *) a=arm64;; esac
f=whitehat-$v-$os-$a; cd "$(mktemp -d)"
curl -fLO "https://github.com/DV1-321/whitehat/releases/download/v$v/$f.zip" -O "https://github.com/DV1-321/whitehat/releases/download/v$v/SHA256SUMS.txt" &&
grep "  $f.zip\$" SHA256SUMS.txt | (command -v sha256sum >/dev/null && sha256sum -c - || shasum -a 256 -c -) && unzip -q "$f.zip" && cd "$f" && sudo ./whitehat install ||
echo "Stopped. whitehat was not installed: the download failed or did not match the list, or the installer said why above."
```

Then open **Tenkai whitehat** from Applications or the menu. More in
[Linux and Mac](#linux-and-mac).

**Good to know**

- **Finding your way.** The side bar of the page has Dashboard, Findings,
  Activity, Tools, History and Settings. Under **Tools** you can type what you
  want in your own words, such as "I think I was hacked", and it finds the
  button for it. A bar shows how far a check or a fix is, and the page updates
  by itself.
- **The page keeps to plain words.** **Developer mode**, at the bottom of the
  side bar, also shows the technical detail: commands, evidence and logs.
- **Not a problem?** Press **I expect this** on it, and then **Confirm my
  answers**. One administrator prompt confirms all the answers that wait, so
  that a program running as you cannot hide a problem by answering for you.
- **To take a fix back,** open **Activity**. **Undo** is beside what whitehat
  did by itself, and **Take a fix back** lists every change that can be undone.
  It then stays that way until you press **Fix this** on it again. Installed
  updates cannot be undone.
- **Get the emergency stop ready before you need it** (Windows). Its button
  works only once your charter has the row `| emergency_isolation | allowed |`
  in its Rules table; see [The charter](#the-charter).

## Project health

Measured on 2026-12-29, on the source of release 0.3.85. The checks
run again on every push; the badge above and the
[Actions tab](https://github.com/DV1-321/whitehat/actions) show the current
result.

| Check | Result | How it is measured |
|---|---|---|
| Tests | 1175 passing (with 352 sub-tests), 0 failing, 12 skipped | `go test ./...` on Windows; they also run on Linux and macOS at every push. The 12 skipped need administrator rights, a real osquery, a live host, this computer's own administrators or backups, the right to make symbolic links, a POSIX system, or a computer without an SSH client; those for administrator rights run at every push |
| A real install | passes | at every push, on a Linux computer and a Mac of GitHub's: whitehat is installed, starts with the computer, reads it, is replaced by a newer version and removed (`.github/bin/trial`) |
| A real self-update | passes | after each release and once a week, on Windows, Linux and macOS computers of GitHub's: the release before the newest is installed, and its hourly run fetches the newest one, checks who signed it, installs it and tries it out (`.github/workflows/update.yml`) |
| Test coverage | 74.6% of statements overall | `go test -coverprofile` over `cmd` and `internal` |
| Coverage of the core logic | antivirus 100.0%, glance 100.0%, relsign 95.2%, watch 93.3%, hunt 92.7%, assess 92.6%, agent 92.3%, brief 89.9%, remediate 89.7%, investigate 88.4%, charter 86.4%, startup 85.8%, llm 85.5%, feeds 83.4%, fix 83.3%, trim 82.3%, decide 81.9%, seal 79.9%, report 79.9%, ui 78.1%, selfcheck 70.7% | same run, per package |
| Known vulnerabilities | 0 found in the code for Windows, Linux and macOS | `govulncheck` with the Go release that whitehat is built with, at every push and every day, against the Go vulnerability database of that day |
| Third-party dependencies | 0 | `go.mod` requires nothing; the standard library only |
| Secrets in the code or history | 0 found in the whole history | `gitleaks` 8.30.1 over every commit; it also runs before every commit and every build |

What the numbers do not say: the command-line entry points have few automated
tests (`cmd/whitehat` 36.2%, the Windows setup program 22.8%); the
parts that talk to osquery, nmap and the network adapters are tested against
recorded output rather than the real tools (collect 65.1%, scan 58.8%,
isolate 70.7%); and none of this has had an outside security review. The
internal reviews, and what they found, are in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

## What it does

Most people use the page, which has a button for everything a home needs.
Behind it are the commands below. Once whitehat is installed, `whitehat` works
in every new terminal window, and most commands that need administrator rights
ask for them themselves.

### Reading your computers

| Step | Command | Where it runs | What happens |
|---|---|---|---|
| Collect | `whitehat collect` | each host, as administrator/root | Runs a fixed, compiled-in list of read-only osquery queries through a one-shot osquery shell, then exits. No service, no listening port, no extensions. Writes one snapshot file. |
| Feeds | `whitehat feeds update` | anywhere with internet | Downloads CISA KEV, FIRST EPSS, OSV.dev advisories (Debian and Go), Ubuntu's own security notices, Microsoft's monthly security releases, CISA's Vulnrichment archive of CVE records (SSVC, and the program versions a record names), two public lists of known attacker addresses, each downloaded whole, and whitehat's own list of releases. Records URL, time, SHA-256 and license for each; see [docs/SOURCES.md](docs/SOURCES.md). Keeps the last good copy if a source fails. |
| Assess | `whitehat assess` | anywhere (no internet needed) | Matches snapshots against the threat data with deterministic rules and writes the report, an environment model per host, and a knowledge note per CVE that matters. |
| Track changes | `whitehat assess`, `whitehat changes` | anywhere | Every snapshot is kept. Each assessment compares a host's newest snapshot with the one before it, lists what changed, and raises a finding for a new administrator, account, SSH key or (on Windows) listening port, and for a snapshot that comes from other hardware than before. `whitehat changes` prints the whole history. |
| Programs that start by themselves | `whitehat collect`, `whitehat assess` | each host | Startup items, scheduled tasks (Windows), cron jobs (Linux) and launch agents and daemons (macOS, without Apple's own) are collected: the name and the program, never the arguments, which can hold passwords. Where a launch item starts a shell, the script it is handed is kept as the program. One that runs from a temporary or shared folder is a finding; a new one counts as a small sign in the look-back. On a Mac, macOS keeps the list of startup items from a program without Full Disk Access; whitehat then says the list could not be read, and gives no all-clear. The launch agents and daemons are read apart from that list and are still checked. |
| Installed programs with published weaknesses | `whitehat assess` | anywhere | Compares the programs installed on a Windows host (7-Zip, Chrome, Firefox, Java, Python, Node.js, Git and eleven more it knows by name) with the versions public CVE records name, on your machine. Other programs, Microsoft Edge and Microsoft Office are not compared, and the report says so. See [docs/SOURCES.md](docs/SOURCES.md), "Installed programs". |
| How a program was built | `whitehat inspect [-modules] <file>...` | the computer the file is on | Reads program files without running them: build-time protections, the Go modules compiled in, an Electron app's switches. A collection does the same for the programs that listen or start with the computer. See docs/AGENT.md. |
| What is installed | `whitehat sbom -env <dir> [-host <name>]` | the machine that holds the environment | Writes a software bill of materials (CycloneDX 1.5) for each host from its newest inventory, into `sbom/`. A round keeps it current. It lists what a collector can see installed and says that it is incomplete. See docs/AGENT.md. |
| Ransomware readiness | `whitehat collect`, `whitehat assess` | each host | Reads, never opens, the three things that decide how ransomware ends: a backup kept away from the computer (Windows Backup, File History, OneDrive folders; Time Machine; common Linux backup timers), whether Windows saved the BitLocker recovery key anywhere, and Microsoft Defender's Controlled folder access. No backup, or backups that stopped for 7 days, is a finding; on Windows and macOS Fix this opens the backup settings for you to choose a disk, and the computer whitehat runs on sends one phone message, if you set those up, when its backups stop. Controlled folder access is turned on in two presses: audit mode first, which stops nothing, and after two weeks fully on, with the count of what it would have stopped. See [docs/HARDENING.md](docs/HARDENING.md#ransomware-readiness). |
| What nobody uses | `whitehat watch` keeps the record, `whitehat assess` reports | the computer itself | The live watch notes, at each check, which of this computer's ports other computers connect to, and keeps that record where only administrators can change it. A port nobody connected to for 30 days, and an administrator account nobody used for 30 days, are findings (on Linux and macOS the account only when the computer ran those 30 days without a restart). Fix this closes the port to other computers with one firewall rule of whitehat's own (Windows, and Linux with nftables), or takes the account out of the administrators group (Windows, macOS, Linux), never the account you are using or the last other administrator; `whitehat fix -undo` reverses either. With `unused_ports \| close` whitehat closes such ports by itself, but never those of SSH, Remote Desktop, VNC and Windows remote management; administrators are never changed without your press. See [docs/HARDENING.md](docs/HARDENING.md#closing-what-nobody-uses). |
| The home router | part of `whitehat agent`, once a day | the computer whitehat runs on | Asks the home router over UPnP, from inside the home, whether any program may open ports to the internet and which ports it forwards to which computer. It only reads. UPnP switched on, and each forward the charter does not expect (Expected listeners with bind `internet`), are findings. Fix this on a forward asks the router to remove it, without administrator rights, and `whitehat fix -undo` puts it back. Windows, macOS and Linux; tested against recorded router answers, not yet on a real router. See HARDENING.md, "The home router". |
| Other devices | `whitehat collect`, `whitehat assess` | each host | The collector reads the list each computer keeps of the devices it has just talked to on its own network. The assessment reports the ones that are neither in the charter nor collected. Nothing is sent onto the network to find them. See [docs/DEVICES.md](docs/DEVICES.md). |
| Outside view (optional) | `whitehat scan`, `whitehat scan -ssh` | one host, started by you; needs nmap | A TCP connect scan of the charter's hosts with fixed arguments, to see which ports really answer through the firewalls. Ports that answer and are not in the charter become a finding. `-ssh` also asks each SSH server on port 22 which ways of signing in it offers; no password or key is sent. See HARDENING.md for the limits. |
| A phone on a cable | `whitehat collect-android -env <dir> -host <name>` | the machine that holds the environment; needs adb | For a host with os `android` and collector `adb`. You connect the phone and approve the computer on its screen; a fixed list of read-only commands runs, and the adb server and its key are gone afterwards. See [docs/ANDROID.md](docs/ANDROID.md). |
| Read a Kubernetes cluster | `whitehat collect-k8s` (a pod you set up once) | inside the cluster | Which pods reach into the machine, which services are open to the outside, which folders of the machine pods are handed, who holds cluster-admin. GET requests only, with a service account that may only look. See docs/K8S.md. |
| Daily collection | `scripts/Schedule-Collect.ps1`, `whitehat collect -scheduled` | each Windows host | Off by default. With `scheduled_collection \| daily` (or `hosts`) in the charter, a task you register once collects that computer's inventory every day, so the look-back has a point per day. Same read-only collector; no credentials; the task reaches no other host. It runs whether or not you are signed in, without your network sign-in, so keep the environment folder on a local disk. |

### Fixing

| Step | Command | Where it runs | What happens |
|---|---|---|---|
| Fix a finding | `whitehat fix -env <dir> -list`, `-key <finding>`, `-undo`, `-propose` | this computer; another host only if the charter allows | On a new charter a fix runs when you press **Fix this** (`auto_actions \| approve`); `none` switches that off, under Settings or in the charter. Which fixes there are, and which can be undone, is under [The built-in fixes](#the-built-in-fixes). A fix checks the computer itself before it acts, and is logged. **Undo** on the Activity page (or `-undo -list`, then `-undo -id <name>`) takes one back, and whitehat does not make it again by itself until you ask for it. `remote_fixes \| ssh` lets you send most of them to another Windows host over your own SSH access; blocking an address, closing a port and changes to the administrators or the router are done on that computer's own page. `model_fixes \| approve` lets a local model suggest something for a finding with no built-in fix: it picks one of the built-in fixes from a list whitehat makes (`-propose`, or "Suggest a fix" on the page), or names one at the end of an investigation. The model writes no command, and its pick runs only after you approve exactly what was shown. See HARDENING.md for what each of these does not protect against. |
| Fix everything it can | `whitehat fix -env <dir> -all`, or **Fix all** on the page | as above | The built-in fix of every open finding that needs no further question, one after the other, with one administrator prompt; then the computer is read again. A fix that asks first waits for its own press: one that removes something for good, one that changes what this computer can reach or who administers it, and turning Controlled folder access fully on. |
| Check protections | `whitehat remediate`, `whitehat remediate -apply`, or the Check protections and Fix protections buttons | the computer to protect; `-apply` as administrator | Checks a fixed list of baseline protections on that computer and can switch wrong ones back on. `whitehat remediate -list` prints every check and fix command. The charter's `auto_actions` rule sets the limit: `none` reports only, `approve` fixes when a person asks, `safe` also lets a scheduled task fix unattended (`whitehat tasks -register`). It never deletes or uninstalls anything, and "Fix protections" installs no update: an update runs only when named with `-only`, by Fix this or Fix all, or from the scheduled task when you ticked it under Settings, Updates. Every change is logged in `remediation-log.jsonl`. On Linux the list is one entry so far, the security updates of the package manager (`linux-updates`); on a Mac it is empty. |
| Check again after a fix | `whitehat recheck [-env <dir>] [-host <name>]`, or the "Check this computer again" button | the computer you fixed something on, as administrator | A finding is written from the last collection, so a problem you just fixed would stay on the list until the next one. This reads the computer again (the same read-only collection) and assesses, then says which findings are gone, which are new and which are still there. `whitehat fix` and `whitehat remediate -apply` end with it on the computer they changed. Another Windows host is read again over your own SSH access (the `ssh` column of the charter), with the whitehat installed there doing the reading: with this command, with its "Read ... again now" button on the page, or, where the charter says `scheduled_collection \| hosts`, by a round. The overview marks every host that was last read more than a day ago, so that a problem you fixed there since does not look as if it had been seen today. |
| Block one address | `whitehat contain -env <dir> -block <address>`, `-undo`, `-status` | this computer, as administrator | Off unless the charter says `containment \| allowed`. Blocks one IPv4 address at this computer's firewall, in both directions, started by a person. With `containment \| auto` the live watch also blocks, for 7 days, an address this computer talks with that a list of known attacker addresses names, and nothing else; not a scanner that connected to a service this computer offers. It refuses this computer's own addresses, its gateway, the Tailscale range and every address in the charter, and holds 16 at most; `-for 24h` lets a block end by itself, and an address you unblock is not blocked again by the watch until you ask. Windows (Windows Defender Firewall), Linux (nftables, or iptables where nft is not installed) and macOS (pf), IPv4 only; the macOS way has not yet run on a real Mac. See docs/HARDENING.md, "Blocking one address". |

### Watching, and when something is wrong

| Step | Command | Where it runs | What happens |
|---|---|---|---|
| Live watch | `whitehat watch -host <name> -popup`, `whitehat watch -status`, or the Live watch status button | the computer to watch, as administrator | Re-checks that computer every minute with a small fixed set of read-only queries and looks for signs of an attack in the last 30 minutes: malware an antivirus could not remove, antivirus switched off, a cleared event log, a service installed from a temporary folder, a program there that listens or was set to start by itself, a burst of failed sign-ins, a new administrator or account, a new SSH key (Linux), contact with an address on a list of known attackers (one from a range of hijacked networks that connected to a service this computer has offered for half an hour or more is a scanner: no sign, but the round lists the port as open to the internet). One sign is logged in `watch-alerts.jsonl`. Two or more different signs, a decoy that was tripped or a known attacker address send a phone message (when phone messages are set up) and, on Windows, show a message box; with `containment \| auto` such an address is blocked for 7 days. Only two or more different signs, and only if CHARTER.md says `emergency_isolation` is `auto`, cut that computer off the network (undo: `whitehat isolate -undo`). `-dry-run` never cuts anything. "Start with this computer" on the page, or `whitehat tasks -register`, has it start when the computer is switched on. It is a rule checked once a minute, not an antivirus or intrusion detection system; see HARDENING.md for what it cannot see. |
| Compromise warning | part of `assess`, the overview and `whitehat ui` | anywhere | Some findings are signs that something already happened (an event log cleared, malware an antivirus could not remove, a service installed from a temporary folder, antivirus switched off, a program listening from a temporary folder, a new administrator or SSH key, a decoy that was touched, contact with an address on a list of known attackers). One sign on a host is shown as a warning. Two or more different signs on the same host, or contact with a botnet's command server alone, open a "Likely compromise" warning over the page, and the agent's next round opens a case file; `assess -popup` shows a Windows message box. This is a rule, not a measured certainty, and it is only as fresh as the last collection. |
| Emergency stop | `whitehat isolate`, `whitehat isolate -undo`, or the Emergency stop and Reconnect buttons | the computer to cut off, as administrator | Prepare it before you need it: it is off until you write the row `emergency_isolation \| allowed` into the charter, which is on purpose no switch on the page. It disables that computer's physical network adapters and records which, so `-undo` enables exactly those again; one that is unplugged then is switched on by the next Reconnect. Started by a person: the command asks you to type ISOLATE, the button asks twice and Windows asks for administrator approval. Only if you set the rule to `auto` does the live watch also do it by itself, when it sees two or more signs of an attack. It cuts the network; it does not remove anything already running. Windows only so far. |
| A case | `whitehat case -env <dir> [-show <name>]` | the machine that holds the environment | The file for a host that shows signs of an attack: the signs, the evidence files with their SHA-256, and six steps for you. whitehat marks the steps it can see were done; you close it. See docs/AGENT.md. |
| Decoy files | `whitehat decoy plant -dir <folder>`, `status`, `remove` | each host; `plant` and `remove` as administrator | You plant two files with tempting names and random filler in a folder you choose. The list of decoys is kept where only administrators can change it (`%ProgramData%\whitehat`, `/etc/whitehat`), so a program running as you cannot take a decoy off it. On Linux and macOS whitehat's other machine-wide files are in `/var/lib/whitehat`; only this list is in `/etc/whitehat`. Every collection and the live watch then check that they still exist with the same size and change time; a changed or deleted decoy is a high finding and a live-watch sign. Planting never overwrites a file. Someone who only reads or copies a decoy is not seen unless you switch that on (next row), and because this project is public the file names are known to anyone who looks. |
| Decoys that report reads and sign-ins | `whitehat decoy account -name <name>`, `whitehat decoy audit` | each Windows host, as administrator, started by you | Two changes to the computer that you make and `whitehat decoy remove` undoes. `account` creates a disabled local account, in no group, with a random password kept nowhere; a sign-in attempt on it is reported. `audit` switches on Windows' File System auditing and puts an audit entry on the decoy files, so that a read of one is logged. Either is a high finding and, in the live watch, an alarm by itself; alone it never cuts the network. Not on Linux or macOS; an administrator can clear the log or switch the auditing off; the names are in this public code. See [docs/HARDENING.md](docs/HARDENING.md). |
| A decoy port | `whitehat decoyport -env <dir> -ports 2222`, `-status` | the computer to listen on | Off unless the charter says `decoy_port \| listen`. Listens on up to three ports from a fixed list that nothing of yours has a reason to connect to, on this computer's private and Tailscale addresses only. Whoever connects is written down and you are told; nothing they send is read or answered. A trip is a reason to look: the address can be forged, and nothing is blocked because of it. See docs/HARDENING.md, "The decoy port". |
| The evidence record | `whitehat evidence -env <dir>` | the machine that holds the environment | Every live-watch alert, decoy-port trip, broken seal, network cut and reconnect, blocked address, closed port, change to the administrators or the router, and alarm test is one line of `evidence/chain.jsonl`, and each line names the SHA-256 of the line before, so a removed or changed line shows. A phone message carries the record's anchor at that moment, to check against later. |
| Look back | `whitehat assess`, `whitehat hunt` | anywhere | Catches what is spread too thinly for the checks above. Every kept snapshot and live-watch alert of a host goes on one timeline. Each kind of small sign has a fixed weight (a new administrator 3, a weaker protection 2, a new account 1, and so on); when two or more kinds within any 7 days add up to 5, the assessment raises one finding that lists them. Installing a program (service, port, account, firewall rule) stays below that. What Windows does by itself does not add up: a port, rule, task or startup entry the computer had on earlier days more than a week ago is not new when it comes back with the same program; a Store app's rule that came with its update, Windows switching its own tasks on and off, whitehat's own tasks exactly as its scripts register them (an install registers them again), and Defender switching off when another antivirus is installed and takes over (1 instead of 2) count less or not at all; the same live-watch warning on one day counts once. It sees only what was collected, only as often as you collect, and only as far back as `log_retention_days` keeps snapshots. |

### Working by itself, and looking after itself

| Step | Command | Where it runs | What happens |
|---|---|---|---|
| Doctor | `whitehat doctor` | anywhere | Checks whitehat's own setup and prints the fix for each problem: charter, osquery version and file location, nmap, age of the threat data, and for each host the age of its inventory and whether its collector or osquery is out of date. It also reads what starts whitehat by itself (next row), and says when the agent's round or acting alone has gone quiet or the live watch still runs an older version. It changes nothing and does not use the network, so it cannot tell you that a newer release exists. |
| Start with the computer | "Start with this computer" on the page, or `whitehat tasks -register`; `whitehat tasks` lists them, `whitehat tasks -remove` removes them | a computer whitehat is installed on (Windows, Linux, macOS) | One Windows prompt registers whitehat's scheduled tasks for the installed copy; on Linux and macOS your password does, and the same jobs run under systemd or launchd. The live watch and the hourly look run from the moment the computer is switched on, before anyone signs in; the agent's round, the check for news and the reports run while you are signed in (on Linux and macOS also before that, as you, without root's rights). `whitehat tasks` lists the scheduled tasks that start whitehat, which copy of the program each starts and how its last run ended. A task that starts another copy than the installed one is not reached by an upgrade, and one that ends with an error fails in a hidden window; both are said here, by doctor, by the setup program after an install, as urgent on the agent's list, and on the overview of `whitehat ui`, which looks when it starts and every half hour while it is open (the round that writes the agent's list is itself one of these tasks). A task that still starts PowerShell with administrator rights is named too, as a reason to register it again. Tasks registered before 0.3.65 start the live watch only when you sign in, and go on working so; press the button once to have it start with the computer. See "After an upgrade" below. |
| The agent's round | `whitehat agent -env <dir> [-model <name>]` | the machine that holds the environment | Does the reading work that is due: threat data, assessment, briefing, the home router once a day, whitehat's own files against the published release, and the drill once a week and after every new version. It opens a case file when a host shows signs of an attack, starts whitehat's own tasks again when they stopped, tells you when the charter's rules changed, then lists what it needs from you. It reaches another host, or changes anything more, only where the charter says so; see [What whitehat does by itself](#what-whitehat-does-by-itself) and docs/AGENT.md. |
| News within minutes | `whitehat agent -news -every 5m -env <dir>` | the machine that holds the environment | Asks CISA every 5 minutes, and Microsoft every hour, whether their lists of weaknesses used in attacks changed, and runs a round at once when they did. It also starts a round within a minute or two of a live-watch warning, a new inventory or a change to your charter. See docs/AGENT.md. |
| Acting alone | the hourly task of "Start with this computer" (`whitehat tasks -register`); results on the overview | this computer; another only where the charter says so | Off until you choose **Also act by itself** under Settings or say yes to the setup program's question. What it then does, and how to choose, is under [What whitehat does by itself](#what-whitehat-does-by-itself). A protection you answered "I expect this" about is left as it is. The overview lists every change and says when the same protection had to be switched on twice in a day. |
| Keep itself up to date | the live overview, or `whitehat update -env <dir>` | a computer whitehat is installed on (Windows, Linux, macOS) | Shows "Update available" when a newer whitehat was published. "Update now" installs it: only a release signed with its owner's key, never an older one. The new version is tried out, and the one before it is put back when it does not work. A page that is open then goes on with the new version by itself. With `self_update \| alone` in the charter whitehat does this by itself within hours; with `self_update \| follow` only after another of your computers has run that version for two hours without trouble. The install asks whether you want it, and "Keep whitehat up to date by itself" under Settings and `whitehat update -auto yes` (or `no`) switch it later: each writes that one row of your charter. See "whitehat updates itself" in [docs/HARDENING.md](docs/HARDENING.md). |
| Check its own files | `whitehat selfcheck -env <dir>`, `-repair`, or the Self-check and Self-repair buttons | a computer whitehat is installed on (Windows, Linux, macOS); `-repair` as administrator | Compares whitehat's own program files with the list of the release they say they are, which must be signed with its owner's key, and checks that only administrators can change their folder. A round does it every few hours, and your phone is told when something is newly wrong. `-repair` fetches the same release again, checks it and puts the files back; with `self_repair \| alone` whitehat does that by itself. A copy you built yourself has no published files to compare with. |
| Alarm test | `whitehat alarmtest -env <dir>`, `-status` | this computer, as administrator; a few minutes | Sets off whitehat's own alarms to see that they work: it leaves the standard harmless antivirus test file for the antivirus to catch (Windows), adds a switched-off test account the live watch must report, and sends your phone a test message, if you set those up. It removes what it made, and a part that failed becomes a finding. With `live_drill \| weekly` it runs every week. A pass says that the alarms worked at that moment, not that every attack would be seen. See docs/HARDENING.md, "The weekly alarm test". |
| Backup test | `whitehat restoretest`, `-status` | this computer, as administrator; Windows File History, macOS Time Machine | Leaves one small test file where your backup copies from, and a week later reads it back out of the backup. A file that does not come back is a finding. With `live_drill \| weekly` it does this by itself. It shows that one file came back, not that every file would. On Linux there is no backup it can read back. |
| A drill | `whitehat drill [-env <dir>] [-model <name>]` | the machine that holds the environment | Checks that whitehat still notices an attack: a made-up computer with a new administrator and a cleared log goes through the live watch's check, the assessment, the case file and the agent's list. Its antivirus is switched off too. Then it attacks test copies of whitehat's own program, charter, scheduled tasks and model, checks that whitehat would repair its own broken tasks, and that the window that confirms your answers shows a disguised one by its real name. Touches nothing real. With `-env` it also says what the real inventories could not show, with `-model` whether a model can be misled. See docs/AGENT.md. |
| Sealing whitehat's own rules | `whitehat seal -env <dir> [-status\|-remove]` | each machine with an environment folder | Signs the charter with a passphrase. A change nobody sealed is ignored, written down, and reported to you. See docs/HARDENING.md. |
| Clear out old files | `whitehat trim -env <dir>`, `-dry-run`, or the Trim logs button; also after every assessment | the machine that holds the environment | Removes dated reports, snapshots and alerts older than `log_retention_days` (30 unless you say otherwise). It keeps the charter, the initial assessment, your decisions, case files, the records of fixes and network cuts, the newest snapshots and assessments, and everything near a recorded incident. `-dry-run` only lists. |

### Telling you, and hearing from you

| Step | Command | Where it runs | What happens |
|---|---|---|---|
| Overview | `whitehat dashboard -open` | anywhere | Writes `reports/dashboard.html`, one page with the overall state and a security score, what to do first, a card per host and what changed since the last check. The score starts at 100 and each open problem lowers it; it shows how much is open, not how safe you are. Problems whose maker has published no update are listed apart, under "Waiting on the maker", and do not count unless they are already used in attacks. `assess` refreshes the page on every run. It is a plain file: no server, no port, nothing loaded from the network. |
| The page | `whitehat ui` | the machine that holds the environment | The same overview, live, with buttons: **Fix this** on a finding, **Fix all**, **I expect this**, check this computer again, check or fix protections, reports, what changed, look back, decoys, self-check, update, emergency stop. A side bar leads to each part, a search box under Tools finds a button from your own words, and Developer mode adds commands, evidence, logs and the trend. While it runs it also downloads the threat data by itself, every 5 minutes unless you pick 10, 30 or 60 minutes or 24 hours on the page; only what has changed is fetched. Served on 127.0.0.1 only, behind a random token, until you stop it. Each button runs this program with a fixed argument list; none scans another host, and only the buttons that name another host reach it, over your own SSH access. |
| Sign-in for the page | Settings on the page, `whitehat signin` | this computer | Optional. A passkey (Windows Hello, Touch ID, a USB security key) or a passphrase in front of the page; the first start asks which, or none. Checked locally, no account anywhere. It keeps other people at the keyboard out of the page; it does not lock the environment folder. See [docs/SIGNIN.md](docs/SIGNIN.md). |
| Report | `whitehat assess -pdf`, `whitehat report -period daily\|weekly\|monthly -pdf` | anywhere | The first assessment of an environment is its **initial assessment**, the baseline, kept as `reports/initial-assessment.md`. A daily, weekly or monthly digest says what is open now, what is new and what was resolved in the period. `-pdf` writes a PDF copy beside the Markdown. "Start with this computer" registers the three on Windows, Linux and macOS. |
| The order to fix in | `whitehat report -period daily` | anywhere | The digest starts with the open findings in one fixed order: used in real attacks, then a public exploit exists (CISA SSVC) or likely to be attacked soon (EPSS), then by severity, with the reason for each place. |
| History | the History link on the page (`whitehat ui`) | the machine that holds the environment | Every assessment still kept, what has been open longest, and changes that came and went without your answer. Read-only. |
| A message when it needs you | `whitehat notify -env <dir> [-setup] [-to <address>] [-test]`, or Settings on the page | the machine that holds the environment | Sends one short message of fixed words and a count to an address you set: when a round has new urgent things, the live watch sees signs of an attack or cuts the network, the charter was changed without your passphrase, your backups stopped, whitehat's own files are not the published ones, or whitehat fixed, repaired or updated something by itself. Nothing read from a host is in it, only the name you chose for the computer. Off unless the charter says `notifications: urgent`, which Settings writes for you. See docs/NOTIFY.md. |
| The overview on a phone | `whitehat view -env <dir>` | the machine that holds the environment; needs Tailscale | Off unless the charter says `remote_view \| tailnet`. Serves the overview on this computer's Tailscale address and no other, behind a private link, to your own devices, without script or cookie. By itself it has no button. With `remote_answers \| questions` it shows Yes and No under whitehat's questions; an answer given there sets nothing aside. With `remote_answers \| fixes` it also shows Fix this where no approval at the computer is needed. There is no Android or iOS app, and showing the overview on a phone does not assess that phone (for an Android phone, see [docs/ANDROID.md](docs/ANDROID.md)). See [docs/VIEW.md](docs/VIEW.md). |
| Questions for you | on the overview, or `whitehat decisions -env <dir> -questions` | the machine that holds the environment | When a briefing leaves a finding unsettled (two models disagree, a model was not sure, or gave nothing usable), whitehat asks you the one thing no inventory holds: did you do this, or do you mean it to be so? The question is whitehat's own fixed wording for that kind of finding; no model writes it. "Yes" or "No" is recorded as your decision, with the question. A "yes" given at this computer, once confirmed, also sets the finding aside (next row). A question stands only while the finding is open on the evidence the models looked at. |
| Remember your answer | "I expect this" / "I do not expect this" on each finding, or `whitehat decisions -env <dir> -key <finding> -verdict expected\|unexpected [-note <why>]`, then "Confirm my answers" or `whitehat decisions -confirm` | the machine that holds the environment | whitehat keeps your own answer about a finding under `decisions/`, shows it on the finding, and shows it to the model the next time it investigates that host. "I expect this" sets the finding aside once you confirmed it, with one administrator prompt for all answers that wait: it leaves the score, the open lists and the warning signs, and is listed under "You said you expect these". It comes back as open when it is about something more than when you answered (another service, another program) or becomes more severe. After two such answers the finding offers "Always expect this here", and with `auto_answers \| alike` whitehat sets one aside by itself after three confirmed ones; never a critical finding or a sign of an attack. An answer never sets aside a sign on a computer that shows two or more warning signs, and it changes nothing on any computer. What you expect for good belongs in the charter. `whitehat decisions -env <dir>` lists them, `-forget <id>` removes one, and `-export <file>` writes those that have a model's lookups as examples for training a model later. |
| Sharing decisions | Settings on the page (a check box), `scripts\Join-Pool.ps1`, `whitehat pool ...` | a private git repository your group has | Off unless the charter says `share_decisions \| pool`. Shares your answers in general form (no host, user, address or note), signed, with people whose codes you entered yourself, and shows you theirs as counts. They inform and decide nothing. See [docs/POOL.md](docs/POOL.md). |
| PCI DSS pointers | `whitehat pci -env <dir>` | anywhere | Lists the open findings under the PCI DSS v4.0.1 requirement each one touches. A pointer into the standard, not an assessment; none of the standard's text is in the program. See docs/PCI.md. |

### With a local model (optional)

| Step | Command | Where it runs | What happens |
|---|---|---|---|
| Summarize | `whitehat assess -model mistral` | needs Ollama, or a service you name in `cloud_models` | A model adds a plain-English paragraph under the computed summary. It is accepted only if every sentence cites findings and every number, version, CVE and host name in it comes from those findings. The check cannot judge wording, so the computed summary always comes first. |
| Investigate | `whitehat investigate -env <dir> -key <finding> -model <name> [-second <name>]`, or the Investigate button on each finding (Developer mode) | the machine that holds the environment; needs Ollama, or a service you name in `cloud_models` | A model looks into one finding. It may ask for up to six lookups of a fixed list of 23 (`whitehat investigate -list`), those that fit the finding, reads the results and ends with an opinion: probably expected, suspicious or not sure. Every lookup reads the inventories already collected, or the charter; none reaches a host or changes anything. You are shown each lookup with its result, and the whole run is recorded under `investigations/`. The opinion changes nothing: the finding stays open and the score stays as it is. With `model_fixes \| approve` the model may also point at one of whitehat's built-in fixes, which you approve or not; it writes no command for that. A small model often gets the opinion wrong, so read the lookups, not only the verdict. With `-second` (also a flag of `whitehat ui`) a second model looks into the same finding separately and the result starts with whether the two agree; a built-in fix is then offered only when both named the same one. |
| Briefing | `whitehat assess -brief <model> [-brief-second <model>]`, `whitehat brief -env <dir> -model <name>`, or by itself while `whitehat ui -model <name>` runs | the machine that holds the environment | whitehat has the model look into the findings you have not been briefed on yet, without a button press, and puts what it made of them at the top of the overview: what to look at first, what is not settled, what is probably expected. It is the investigator above, run for you: same lookups, same evidence check, inventories already collected only, and here the model is never shown the list of fixes. At most five findings a time, new and most severe first; the rest wait. A finding you have already answered is left out. It changes no finding and no score. While the page runs it also assesses by itself when a new inventory has arrived; it never collects. |
| Lines of inquiry | `whitehat inquiries -env <dir>`, `-show <id>` | the machine that holds the environment | The questions the agent carries from round to round. One opens when a briefing could not settle a finding; the model looks at it again whenever a newer inventory arrives, and it closes with how it ended. This command only reads. The page shows the same list in Developer mode. |
| Checks you add | `whitehat rules -env <dir> -list` | the machine that holds the environment | A model may draft one, for example after you answered "I do not expect this"; it checks nothing until you read and approve it. See docs/RULES.md. |
| Scoring models | `whitehat eval -env <dir> -models a,b` | local models only | Replays the decisions you recorded and counts how often each local model gives the answer you gave, which misses it called expected and which false alarms it raised. Counts only; it decides nothing. |
| Teaching a model | `training/tune.py`, `training/Modelfile.foundation-sec` | your own computer and GPU | Gives Foundation-Sec its chat format in Ollama, and fine-tunes a local model on your exported decisions (LoRA), then loads it into Ollama for `whitehat eval -part test`. Refuses below 200 examples. The examples and the tuned model stay private. See [docs/TRAINING.md](docs/TRAINING.md) for the steps and the licences. |
| Let an AI client read whitehat | `whitehat mcp -env <dir>` | where the environment is | Answers a Model Context Protocol client with read-only tools: findings, the agent's list, case files, CVE notes, lookups. No tool changes anything. Off unless the charter says `mcp: read`. See docs/MCP.md. |

### The built-in fixes

What Fix this can do. "Safe" protections are the ones whitehat keeps on by
itself once you let it act by itself; the rest wait for your press or your tick.

| Fix | Where | Undo |
|---|---|---|
| Windows Firewall on, and blocking incoming connections by default (safe) | Windows | yes |
| User Account Control on, and its prompt (safe) | Windows | yes |
| Defender's real-time protection on (safe) | Windows | no |
| Defender's newest signatures | Windows | no |
| SMBv1 off; the Guest account off; a warning notice before sign-in | Windows | yes |
| Controlled folder access: audit mode, then fully on | Windows | yes, one step back |
| Only you, administrators and the system can change whitehat's environment folder (when named: `whitehat remediate -env <dir> -apply -only env-acl`) | Windows | yes |
| Updates: Windows Update, winget, Chocolatey, scoop, npm, and the own updaters of Tailscale, Docker Desktop and Google Chrome | Windows | no |
| Updates of the package manager (apt or dnf) | Linux | no |
| A newer Node.js from nodejs.org | Windows | no |
| The newest Python, and the outdated one removed (asks first) | Windows | no |
| Disable a service, scheduled task or startup entry that runs from a folder any user can write to | Windows | yes |
| Close a port nobody uses | Windows, Linux | yes |
| Take an unused account out of the administrators | Windows, Linux, macOS | yes |
| Block one address | Windows, Linux, macOS | yes |
| Remove a forward from the home router | Windows, Linux, macOS | yes |
| Open the backup or BitLocker settings for you | Windows; macOS for Time Machine | changes nothing |

whitehat never restarts the computer. An update can restart the program it
updates: Tailscale's connections drop for a moment, and Docker Desktop's
containers stop until it is back.

### Where your data goes

The host inventory stays on your network: threat data is downloaded and matched
locally. Two things you can switch on change that: a model service on the
internet ([Models on the internet](#models-on-the-internet)), and an AI client
whose model runs elsewhere (`whitehat mcp`, [docs/MCP.md](docs/MCP.md)).

### What it checks

- **Windows**: missing cumulative updates, by comparing the build with Microsoft's fixed builds (flags exploited CVEs and CISA KEV entries); missing .NET Framework updates, which come apart from the cumulative update and do not change the build, from the list of installed updates; a Windows version Microsoft no longer lists; installed programs that public CVE records name; Windows Security health (firewall, antivirus and how old its signatures are, automatic updates also when a policy switched them off, UAC), naming the antivirus that is on (Malwarebytes, Norton, McAfee, Bitdefender and the other popular ones) and, when it is off, where that product's own switch is; Controlled folder access; kernel protections (memory integrity, vulnerable-driver blocklist, LSA protection); BitLocker on the drive Windows runs from and on the volumes you list as crown jewels, and whether its recovery key was saved; Secure Boot.
- **Linux** (Debian, Ubuntu and Proxmox VE; on others without the package advisories): installed packages against Debian's advisories or Ubuntu's security notices (known-exploited first, then high EPSS, then other fixable), and on Ubuntu the programs whose fix comes only with Ubuntu Pro; pending updates, including Proxmox's own packages and kernels, and whether automatic security updates run; a newer kernel installed than the one running; kernel boot options that switch off protections (for example `mitigations=off`); kernel hardening settings; Secure Boot; encryption of the system disk; owners and permissions of SSH host keys, WireGuard and Tailscale state and password hashes (metadata only, never contents); Proxmox VE versions past end of support.
- **macOS**: the application firewall; FileVault; listening ports the charter does not list; programs that start from a temporary or shared folder; a Time Machine backup older than 7 days; administrators nobody used for 30 days. Not checked on a Mac yet: missing macOS updates, installed programs against CVE records, and the SSH server's settings.
- **Every host**: risky services listening on the network (Ollama, Docker API, Kubernetes API, RDP, VNC, rpcbind, databases and more); any program listening from a temporary folder; on Linux and macOS, every listening port the charter does not list; a port open more widely than the charter says; contact with known attacker addresses; new administrators, accounts and hardware; backups; decoys; devices on the network nobody listed; tunnel services you rely on (Windows, Linux); privileged containers (Linux); stale, missing or future-dated inventory; and whether the collector ran with its safeguards and with administrator rights.
- **Host firewalls** (this check only reads): Windows Firewall per network type (off, or allowing incoming connections by default; other registered products such as Malwarebytes are named); on Linux, iptables and UFW rules (rules that only block single addresses, ports or ping do not count as a firewall; a block that sits in a chain of your own is followed; the check cannot tell a rule before the block that lets everything in from the usual rule for answers to your own connections, so it does not catch that mistake), with an honest "not checked" when the host uses nftables (its service is active, or nftables is loaded and no iptables rule is there); on macOS, the application firewall. Phones and tablets have no host firewall to read.
- **Windows logs and malware-scan records** (counts, dates, and for a new service its name and program): Microsoft Defender detections and protection being turned off; Malwarebytes detection records and the date of its last scan; detections in the event logs of Kaspersky, Symantec Endpoint Protection and Sophos (most other antivirus products keep these in a history of their own, which the finding points to); a cleared event log; many failed sign-ins; services installed from a temporary or per-user folder; unexpected shutdowns and program crashes. A log has a fixed size and forgets its oldest lines, so "none" is said only for the days the log holds, and otherwise the check says how far back it goes.
- **SSH sign-in**: on Linux, the server's settings (`sshd_config`): whether a password alone is enough, whether root may sign in, whether empty passwords are taken. On Windows, the server's log: whether a password was accepted or refused in the last 30 days, which proves that a password is enough to sign in, and whether an account has a name that password guessers try (names AI agents are installed under, such as `claude`). Its lines are counted on the host, by kind and by the address they came from; no account name is read. Each address is matched to the hosts of your charter: a sign-in that was let in from an address no host has is a finding, and a hundred or more from one of your hosts means a program there does it, so the agent asks that host for a closer look (docs/AGENT.md, "Closer looks"). A quiet log proves nothing about the setting; `whitehat scan -ssh` asks the server itself.
- **Android on a cable** and **Kubernetes**: see [docs/ANDROID.md](docs/ANDROID.md) and [docs/K8S.md](docs/K8S.md).
- **Watch list**: CVEs added to CISA's known-exploited list in the last 30 days for products your hosts run.

## What whitehat does by itself

Nothing that changes a computer, until you say so. Under **Settings**, "What
whitehat does alone", you choose one of three: only report, fix what you press
Fix this on, or also act by itself. **Take care of the safe things** there, a
yes to the setup program's question, or `whitehat alone -recommended yes`
switches on the five marked *safe*.

| By itself, whitehat may | Row in your charter | How you switch it on |
|---|---|---|
| keep Windows' basic protections on, checked once an hour: the firewall, its block-by-default for incoming connections, Defender's real-time protection, User Account Control and its prompt | `auto_actions \| safe` | *safe* |
| put its own program files back when they are not the published ones, and register its own broken tasks again | `self_repair \| alone` | *safe* |
| test its alarms and your backup every week | `live_drill \| weekly` | *safe* |
| block for 7 days an address this computer talks with that a public list names as an attacker's | `containment \| auto` | *safe* |
| close a port nobody connected to for 30 days (Windows, Linux) | `unused_ports \| close` | *safe* |
| install its own newer releases, only ones signed with its owner's key; it tries each out and goes back when it does not work | `self_update \| alone` | a question of the setup program, or Settings, Updates |
| install the updates you ticked, get Defender's newest signatures, keep SMBv1 and the Guest account off | `auto_actions_also \| ...` | a tick each under Settings; **Manage all updates** ticks every updater found |
| fix what it finds: what **Fix all** would do, for findings of medium severity or worse, the most severe first, each tried at most three times; you get one message saying how many | `finding_fixes \| alone` | a box of its own under Settings |
| set a finding aside after you confirmed "I expect this" three times in a row; never a critical one or a sign of an attack | `auto_answers \| alike` | you type the row |
| read your other Windows computers again when their inventory is a day old | `scheduled_collection \| hosts` | you type the row |
| do on your other Windows computers what it may do alone here | `remote_fixes \| alone` | you type the row |
| move its own collector in your Kubernetes cluster to its newest version | `cluster_collector \| update` | you type the row |
| cut this computer off the network when it sees two or more signs of an attack; a false alarm cuts remote access too | `emergency_isolation \| auto` | you type the row |

Whatever the charter says, by itself whitehat never removes anything for good,
never changes who is an administrator, never changes your router, never turns
on Controlled folder access, never restarts the computer, and never runs
anything a model chose. What you answered "I expect this" about is left alone, and so
is what you took back with **Undo**, also when another of your computers looks
after this one. Updates cannot be undone. Details:
[docs/HARDENING.md](docs/HARDENING.md), "Acting alone".

## Quick start (this computer, a second Windows computer and a Proxmox host)

All commands from the repository folder in PowerShell unless noted. The examples call the second Windows computer `server1` and the Proxmox host `pve1`; use the names in your charter.

1. **Build** (runs the tests first):
   ```powershell
   .\build.ps1
   ```
2. **Install the collector.** This does not install an osquery service; it
   copies `osqueryi` and `whitehat` to a folder only administrators can change.
   - Any Windows computer, the short way: copy
     `dist\whitehat-setup-<version>-windows-amd64.exe` to it and double-click.
     It asks for administrator rights, does what the script below does
     (whitehat is carried inside it; osquery is downloaded and checked against
     a fixed SHA-256 and its signature), and adds "Tenkai whitehat" to
     Installed apps for removal. Removal also deletes whitehat's scheduled
     tasks; environments and threat data are left alone. It also adds
     **whitehat** to the Start menu, makes `whitehat` a command in every new
     terminal window, and asks five things first:

     | It asks | Enter, the first time | Enter, on an update |
     |---|---|---|
     | a green shield, **Tenkai Security**, on the desktop? | yes | as it is now |
     | whitehat on the taskbar? Windows lets only you pin there, so the setup shows you how at the end | no | no |
     | start whitehat when the computer is switched on? | yes | yes; no only if you switched the live watch off yourself |
     | whitehat keeping itself up to date? (asked when it starts with the computer) | yes | as it is now; yes when nobody has decided yet |
     | whitehat taking care of the safe things by itself? (asked when it starts with the computer) | yes | as it is now; yes when nobody has decided yet |

     To answer beforehand, add `-desktop yes`, `-startup yes`,
     `-updates yes` or `-alone yes`, or the same with `no`; no takes away
     what is there.
     What starts with the computer is in docs/HARDENING.md, "whitehat starts
     with the computer"; the page has the same choice as a button, **Start
     with this computer**. Keeping itself up to date writes one row of your
     charter, `self_update`, and needs the passphrase when the charter is
     sealed; see "whitehat updates itself" there. The safe things write the
     rows `auto_actions`, `self_repair`, `live_drill`, `containment` and
     `unused_ports` the same way; see "Choosing it with a press" there. Fixing
     findings by itself is not among them: that is a switch of its own under
     Settings.

     The Start menu entry and the shield open the page, and the first time it
     makes your environment folder (`whitehat` in your own folder) with a
     charter filled in for that computer, so steps 3 onwards need no folder or
     file made by hand. If your environment is somewhere else, set `WHITEHAT_ENV`
     for your account to that folder once, and both open it instead:

     ```powershell
     [Environment]::SetEnvironmentVariable('WHITEHAT_ENV', '<your environment folder>', 'User')
     ```

     **The shield by the clock.** Where whitehat starts with the computer, a
     small shield shows by the clock from the moment you sign in: green when
     nothing needs you, amber when something waits for you to look at it, red
     when something is urgent, grey before whitehat's first look. Its tooltip
     says how many things there are, a notice comes when it gets worse, and a
     click opens the page. Right-click it to hide it until you sign in again.
     The task `whitehat threat news` shows it; `whitehat icon` shows it on a
     computer without that task. It holds no rights: it reads the agent's last
     round and starts the page, which asks for its own sign-in. Windows may
     put a new icon under the ^ arrow first; drag it beside the clock to keep
     it in sight.

     A desktop shield you have changed is left as it is by later updates.
     The file is not
     code-signed, so Windows SmartScreen may warn; compare its SHA-256 with
     `dist\SHA256SUMS.txt` first.

     Over SSH, where there is no window, start it from a shell opened as administrator
     with `-quiet` and without a new window, so that its text is shown and it
     does not wait for Enter. It then asks nothing, and leaves the desktop,
     what starts with the computer and the charter as they are unless you add
     the switches above:
     ```powershell
     Start-Process .\whitehat-setup-<version>-windows-amd64.exe -ArgumentList '-quiet' -Wait -NoNewWindow
     ```

     **After an upgrade.** The setup program replaces the copy in
     `Program Files\whitehat`, and restarts the live watch and the threat
     news so that they run the new copy. A page that is open goes on
     in the new copy by itself, at the same address, within about a minute
     (from 0.3.65 on; an older one is closed and opened again by hand). A Fix
     this window left open keeps the old copy until it is closed; the setup
     program names any it finds. Scheduled tasks start whatever program they
     were registered with, so tasks that were registered for a copy somewhere
     else (a folder you unpacked a zip into, for example) go on starting that
     old copy. An old copy may not be able to read a charter with newer rules,
     and then every task fails in a hidden window. The setup program now says
     so when it finds such a task. To check at any time:
     ```powershell
     & "$env:ProgramFiles\whitehat\whitehat.exe" tasks
     ```
     To put it right, press **Start with this computer** on the page, or run
     the same with `-register`. Windows asks once. It registers every task again
     for the installed copy, with the folder and the model the tasks name now
     (`-env <folder>` and `-model <name>` change them). It runs
     `scripts\Schedule-Reports.ps1`, which the program carries; run that script
     yourself if you want only some of the tasks. The daily collection
     has its own script, `scripts\Schedule-Collect.ps1 -EnvDir <folder>
     -HostName <name>`. Since 0.3.52 no task starts PowerShell with
     administrator rights, and `whitehat tasks` names each older one that
     still does, as a reason to register it again.
   - This computer, in a PowerShell window opened as administrator:
     ```powershell
     .\scripts\Install-Whitehat.ps1 -Binary .\bin\whitehat-windows-amd64.exe
     ```
   - A second Windows computer, over SSH. The script stops with a message if the session lacks
     administrator rights; if it does, run the same command in a PowerShell window opened
     as administrator on that computer instead.
     ```powershell
     scp .\scripts\Install-Whitehat.ps1 .\bin\whitehat-windows-amd64.exe server1:
     ssh server1 "powershell -ExecutionPolicy Bypass -File .\Install-Whitehat.ps1 -Binary .\whitehat-windows-amd64.exe"
     ```
   - A Linux computer or a Mac you sit at: see
     [Linux and Mac](#linux-and-mac) below.
   - Proxmox host, or another server you reach over SSH. This asks nothing
     and lets nothing start by itself:
     ```powershell
     scp .\scripts\install-whitehat.sh .\bin\whitehat-linux-amd64 root@pve1:/root/
     ssh root@pve1 "sh /root/install-whitehat.sh /root/whitehat-linux-amd64"
     ```
3. **Make your environment folder.** This makes `whitehat` in your own user
   folder (`C:\Users\<you>\whitehat` on most Windows computers) and writes its
   `CHARTER.md`, already filled in for the computer you run it on, so it is
   valid before you edit anything. Do not create `CHARTER.md` by hand; an
   empty one is refused.
   ```powershell
   .\bin\whitehat-windows-amd64.exe init
   ```
   Add a row to its Hosts table for each other computer (see
   [The charter](#the-charter) for an example), then check it:
   ```powershell
   .\bin\whitehat-windows-amd64.exe charter
   ```
   **Another folder is optional.** Most commands take `-env <folder>`, on
   any drive: `init -env C:\envs\home`, then the same `-env` on the commands
   below. Without it, a command uses the folder you are in if it holds a
   `CHARTER.md`, then the folder `WHITEHAT_ENV` names, and otherwise the one in
   your user folder.
4. **Collect** on each host, as administrator or root. You start every
   collection yourself; whitehat holds no credentials for your hosts. On the
   computer that holds the environment, `-env` puts the file where it belongs
   (`init` prints this command with your computer's name and folder in it):
   ```powershell
   & 'C:\Program Files\whitehat\whitehat.exe' collect -host server1 -env C:\envs\home
   ```
   On any other host, run `collect -host <name>` with the host's name from
   the charter and copy the file it writes into the environment's
   `inventory` folder. Keep the name it was given, `<host>-<time>.json`:
   the time in it is how whitehat knows which inventory is the newest.
5. **Download threat data:**
   ```powershell
   .\bin\whitehat-windows-amd64.exe feeds update
   ```
6. **Assess:**
   ```powershell
   .\bin\whitehat-windows-amd64.exe assess -model mistral
   ```
   `-model` is optional and needs Ollama with that model; leave it out and
   the assessment still runs.
7. **Read** `reports\<time>-report.md` in your environment folder. The per-host
   models are in `model\` and the CVE notes in `knowledge\`.

Threat data is kept in your user folder too; `-data <folder>` or `WHITEHAT_DATA` puts it elsewhere. To see every
query the collector can run on this kind of computer: `whitehat collect -list`; `-list-all` shows those of every system.

## Linux and Mac

Download the zip for the computer from the
[releases page](https://github.com/DV1-321/whitehat/releases): `linux-amd64`
or `linux-arm64`, `darwin-arm64` for a Mac with Apple silicon, `darwin-amd64`
for one with an Intel processor. In a terminal, with the version and the name
that fit:

```sh
curl -LO https://github.com/DV1-321/whitehat/releases/download/v<version>/whitehat-<version>-darwin-arm64.zip
unzip whitehat-<version>-darwin-arm64.zip
cd whitehat-<version>-darwin-arm64
sudo ./whitehat install
```

`install` puts whitehat in `/opt/whitehat`, where only root can change it,
with the osquery program beside it (downloaded, and checked against a fixed
SHA-256; nothing of osquery runs as a service). It makes the command
`whitehat` and an entry in the menu or in Applications, and asks three
things: whether whitehat starts with the computer, whether it keeps itself up
to date, and whether it takes care of the safe things by itself. Afterwards open **Tenkai whitehat**: the page works as on Windows, and
what needs root's rights asks for your password in the terminal window it was
opened from. An update is the same steps with the new release, or "Update now"
on the page, or nothing at all when whitehat keeps itself up to date.

- **At each sign-in** a notice on the desktop says how things stand: that
  nothing needs you, or how many things do, and where to open whitehat. It is
  said only to the person whose environment folder whitehat looks after, in
  fixed words and counts (`whitehat notice`; on Linux it needs `notify-send`).
  An icon by the clock, as on Windows, would need code in C, which whitehat
  does not have.
- `-startup yes|no`, `-updates yes|no` and `-alone yes|no` answer beforehand,
  and `-quiet` asks nothing. `sudo whitehat install -remove` takes all of it away again; your
  environment folder stays.
- **A Mac and the browser.** The programs are not signed with an Apple
  certificate. macOS refuses to open one that a browser downloaded; a file
  fetched with `curl`, as above, is not marked that way.
- **What starts whitehat** is systemd or launchd. On a Linux without systemd
  `install` prints two lines for root's crontab instead.
- **What works where.** On Linux and a Mac, Fix this can block an address, take
  an unused account out of the administrators and remove a forward from the
  router; on Linux it can also close an unused port and install the package
  manager's updates, and on a Mac open Time Machine's settings. For Windows only
  are the emergency stop, message boxes, the decoys that report reads, and the
  other [built-in fixes](#the-built-in-fixes). The page says so where it
  matters, and names what to do by hand.
- **Space.** osquery takes about 290 MB on disk on Linux.
- **How it is tried.** At every push, whitehat is installed on a Linux
  computer and a Mac of GitHub's, started, stopped, read, replaced by a newer
  version and removed. It has not been used for days on a Mac that somebody
  works on; reports are welcome.

To only read such a computer from another one, run
`sudo whitehat collect -host <name>` there and copy the file it writes
(`<name>-<time>.json`) into the environment's `inventory` folder.

## Phones and tablets

**Android.** An Android phone can be read over a USB cable. Give it collector
`adb` in the charter, connect it, and run
`whitehat collect-android -env <dir> -host <name>`; you approve the computer on
the phone's screen. It reports the security patch level, whether the system is
locked, verified and encrypted, whether a screen lock is set, apps that did
not come from a store, installed apps that may read the screen, read
notifications, install other apps or administer the device, wireless debugging,
Play Protect, and what changed since the last reading. It does not see what apps
do and is not an antivirus. See [docs/ANDROID.md](docs/ANDROID.md).

**iPhone and iPad, and an Android phone you do not connect.** Nothing can be
installed on a phone that would let whitehat look inside it, so it is a
scan-only host. List it in the
charter with os `android` or `ios` and its address on your network, and
`whitehat scan` (which needs nmap) checks from your computer which of its
ports answer. A port that answers and is not in the charter becomes a finding;
Android's wireless debugging port (5555) is rated high. whitehat does not see
a scan-only phone's apps, updates or settings, and each report says so.

```
| host   | role     | os      | criticality | collector | address      |
|--------|----------|---------|-------------|-----------|--------------|
| phone1 | my phone | android | medium      | none      | 192.168.1.60 |
```

Reserve that address for the phone in your router. Otherwise the router may
give it to another device, and the scan would describe that device instead.

## The charter

`CHARTER.md` is the environment's standing orders, written by you: hosts,
crown jewels (kernels, encrypted volumes, tunnels, key files), the ports you
expect to be open, and rules. The agent writes ten of the rule rows, and only
at your press on the Settings page, your answer to the setup program or your
command; [docs/HARDENING.md](docs/HARDENING.md) names them under "The seal".
Every rule and every value is checked in code: an unknown rule, a value that is
not on the list below, or the same rule twice with two values, and whitehat
refuses the charter and says which line. An older whitehat therefore refuses a
charter with a newer row.

Start a new environment with `whitehat init -env <folder>`. It writes a
charter for the computer it runs on, with every optional rule explained in
comments, and `whitehat charter -env <folder>` checks it after each edit.

A charter needs two things: the `environment:` line at the top, between the
`---` lines, and a `## Hosts` section with a table. Everything else is
optional. This is a complete one for a Windows PC and a Linux server:

<!-- example charter -->
```markdown
---
environment: home
owner: Your Name
---

# Charter: home

## Hosts

| host    | role        | os      | criticality | collector | notes |
|---------|-------------|---------|-------------|-----------|-------|
| my-pc   | my computer | windows | high        | osquery   |       |
| server1 | file server | debian  | high        | osquery   |       |

## Crown jewels

| id             | host    | kind   | target         | why                                  |
|----------------|---------|--------|----------------|--------------------------------------|
| server1-kernel | server1 | kernel | running kernel | everything on the host depends on it |

## Expected listeners

| host    | port | proto | bind | service | why            |
|---------|------|-------|------|---------|----------------|
| server1 | 22   | tcp   | any  | sshd    | administration |

## Rules

| rule                 | value   |
|----------------------|---------|
| auto_actions         | approve |
| read_secret_contents | never   |
```

Host names are lowercase and are the names you give `whitehat collect -host`.
`os` is one of windows, linux, debian, ubuntu, proxmox, macos, android, ios,
kubernetes. `criticality` is critical, high, medium or low.

### Every rule

A new charter holds the first two and the five numbers; everything else is off
until its row is there. What whitehat does with the rows for acting by itself is
under [What whitehat does by itself](#what-whitehat-does-by-itself).

| Rule | Values | What it does |
|---|---|---|
| `auto_actions` | `none`, `approve`, `safe` | only report; also fix what you press; also act by itself. Without the row: `none` |
| `read_secret_contents` | `never` | of key files whitehat reads owner and permissions only; no other value is accepted |
| `min_osquery_version` | a version such as `5.24.1` | an older osquery on a host is reported |
| `max_snapshot_age_days` | 1 to 90, 7 | an older inventory counts as stale |
| `epss_threshold` | above 0, up to 1; 0.10 | from which chance of attack a weakness counts as likely to be attacked |
| `msrc_months` | 1 to 24, 6 | how many months of Microsoft's releases are used |
| `log_retention_days` | 7 to 3650, 30 | how long dated reports, snapshots and alerts are kept |
| `auto_actions_also` | names of updaters and settings, with commas | what else it may do by itself: `defender-signatures`, `windows-updates`, `program-updates`, `choco-updates`, `maker-updates`, `scoop-updates`, `npm-updates`, `linux-updates`, `smb1-off`, `guest-off`. Needs `auto_actions \| safe` |
| `finding_fixes` | `off`, `alone` | apply by itself what Fix all would. Needs `auto_actions \| safe` |
| `self_repair` | `off`, `alone` | put its own files and tasks right |
| `self_update` | `off`, `alone`, `follow` | install its own releases; `follow` waits until another of your computers ran it for two hours |
| `live_drill` | `off`, `weekly` | the weekly alarm test and backup test |
| `containment` | `off`, `allowed`, `auto` | you may block an address; the live watch may too |
| `unused_ports` | `off`, `close` | close unused ports. Works only with `auto_actions \| safe` |
| `emergency_isolation` | `off`, `allowed`, `auto` | you may cut the network; the live watch may too |
| `decoy_port` | `off`, `listen` | the decoy port may listen |
| `scheduled_collection` | `off`, `daily`, `hosts` | each computer reads itself every day; whitehat also reads your other Windows computers again |
| `remote_fixes` | `off`, `ssh`, `alone` | you may send fixes to another Windows computer; whitehat may by itself. `alone` needs `auto_actions \| safe` |
| `cluster_collector` | `off`, `update` | keep its collector in your cluster at its own version |
| `auto_answers` | `off`, `alike` | set aside what you confirmed three times |
| `notifications` | `off`, `urgent` | phone messages |
| `remote_view` | `off`, `tailnet` | the overview on your own devices |
| `remote_answers` | `off`, `questions`, `fixes` | answers, and some fixes, from there. Needs `remote_view \| tailnet` |
| `model_fixes` | `off`, `approve` | a local model may pick a built-in fix; you approve it |
| `cloud_models` | names of services, with commas | models on the internet, with your key |
| `mcp` | `off`, `read` | an AI client may read whitehat |
| `share_decisions` | `off`, `pool` | share your answers in general form |

## Models on the internet

whitehat uses a model on your own computer (Ollama) unless you choose
otherwise. It can also ask a model service on the internet, with your own key:

| name in `-ollama` and the charter | service | your key goes in |
| --- | --- | --- |
| `groq` | Groq | `GROQ_API_KEY` |
| `openrouter` | OpenRouter | `OPENROUTER_API_KEY` |
| `openai` | OpenAI | `OPENAI_API_KEY` |
| `github` | GitHub Models (a token with `models: read`) | `GITHUB_TOKEN` |
| `anthropic` (or `claude`) | Anthropic | `ANTHROPIC_API_KEY` |

This is off until you switch it on, because the model reads what whitehat
draws from your inventories: programs, settings and findings. Before anything
is sent, whitehat swaps computer names, account names, addresses (IPv4, IPv6
and network cards), Windows account IDs and private domain names for
stand-ins such as `host-1`, `user-1` or `lan-address-1`, and swaps them back
in the answer, so the model can still tell them apart but not what they are.
The names come from your charter, your latest inventories and this computer.
Programs, versions, ports and the findings themselves are sent as they are. A
four-part version number that is not written after a word such as "version"
may be taken for an address and hidden; the answer still comes back right.
What the service keeps is set by its terms, not by whitehat. Model output is
checked exactly as a local model's is, and nothing it suggests runs without
you.

To switch one on:

1. Get a key from the service and set it for your account, in PowerShell:
   `[Environment]::SetEnvironmentVariable('GROQ_API_KEY', '<your key>', 'User')`.
   Open a new window afterwards. whitehat reads the key when it asks, sends it
   only to that service, and never writes it down or prints it.
2. Name the service in your charter's Rules table: `| cloud_models | groq |`
   (several: `groq, anthropic`). If your charter is sealed, seal it again
   afterwards (`whitehat seal`).
3. Start whitehat with the service and one of its model names, for example
   `whitehat ui -ollama groq -model <model name>`. Settings shows where the
   model is, and says so when the charter does not name the service yet.

### Backups

`-model` takes a list, best first. When a model does not answer (the service
is down, refuses the key, is too busy, or the charter does not name it), the
next one is asked, and whitehat says so. After `@` comes where each answers: a
name from the table above, an Ollama address, or `local` for the Ollama on
this computer:

    whitehat ui -model "claude-sonnet-5-6@anthropic, mistral@local, <groq model>@groq"

To make that the default without typing it, set `WHITEHAT_MODEL` for your
account the same way as the key. The page from the Start menu and most commands
that take `-model` read it, including scheduled tasks that run as your account
(`assess` and `drill` do not: name the model there); any that cannot reach a
service go on down the list.

## Containers and Kubernetes

`deploy/docker/Dockerfile` builds a distroless, non-root image (the tests run
during the build). Each release publishes it for amd64 and arm64 as
`ghcr.io/dv1-321/whitehat:<version>`, so you can pull it instead of building
it. `deploy/compose.yaml` runs the feeds and assess steps on
Docker Desktop. `deploy/k8s/` has CronJobs for both steps with the restricted
Pod Security level, no Kubernetes API token, a read-only root filesystem, the
charter and inventory mounted read-only, and NetworkPolicies (these only work
if the cluster enforces them; [docs/HARDENING.md](docs/HARDENING.md) shows how
to check). The jobs' start times are UTC and no model is asked unless you name
one; see "Running the daily jobs in a cluster" in [docs/K8S.md](docs/K8S.md).
Reading a computer stays on that computer; the same image can also read the
cluster it runs in. See [docs/DESIGN.md](docs/DESIGN.md).

## Safety

See [docs/HARDENING.md](docs/HARDENING.md) for the threat model (including a
manipulated agent, a rogue process abusing osquery, and a lying host), the osquery
settings, and the Proxmox hardening checklist.

## Data sources and licenses

See [docs/SOURCES.md](docs/SOURCES.md). This project ships code that downloads
public data; it never ships the data.

## Tests

```
go test ./...
```

The known-answer test set (`testdata/`) is a synthetic lab with fake CVEs
(`CVE-2099-*`): two Windows hosts, a Proxmox host, a missing host, a stale
snapshot, a broken file and a package whose name is a prompt-injection attempt.
`internal/assess/regress_test.go` holds tests for mistakes found in review.
`testdata/expected/assess.json` holds the expected findings, and
`internal/assess/assess_test.go` explains why each important answer is right.
Set `WHITEHAT_OSQUERY=/opt/whitehat/osqueryd` to also run the collector against
a real osquery.

## Layout

```
cmd/whitehat/            command-line entry point and its subcommands
cmd/whitehat-setup/      Windows setup program (installs whitehat and osquery)
cmd/whitehat-sign/       signs and checks the list of files of a release
internal/admindir/       whitehat's machine-wide folder, kept where only administrators can change it
internal/admins/         who is an administrator; takes one account out, or puts it back
internal/agent/          the agent's round: the work that is due, and what it needs from you
internal/alarmtest/      the weekly alarm test
internal/antivirus/      the popular antivirus products by name, and where each has its switch
internal/assess/         deterministic checks, evidence, host models
internal/auth/           optional sign-in for the "whitehat ui" page
internal/badaddr/        known attacker addresses
internal/brief/          briefing: the local model looks into new findings
internal/built/          how a program file was built: protections, Go modules, Electron switches
internal/charter/        CHARTER.md parser, validation and sharing settings
internal/collect/        query pack and one-shot osquery runner
internal/confirm/        what the window that confirms your answers shows
internal/contain/        blocks one address at this computer's firewall
internal/debver/         Debian version comparison (matches dpkg)
internal/decide/         the owner's decisions about findings
internal/turn/           has whitehat's programs write a shared file one after the other
internal/decoy/          decoy files that reveal ransomware or a wiper; on Windows also who read them, and a decoy account
internal/decoyport/      a port nothing of yours connects to, and who did
internal/doctor/         checks whitehat's own setup, tools and data
internal/drift/          what changed between two snapshots of a host
internal/drill/          checks that whitehat still notices an attack, also one on itself
internal/feeds/          downloads with provenance; KEV, EPSS, OSV, MSRC, SSVC parsers, installed programs
internal/fix/            applies what a finding offers ("whitehat fix", Fix buttons)
internal/glance/         how things stand, in few words: the icon and the notice at sign-in
internal/health/         whitehat's own scheduled tasks: which copy they start, how they ended
internal/hidden/         reads a passphrase without showing it
internal/hostname/       what this computer is called
internal/hunt/           look-back over retained snapshots and alerts
internal/incident/       the case file for a host that shows signs of an attack
internal/inquiry/        a question the rounds keep at until a newer inventory settles it
internal/investigate/    local model looks into one finding, with lookups
internal/isolate/        emergency stop (cut and restore the network)
internal/lastread/       remembers files that did not change, for programs that stay open
internal/llm/            optional model summary and its citation check
internal/locker/         the evidence record (evidence/chain.jsonl), each line chained to the one before
internal/mcp/            read-only answers to an AI client (Model Context Protocol)
internal/notify/         short messages to your phone when a round needs you
internal/pdf/            Markdown to PDF, standard library only
internal/pool/           sharing decisions with people you trust
internal/progress/       how far a fix is, for the bar on the page
internal/qr/             QR codes on the Settings page
internal/recheck/        reading a computer again after a fix
internal/relsign/        whether a release is signed by its owner
internal/remediate/      fixed catalogue of baseline protections and updaters
internal/report/         Markdown and JSON outputs, dashboard, digest, alerts
internal/restoretest/    the weekly backup test
internal/router/         what the home router said, as last read
internal/rules/          checks you added, after a model drafted them
internal/safefile/       writes files where other accounts may be able to write
internal/sbom/           software bill of materials (CycloneDX) per host
internal/scan/           outside view of the hosts through nmap
internal/score/          scores local models against the owner's decisions
internal/seal/           the charter's seal
internal/selfcheck/      whitehat's own program files against the published release
internal/setup/          platform-neutral parts of the Windows setup program
internal/snapshot/       the inventory file format
internal/startup/        starts whitehat with a Linux computer or a Mac
internal/testutil/       feed store built from test fixtures
internal/tray/           the shield by the clock (Windows)
internal/trim/           removes old dated files, keeps those near an incident
internal/ui/             the local page with buttons ("whitehat ui")
internal/upnp/           asks the home router over UPnP
internal/usage/          which ports other computers use, and since when an account is an administrator
internal/view/           the overview without buttons, for your other devices
internal/watch/          live watch: signs of an attack in progress, and the charter-gated response
internal/winps/          how whitehat starts PowerShell (fixed path, cleaned environment)
internal/winver/         Windows product names and build comparison
internal/wording/        words about administrator rights, for each system
skills/                  remediation skills (drafts until a person approves them)
templates/               starter CHARTER.md and SKILL.md
training/                fine-tuning a local model on your decisions
docs/                    design, hardening, security review, sources, and a page per feature
deploy/                  Dockerfile, Compose, Kubernetes manifests
scripts/                 install, scheduling, pool sync and pre-commit helpers
testdata/                known-answer test set
build.ps1                builds every platform into bin/ with SHA256SUMS.txt; docs/RELEASING.md has the order of a release
environments/            your environments (not part of the code repository)
```

## License

Apache License 2.0. The plan is open core: this agent stays open; premium skill
packs and a managed dashboard can be sold separately.
