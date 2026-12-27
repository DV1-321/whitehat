# Design

## Goal

A defensive agent that learns an environment, keeps up with public threat
information, and tells its owner, in plain English and with evidence, what to
fix first. Where the owner allows it, it also puts a fixed list of things
right. It must be portable (one static binary per OS, plus containers), it
must never become an attack path, and its knowledge must stay inspectable as
files.

This page is the map. The limits of each part, and what each does not protect
against, are in [HARDENING.md](HARDENING.md); the pages named below cover one
feature each.

## Standing rules

These hold for every part, and a change that breaks one is not merged
(CONTRIBUTING.md).

* **Defensive only.** No exploit code, no attack tooling, no scan of a host
  that is not in the charter. No hack-back: a decoy port reads and answers
  nothing, and the strongest response to an address is a block at this
  computer's own firewall.
* **Collectors are read-only.** A query never changes a host. The osquery
  queries and the list of tables they may use are compiled in
  (`whitehat collect -list`); no flag, file, charter rule or model output
  adds to them, and a test fails the build if a query could write.
* **No stored way in.** whitehat holds no credentials for any host. Another
  host is reached only over the owner's own SSH access, where the charter
  allows it; a host that would ask for a password is not reached.
* **Everything read is untrusted.** Inventories, feeds, model output and what
  is typed into the page are data. None of it reaches a command line.
* **Model output never runs by itself.** A model writes no command. Where it
  may point at a fix, it picks from a list whitehat made, and the owner
  approves exactly what was shown.
* **Changes come from a fixed list.** Whatever changes a computer is a
  compiled-in entry, allowed or forbidden by the charter, and logged. Most
  can be undone; an installed update cannot.
* **The owner decides.** The charter is the owner's. whitehat writes a row of
  it only at the owner's press, answer or command.
* **whitehat does not change its own code.** An installed copy takes only a
  release its owner signed. The daily workflow may put a proposed change on a
  branch; it merges and releases nothing.
* **Standard library only.** `go.mod` requires no third-party module.

## Shape

```
 hosts (in the charter)                  the computer that holds the environment
 ┌──────────────────────────┐            ┌───────────────────────────────────────────┐
 │ whitehat collect         │ snapshot   │ inventory/*.json ──┐                      │
 │  └ osqueryi (one shot,   │──────────► │ CHARTER.md ────────┤                      │
 │    fixed queries,        │ (-env, a   │                    ▼                      │
 │    read-only)            │  copy, or  │              whitehat assess              │
 │  └ apt-get -s (Debian)   │  your SSH) │   deterministic checks + evidence IDs     │
 └──────────────────────────┘            │                    │                      │
                                         │ threat data ───────┘   optional: a model  │
 publishers (HTTPS)                      │   ▲                    reads findings;    │
 KEV · EPSS · OSV · USN · MSRC ──────────┼───┘ whitehat feeds     its answer is      │
 · CVE records · attacker addresses      │       update           checked            │
                                         │                                           │
                                         │ outputs: reports/ model/ knowledge/ ...   │
                                         │ on top: the agent's round, the page,      │
                                         │ the fixed actions the charter allows      │
                                         └───────────────────────────────────────────┘
```

* **Collection** happens on each host because only the host can see itself. It
  is a one-shot, read-only run: `osqueryi` is started once per query and
  exits. There is no osquery daemon, service, socket or extension. The
  collector also reads a few things itself, without running anything: how the
  programs that listen or start with the computer were built, decoy files,
  and whitehat's own tasks.
* **Other sources** are read the same way, each with a fixed list of
  requests: a Kubernetes cluster by a pod inside it (GET only, [K8S.md](K8S.md)),
  an Android phone over a USB cable (ANDROID.md), the home router over UPnP,
  and the outside view of the charter's own hosts through nmap with
  compiled-in arguments (`whitehat scan`, started by a person).
* **A snapshot reaches the environment folder** by `collect -env` on the
  computer that holds it, by a copy the owner makes, or by
  `whitehat recheck -host <name>`, where the whitehat installed on the other
  host collects and sends the inventory back over the owner's SSH access. A
  cluster's pod may write into `k8s-inbox` only; whitehat takes a file from
  there only when it is a snapshot of a cluster the charter names.
* **Feeds** are downloaded whole and matched locally: CISA KEV, FIRST EPSS,
  OSV (Debian, Go), Ubuntu's own security notices, Microsoft's monthly
  security releases, CISA's Vulnrichment archive of CVE records (SSVC
  decisions, and the program versions a record names), abuse.ch's Feodo
  Tracker and Spamhaus's DROP lists. Nothing about the hosts is sent out. See
  SOURCES.md.
* **Assessment** is deterministic. Each check produces findings with a
  severity, a plain-English explanation, a recommendation, an optional
  built-in fix or skill, and a list of evidence IDs. It has no action path.
* **A model is optional and decides nothing** about findings. See "Models"
  below.

What listens on a port: the page (`whitehat ui`, this computer's own addresses
only, 127.0.0.1 and ::1, while it runs), the overview for the owner's other devices (`whitehat view`, this
computer's Tailscale address only, off unless the charter says
`remote_view | tailnet`), and the decoy port (off unless the charter says
`decoy_port | listen`). `whitehat mcp` answers an AI client over a pipe, with
read-only tools, off unless the charter says `mcp: read` (MCP.md).

## Evidence

Every finding cites evidence IDs, and the report's Evidence table lists each
with its source, retrieval time and SHA-256.

| Prefix | Meaning |
|---|---|
| `snap:<host>:<table>` | A table in a host snapshot (hash = the snapshot file) |
| `prev:<host>:<table>` | The same table in the host's previous snapshot, cited by change findings |
| `scan:<scanner>` | The newest network scan, run from that machine (hash = the scan file) |
| `router:<host>` | The home router's list of forwards, as that host read it (hash = the file kept of it) |
| `charter:<section>` | A section of CHARTER.md (hash = the charter file) |
| `kev:<CVE>` | A CISA KEV entry |
| `epss:<CVE>` | An EPSS score |
| `ssvc:<CVE>` | CISA's SSVC decision points for a CVE |
| `cve:<CVE>` | A CVE record that names an installed program's versions |
| `osv:<ID>` | An OSV advisory |
| `usn:<ID>` | An Ubuntu security notice |
| `msrc:<month>:KB<n>` / `msrc:<month>` | A Microsoft security release |
| `rule:<name>` | A curated fact in the code, with its source (see SOURCES.md) |

What the tripwires saw (a live-watch alert, a decoy-port trip, a broken seal,
a network cut, a block) is kept apart, in `evidence/chain.jsonl`: each line
names the SHA-256 of the line before, so a removed or changed line shows.

## Severity

Base severities come from each check. Critical hosts (from the charter) raise
some findings one level. Known-exploited (KEV, or Microsoft "exploited") beats
everything; a public exploit (CISA SSVC) or EPSS at or above the charter
threshold comes next; other fixable issues follow; unfixed advisories are
counted in the host model, not raised as findings, because there is nothing to
do yet. The digest lists the open findings in that order, with the reason for
each place.

An answer of the owner's ("I expect this", given at this computer) sets a
finding aside: it leaves the score and the open lists and is listed apart. It
comes back when it is about something more than when it was answered, or
becomes more severe. An answer never sets aside a sign on a host that shows
two or more warning signs.

## State and changes

Every snapshot is kept in `inventory/`, so the folder is the record of each
host's state over time. `whitehat assess` compares each host's newest snapshot
with the one before it (`internal/drift`) and writes every difference to the
report and to the host's model file. `whitehat changes` prints the same
comparison for the whole history.

Most differences are only recorded. A few become findings, because they are
how an intruder keeps access: a new administrator, a new local account, a new
SSH key, different hardware, and (on Windows, where unlisted ports are not
otherwise reported) a new listening port. A port the same program had open on
earlier days more than a week ago is not new when it opens again; a known port
that another program now holds is, unless the program only moved within
Program Files or System32. A change finding lasts until the next snapshot,
which becomes the new baseline.

Each snapshot is compared with the newest earlier one taken with the same
rights: one taken without administrator rights reads less, and comparing it
with one taken with them would show all it could not read as a change.
Windows' own churn is matched by a stable form of each name: version numbers
in Store package names and program folders when that version is the one
installed, the per-install suffix of SoftLanding tasks, and a listener's
address as the adapter it belongs to.

Values that change by themselves are left out so they do not bury real
changes: uptime, process IDs, service run states, the per-sign-in suffix of
Windows per-user services, and port numbers in the dynamic range (49152 and
up), where a listener is matched by its program instead. A table that is
missing or failed in either snapshot is listed as not compared; it is never
read as "everything was removed".

The look-back (`internal/hunt`) puts every kept snapshot and live-watch alert
of a host on one timeline. Each kind of small sign has a fixed weight, and
when two or more kinds within 7 days add up to the threshold, the assessment
raises one finding that lists them. `whitehat trim` removes dated files older
than the charter's `log_retention_days` and keeps those near a recorded
incident.

## Signs of an attack

* **The compromise warning** is a rule in the assessment: some findings are
  signs that something already happened (a cleared event log, antivirus
  switched off, a new administrator, contact with a known attacker address).
  One sign on a host is a warning. Two or more different signs, or contact
  with a botnet's command server alone, open "Likely compromise" and a case
  file (`internal/incident`): the signs, the evidence files with their
  SHA-256, and fixed steps for the owner, who closes it.
* **The live watch** (`whitehat watch`) re-checks the computer it runs on
  every minute with a small fixed set of read-only queries and looks at the
  last 30 minutes. It also keeps the record of which ports other computers
  connect to. It is a rule checked once a minute, not an antivirus or an
  intrusion detection system.
* **Tripwires** are things nothing legitimate touches: decoy files (changed
  or deleted, on every system; read, on Windows with auditing the owner
  switched on), a disabled decoy account (Windows), and the decoy port, which
  writes down who connected and answers nothing.
* **Antivirus awareness** (`internal/antivirus`): the popular products are
  known by name, so a finding says which one is on, where its own switch is,
  and whether Microsoft Defender stepped back because another took over.
  whitehat is not an antivirus and scans no file for malware.
* **Responses** are few, each off until the charter allows it, each on the
  computer whitehat runs on:
  `containment | allowed` lets a person block one IPv4 address at the
  firewall, and `auto` lets the live watch block, for 7 days, an address the
  attacker lists name; `emergency_isolation | allowed` lets a person disable
  the network adapters (Windows only so far), and `auto` lets the live watch
  do it on two or more different signs. Each is recorded and undone by its
  own `-undo`. Cutting the network stops traffic, not processes.

## What may change a computer

Collecting, assessing and reporting change nothing. The paths that do:

* **The catalogue** (`internal/remediate`): baseline protections (Windows
  Firewall on and blocking by default, Defender real-time protection and
  signatures, User Account Control and its prompt, SMBv1 off, the Guest
  account off, the environment folder's permissions) and updaters (Windows
  Update's security updates, winget, Chocolatey, makers' own updaters, a
  Linux package manager; scoop and npm, which run as the owner without
  administrator rights). Every entry is one fixed check and one fixed fix.
  `whitehat remediate -list` prints them all. On Linux the catalogue is the
  package manager's security updates; on macOS it is empty.
* **Targeted fixes** (`internal/fix`): disable, never delete, a service,
  scheduled task or startup entry that runs from a folder any user can write
  to; close a port nobody uses with one firewall rule; take an unused account
  out of the administrators group; ask the router to remove a forward. The
  finding only names the target; the command is compiled in and checks the
  computer itself before it acts.
* **Fix this, Fix all, undo, recheck.** A finding that has a built-in fix
  offers it (`whitehat fix`, or the button). "Fix all" runs the one-press
  fixes in turn and adds no permission. Each change is logged in
  `remediation-log.jsonl`; Undo puts back what can be put back, and whitehat
  does not make that fix again by itself until somebody asks for it. A fix ends
  with `whitehat recheck`: the same read-only collection, then an
  assessment, so a finding leaves the list because the new inventory no
  longer shows the problem, not because a fix ran.
* **Acting alone.** With `auto_actions | safe` an hourly task switches five
  protections back on by itself. The owner may tick more by name
  (`auto_actions_also`), and switch on, each with its own row: repairing
  whitehat's own files and tasks (`self_repair`), the weekly test of alarms
  and backup (`live_drill`), closing unused ports (`unused_ports`), applying
  what "Fix all" applies (`finding_fixes`), and doing on other hosts what it
  may do here (`remote_fixes | alone`). Nothing a model chose runs alone.
* **Other hosts.** `remote_fixes | ssh` sends the same built-in fixes to
  another Windows host over the owner's SSH access; only the compiled-in
  commands travel.

### The charter and the seal

`CHARTER.md` is the environment's standing orders: hosts, crown jewels,
expected listeners, and the rules that switch each of the paths above on.
`whitehat init` writes one for the computer it runs on, with fixes at the
owner's press (`auto_actions | approve`) and everything else off.

whitehat writes a few rows, each to fixed values and only at the owner's
press under Settings, answer to the install's questions, or command
(`whitehat alone`, `whitehat update -auto`, `whitehat notify -setup`):
`share_decisions`, `notifications`, `auto_actions_also`, `self_update`, and
the six rows of what it may do on this computer (`auto_actions`,
`self_repair`, `live_drill`, `containment`, `unused_ports`, `finding_fixes`).
Rows that reach another computer or send something away stay rows the owner
types. No model, finding, round or schedule writes a row.

`whitehat seal` signs the charter with a passphrase that is stored nowhere. A
change nobody sealed is ignored: whitehat keeps to the sealed copy, writes
the change down and tells the owner once. If the sealed copy is gone too,
whitehat changes nothing and goes on watching. Only `share_decisions` and
`notifications` can be written without the passphrase. The seal does not stop
an administrator of the computer.

### State only administrators can change

An elevated whitehat reads some of its own files back and acts on them, so
those files are kept where an ordinary account cannot write: the program in
`Program Files\whitehat` or `/opt/whitehat`, and its machine-wide state in
`ProgramData\whitehat` or `/var/lib/whitehat` (`internal/admindir`): the
decoy list (`/etc/whitehat` on Linux and macOS), the record of an isolation,
the record of port use, and the remediation log of a run without an
environment folder. The collector refuses to run an osquery from a place a
non-administrator could change.

The environment folder is the owner's. What an elevated run writes there goes
through `internal/safefile`: a new file under a random name, renamed into
place, never written through a link.

## The page

`whitehat ui` serves the overview to this computer only, behind a random
token, with the Host and Origin of each request checked. A button runs this
same program with a compiled-in argument list; nothing typed into a browser
reaches a command line.

* **Layout.** One side bar switches between the page's sections. What belongs
  to one finding, or to one group of tools, opens in a drawer. The page keeps
  to plain words; "Developer mode" adds commands, evidence and logs.
* **Live refresh.** The overview carries one fixed script of its own. It asks
  the page's own server every few seconds how a running fix stands, replaces
  the progress bar in place, and loads the page anew only when something else
  changed. The content policy lets it load and reach nothing else. The page
  works without it.
* **Sign-in** is optional: a passkey (WebAuthn) or a passphrase, checked on
  this computer, with no account anywhere ([SIGNIN.md](SIGNIN.md)). It guards
  the page, not the environment folder.
* **The same overview without the server** is `reports/dashboard.html`, a
  plain file with no script. `whitehat view` serves it without buttons to the
  owner's other devices (VIEW.md).
* **At a glance.** On Windows a shield by the clock, on Linux and macOS a
  notice at sign-in, say in fixed words and counts whether whitehat needs its
  owner. They read the agent's last round only.

## The agent's round

`whitehat agent` is one round ([AGENT.md](AGENT.md)); a scheduled task starts
one each hour, and the check for news starts one when CISA's or Microsoft's
list of weaknesses used in attacks changed. A round does the reading work
that is due (threat data, the router, assessment, briefing, the bill of
materials, the weekly drill), opens a case file for a host that shows signs
of an attack, notes when the charter's rules changed, and then lists what it
needs from the owner, most urgent first. The order is a fixed rule and the
words are whitehat's own; no model adds to the list or ranks it.

Out of the box a round reaches no host and fixes nothing. Three steps go
beyond its folder, each the owner's to allow: reading another Windows host
again when its inventory is a day old (`scheduled_collection | hosts`,
read-only), putting right there what it may put right alone here
(`remote_fixes | alone`), and starting whitehat's own stopped tasks again.
A cluster is only read, except that `cluster_collector | update` lets a round
move whitehat's own collector there to the signed image of its release.

**Messages.** With `notifications: urgent` and an address the owner set, a
round or the live watch sends one short message of fixed words and a count
(NOTIFY.md). No host name, user, address, path, finding or word of a model is
in it.

### Models

A model is optional: a local one through Ollama, or, when the charter names
the service (`cloud_models`), one on the internet with the owner's own key,
after computer names, account names and addresses are swapped for stand-ins.
`-model` takes a list, and the next model is asked when one does not answer.

* **Summary** (`internal/llm`): the model receives the findings as data and
  its paragraph is accepted only if every sentence cites findings and every
  number, version, CVE and host name in it comes from them. The computed
  summary is always printed first.
* **Investigation, briefing, lines of inquiry** (`internal/investigate`,
  `brief`, `inquiry`): the model asks for lookups from a fixed list that read
  the inventories already collected, or the charter, and ends with an
  opinion. The opinion changes no finding and no score.
* **A fix** (`model_fixes | approve`): the model picks one item of a list
  whitehat made, or none. The owner is shown the fix before anything runs,
  and the fix's own check of the computer is the last word.
* **A drafted check** (RULES.md): data, not code. It checks nothing until the
  owner approves the exact file shown, by its hash.
* **Scoring and training** (`whitehat eval`, TRAINING.md) use the owner's
  recorded decisions and decide nothing.

The check of a model's text cannot judge meaning; that is why no path lets
that text act.

## whitehat's own integrity

* **Signed releases.** The owner signs the list of hashes of each release
  (`SHA256SUMS.txt`) with a key that is kept on no server
  (`cmd/whitehat-sign`); the public halves are compiled into whitehat
  (`internal/relsign`). The signature covers the version, so an older release
  cannot be passed off as a newer one. There is no certificate authority.
  [RELEASING.md](RELEASING.md) has the order of a release.
* **Reproducible builds.** `build.ps1` builds a release from exactly what one
  commit holds, with the one Go release `go.mod` names, then builds the
  programs again from a fresh copy and compares. The same source gives the
  same bytes on any computer, and the program inside the container image
  must match the list as well.
* **Self-check and repair.** `whitehat selfcheck` compares the installed
  program files with the signed list; with `self_repair | alone` the hourly
  task puts the published files back and registers its own broken tasks
  again.
* **Self-update.** With `self_update | alone` an installed copy installs a
  newer signed release by itself: only forward, with the version before it
  put by first. The old version tries the new one out (it starts, passes the
  drill, reads the charter, the watch and a round run) and puts the old one
  back when it does not work; a version taken back is not tried again. With
  `self_update | follow` a computer waits until another host of the charter
  has run the release for two hours without trouble. "Update now" on the page
  and `whitehat update -apply` do the same at the owner's press.
* **Scheduled tasks, and the check of them.** "Start with this computer"
  registers whitehat's tasks for the installed copy: Windows scheduled tasks,
  systemd units or launchd jobs. The live watch and the hourly look run from
  power-on; the round, the check for news and the reports run as the owner.
  Because a failing task fails silently, the tasks are read from outside
  them (`internal/health`): by the round, `whitehat doctor`, `whitehat
  tasks`, the page, and, through the inventory table `whitehat_self`, by the
  round on another of the owner's computers.
* **The drill** (`whitehat drill`, weekly and after every new version) gives
  whitehat a made-up attack and then attacks test copies of its own program
  files, sealed charter, scheduled tasks and model limits. A part that does
  not notice is an urgent item. It touches nothing real.
* **The weekly alarm test** (`live_drill | weekly`) tries the real links on
  the computer: the antivirus test file, a test account it adds and removes,
  a test phone message, and a sample file read back from the backup.
* **The repository's own checks** (`.github/workflows`): at every push the
  tests on Windows, Linux and macOS, a real install on Linux and macOS,
  `govulncheck` and a secret scan. `daily.yml` runs once a day and after each
  release: vulnerabilities and code faults on `main`, fuzzing of everything
  that reads a file, and the newest release checked again (its signature,
  its files, a rebuild from the tag, the image). It opens an issue when
  something is wrong. `update.yml` installs the release before the newest and
  lets it update itself, after each release and once a week.

## Outputs (the local database)

```
<environment folder>/
  CHARTER.md                   yours; whitehat writes a row only at your press
  inventory/<host>-<time>.json snapshots (newest per host is assessed; the one before it is the baseline for changes)
  k8s-inbox/                   the only folder a cluster's collector may write into
  scans/scan-<time>.json       outside-view network scans (whitehat scan; newest is used)
  router/router.json           what the home router last answered
  router/closed.json           forwards whitehat closed and has not put back
  model/<host>.md              what the agent knows about each host
  knowledge/<CVE>.md           everything known about each CVE that matters here
  reports/<time>-report.md     the report (the first is kept as initial-assessment.md)
  reports/<time>-findings.json the same, machine-readable
  reports/dashboard.html       the overview as a plain file
  sbom/<host>.cdx.json         software bill of materials (CycloneDX 1.5), marked incomplete
  decisions/                   your answers about findings
  investigations/              each model investigation, with its lookups
  cases/<id>.json              case files
  rules/                       checks you added, and drafts waiting for you
  agent/                       the round's own notes (lines of inquiry, seal trips)
  evidence/chain.jsonl         what the tripwires saw, each line chained to the one before
  watch-alerts.jsonl           the live watch's alerts
  remediation-log.jsonl        every change whitehat made, and how
  charter-changes.log          every charter row whitehat wrote, and where from
  signin.json                  the page's sign-in: a salted hash and public keys
  skills/<name>/SKILL.md       environment-specific skills (optional)
```

Without `-env` a command uses the folder it is started in if that holds a
`CHARTER.md`, and otherwise `whitehat` in the owner's own user folder. Threat
data is kept beside it, or where `-data` says.

## Self-healing and availability

* Feed failures keep the last good copy; the report says how old it is.
* CronJobs retry failed runs (`backoffLimit`), never overlap
  (`concurrencyPolicy: Forbid`), and clean up after themselves.
* If the model is down, the next one on the list is asked; with none, the
  report still comes out with the deterministic summary.
* With one GPU in the house, the model is not highly available; nothing
  depends on it.
* A stopped live watch or acting-alone task is started again by the round; a
  task that starts the wrong copy is registered again where `self_repair`
  allows; an update that does not work is taken back.
* What nothing heals: a computer whose tasks cannot start at all and that no
  other computer reads tells nobody.

## Containers and Kubernetes

`deploy/docker/Dockerfile` builds a distroless, non-root image; a workflow
publishes it for amd64 and arm64 with each release, and its digest is on the
release's signed list. `deploy/k8s` runs the feeds and assess steps as
CronJobs with the restricted Pod Security level, no API token and a read-only
root filesystem. `deploy/k8s-collector` is the pod that reads a cluster
(`whitehat collect-k8s`): get and list on six kinds, no secrets, and a token
that never leaves the pod. A pod sees the cluster, not the computer under it.

## Open-core boundary

| Open (Apache-2.0, this repository) | Possible paid extras |
|---|---|
| Collectors, feeds, assessment, reports, the page, the agent's round, the fixed actions, model checks | Curated skill packs per platform |
| Generic skills and templates | A dashboard across environments |
| Deploy files | Support and hardening reviews |

Data from publishers is never part of either.

## Roadmap

Built since the first plan: matching installed Windows programs, checks from
outside the host (`whitehat scan`), a pre-approved action list that is off by
default, checks drafted by a model and approved by the owner, and fine-tuning
a local model on the owner's own decisions.

Not built:

* A read-only Proxmox API collector (PVEAuditor token) for VMs and
  containers.
* Known weaknesses of container images.
* Continuous collection with the osquery daemon (same allowlist), with
  signed snapshots pushed over Tailscale; Pi-hole DNS and Kubernetes audit
  logs as extra sensors.
* The emergency stop, message boxes, the decoys that report reads and most
  built-in fixes on Linux and macOS; reading program files on macOS.
* Code signing of the Windows programs and a winget listing (RELEASING.md
  has the steps).
