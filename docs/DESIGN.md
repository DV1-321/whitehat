# Design

## Goal

A defensive agent that learns an environment, keeps up with public threat
information, and tells its owner, in plain English and with evidence, what to
fix first. It must be portable (one static binary per OS, plus containers), it
must never become an attack path, and its knowledge must stay inspectable as
files.

## Shape

```
 hosts (in the charter)                  agent (CLI, Compose or Kubernetes CronJobs)
 ┌──────────────────────────┐            ┌───────────────────────────────────────────┐
 │ whitehat collect         │ snapshot   │ inventory/*.json ──┐                      │
 │  └ osqueryi (one shot,   │──────────► │ CHARTER.md ────────┤                      │
 │    fixed queries,        │ (copied by │                    ▼                      │
 │    read-only)            │  you/scp)  │              whitehat assess              │
 │  └ apt-get -s (Debian)   │            │   deterministic checks + evidence IDs     │
 └──────────────────────────┘            │                    │                      │
                                         │ data/ (feeds) ─────┘    optional: Ollama  │
 publishers (HTTPS)                      │   ▲                     summary, checked  │
 CISA KEV · FIRST EPSS · OSV · MSRC ─────┼───┘ whitehat feeds update                 │
                                         │                                           │
                                         │ outputs: reports/ model/ knowledge/       │
                                         └───────────────────────────────────────────┘
```

* **Collection** happens on each host because only the host can see itself. It
  is a one-shot, read-only run with no daemon.
* **Feeds** are downloaded and matched locally. Nothing about the hosts is sent
  out.
* **Assessment** is deterministic. Each check produces findings with a
  severity, a plain-English explanation, a recommendation, an optional skill,
  and a list of evidence IDs.
* **The model** only rewords. It receives findings as data and its answer is
  checked against them. The computed summary is always printed first; the
  model's paragraph is added under it only when it passes the check.

## Evidence

Every finding cites evidence IDs, and the report's Evidence table lists each
with its source, retrieval time and SHA-256.

| Prefix | Meaning |
|---|---|
| `snap:<host>:<table>` | A table in a host snapshot (hash = the snapshot file) |
| `prev:<host>:<table>` | The same table in the host's previous snapshot, cited by change findings |
| `scan:<scanner>` | The newest network scan, run from that machine (hash = the scan file) |
| `charter:<section>` | A section of CHARTER.md (hash = the charter file) |
| `kev:<CVE>` | A CISA KEV entry |
| `epss:<CVE>` | An EPSS score |
| `osv:<ID>` | An OSV advisory |
| `msrc:<month>:KB<n>` / `msrc:<month>` | A Microsoft security release |
| `rule:<name>` | A curated fact in the code, with its source (see SOURCES.md) |

## Severity

Base severities come from each check. Critical hosts (from the charter) raise
some findings one level. Known-exploited (KEV, or Microsoft "exploited") beats
everything; a public exploit (CISA SSVC) or EPSS at or above the charter threshold comes next; other fixable
issues follow; unfixed advisories are counted in the host model, not raised as
findings, because there is nothing to do yet.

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

## Outputs (the local database)

```
environments/<env>/
  CHARTER.md                   yours; the agent only reads it
  inventory/<host>-<time>.json snapshots (newest per host is assessed; the one before it is the baseline for changes)
  scans/scan-<time>.json       outside-view network scans (whitehat scan; newest is used)
  model/<host>.md              what the agent knows about each host
  knowledge/<CVE>.md           everything known about each CVE that matters here
  reports/<time>-report.md     the report
  reports/<time>-findings.json the same, machine-readable
  skills/<name>/SKILL.md       environment-specific skills (optional)
```

## Self-healing and availability

* Feed failures keep the last good copy; the report says how old it is.
* CronJobs retry failed runs (`backoffLimit`), never overlap
  (`concurrencyPolicy: Forbid`), and clean up after themselves.
* If the model is down, the report still comes out with the deterministic
  summary.
* With one GPU in the house, the model is not highly available; nothing
  depends on it.

## Open-core boundary

| Open (Apache-2.0, this repository) | Possible paid extras |
|---|---|
| Collector, feeds, assessment, reports, model check | Curated skill packs per platform |
| Generic skills and templates | A dashboard across environments |
| Deploy files | Support and hardening reviews |

Data from publishers is never part of either.

## Roadmap

* **Phase 1b**: a read-only Proxmox API collector (PVEAuditor token) for VMs and
  containers; container image scanning; matching installed Windows programs.
* **Phase 2**: continuous collection with the osquery daemon (same allowlist),
  signed snapshots pushed over Tailscale; Pi-hole DNS and Kubernetes audit logs as extra sensors; checks from outside the
  host.
* **Phase 3**: skills drafted by the agent and approved in git; a pre-approved,
  reversible action list with expiry (still off by default); fine-tuning a base
  model on the agent's own reviewed reports, filtered by license.
