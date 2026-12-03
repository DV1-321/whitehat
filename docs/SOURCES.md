# Threat data sources

The rule for an open-source or commercial release is simple: **ship the
fetchers, never the fetched data.** Each installation downloads its own copy
from the publisher, under the publisher's terms. Every download is stored with
its URL, time, SHA-256 and the license text below (`*.meta.json`), and each
report lists them.

| Source | What it is | URL | License / terms (as recorded) | Used for |
|---|---|---|---|---|
| CISA KEV | Vulnerabilities known to be exploited in the wild | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json, with CISA's own mirror https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json as fallback | CC0 1.0 per CISA's kev-data repository | Raising severity, the watch list, knowledge notes |
| FIRST EPSS | Daily probability that each CVE is exploited in the next 30 days | https://epss.empiricalsecurity.com/epss_scores-current.csv.gz | Published free and openly by FIRST; FIRST's site terms apply. Credit FIRST EPSS when publishing scores; check the terms before redistributing. | Ranking fixable vulnerabilities (threshold in the charter) |
| OSV.dev, Debian | Debian security tracker data converted to OSV by OSV.dev | https://storage.googleapis.com/osv-vulnerabilities/Debian/all.zip | OSV.dev does not state a license for this conversion. Treat as local-use only. | Version-exact matching of installed Debian / Proxmox packages |
| OSV.dev, Ubuntu (optional) | Canonical's Ubuntu security notices in OSV form | https://storage.googleapis.com/osv-vulnerabilities/Ubuntu/all.zip | CC-BY-SA 4.0 (Canonical) | Ubuntu hosts |
| Microsoft MSRC | Monthly security releases in CVRF form, including fixed build numbers | https://api.msrc.microsoft.com/cvrf/v3.0/updates and `/cvrf/v3.0/cvrf/<yyyy-Mmm>` | Microsoft terms of use; public API, no key needed. Local use only. | Windows build vs. fixed build; exploited flags |

## whitehat's own release list

With the threat data, `whitehat feeds update` also asks GitHub for the list of
published whitehat versions (`https://api.github.com/repos/DV1-321/whitehat/releases`),
one request that sends nothing about your computer beyond the program's
version in the User-Agent. Only version numbers are read from the reply. When
a newer one exists, the live overview shows "Update available" with a link to
its release page. whitehat never downloads or installs a release. Leave it out
with `-sources kev,epss,osv,msrc`.

## Curated facts in the code

A few facts are written into the code, each with its source, and cited as
`rule:` evidence in reports:

| Evidence ID | Fact | Source |
|---|---|---|
| `rule:proxmox-ve-8-eol` | Proxmox VE 8.4 received security updates until August 2026 | Proxmox VE 9.0 release announcement, 5 Aug 2025 |
| `rule:proxmox-ve-7-eol` | Proxmox VE 7 security support ended in July 2024 | Proxmox VE FAQ, support table |
| `rule:osquery-minimum` | osquery 5.23.1 fixed CVE-2026-54001 and CVE-2026-46388 | osquery 5.23.1 release notes and advisories |
| `rule:kernel-cmdline` | Boot options that disable kernel and CPU protections | Linux kernel documentation, kernel-parameters |
| `rule:sysctl-baseline` | Conservative subset of recommended kernel settings | Kernel Self Protection Project, Recommended Settings |
| `rule:risky-ports` | Services that should not face the network without a reason | Built into whitehat (`internal/assess/common.go`) |
| `rule:key-file-permissions` | Private keys readable only by root; password hashes not world-readable | OpenSSH `sshd(8)` |

## Training data (later)

If findings, notes or reports are ever used to fine-tune a model, filter by
the recorded license first: only data whose license allows it may go into a
model that will be sold or published. The OSV Debian conversion and MSRC data
should be treated as not allowed until their terms say otherwise.
