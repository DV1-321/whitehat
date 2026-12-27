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
| Ubuntu security notices (USN) | What Canonical fixed in each Ubuntu release, and the package version that has the fix: one OVAL file for each release, about 10 MB for all ten | https://security-metadata.canonical.com/oval/com.ubuntu.`<release>`.usn.oval.xml.bz2 (`noble` for 24.04) | CC-BY-SA 4.0 (Canonical) | Installed packages and the running kernel of Ubuntu hosts (see "Ubuntu") |
| OSV.dev, Go | The Go vulnerability database and GitHub advisories for Go modules, in OSV form | https://storage.googleapis.com/osv-vulnerabilities/Go/all.zip | CC-BY 4.0 | Go modules and Go standard libraries found inside programs (docs/AGENT.md, "How programs were built") |
| Microsoft MSRC | Monthly security releases in CVRF form, including fixed build numbers | https://api.msrc.microsoft.com/cvrf/v3.0/updates and `/cvrf/v3.0/cvrf/<yyyy-Mmm>` | Microsoft terms of use; public API, no key needed. Local use only. | Windows build vs. fixed build; .NET Framework updates vs. installed updates; exploited flags |
| CISA Vulnrichment (SSVC) | CISA's own decision points for each CVE it has looked at: is it being exploited, does a public proof of concept exist, can an attack be automated, how much does an attacker gain | https://codeload.github.com/cisagov/vulnrichment/tar.gz/refs/heads/develop (the whole repository as one archive, about 115 MB) | CC0 1.0 per CISA's vulnrichment repository | The order to fix in: "a public exploit exists" and "an attack can be automated"; knowledge notes; installed Windows programs against the versions a record names |
| abuse.ch Feodo Tracker | Addresses of botnet command servers (Emotet, QakBot, Dridex and the like), one address each, with the malware family | https://feodotracker.abuse.ch/downloads/ipblocklist.json | CC0 1.0 per abuse.ch (https://feodotracker.abuse.ch/blocklist/) | Matching the addresses this computer talks to (see "Known attacker addresses") |
| Spamhaus DROP | "Don't Route Or Peer": ranges of addresses taken over by criminals or used for nothing but attacks, IPv4 and IPv6 | https://www.spamhaus.org/drop/drop_v4.json and https://www.spamhaus.org/drop/drop_v6.json | Free of charge under Spamhaus's DROP terms (https://www.spamhaus.org/drop/terms/). Spamhaus asks that the lists be fetched automatically no more often than once an hour; the terms forbid using the Spamhaus name in marketing. | Matching the addresses this computer talks to (see "Known attacker addresses") |

The SSVC archive is every record of the repository, so the download says
nothing about which CVEs your hosts have. whitehat reads it once and keeps
two indexes: 7 MB of three words per CVE (`ssvc/index.csv`; only the words
SSVC defines are kept), and the records about the programs in the list below
(`ssvc/products.jsonl`, about 2 MB). Leave it out with
`-sources kev,epss,osv,usn,msrc,feodo,drop,drop6,release`.

## Ubuntu

Canonical names these files as the way to find the patches a computer is
missing (https://documentation.ubuntu.com/security/security-updates/oval/).
whitehat fetches those of all ten releases it knows, 14.04 to 26.10, so the
download says nothing about which release your hosts run; a file that did not
change is not sent again. The comparison is done on your machine.

- **Only what Ubuntu has fixed.** A weakness that Canonical knows of but has
  not fixed yet is not in a notice. The report says so.
- **Ubuntu Pro.** For some programs Canonical gives the fixed version only to
  computers with Ubuntu Pro, which is free for personal use on up to five
  computers (https://ubuntu.com/pro). On a computer without it these are a
  finding of their own, because the normal updates do not bring them. whitehat
  sees that a computer has Pro by a package version, or a waiting update, that
  comes from it.
- **The kernel.** The running kernel is compared, not only the installed one.
  A notice about a kernel does not say whether its fix needs Ubuntu Pro.
  whitehat goes by the day it came out: once the free updates of a release
  have ended, a new kernel comes only with Pro.
  When a fixed kernel is installed and waits for a restart, the finding about
  the restart covers it. A container, or Linux inside Windows, runs a kernel
  that is not its own and is not judged by it.
- **One package from two sources.** A compiler and its cross build both make
  some packages, and a notice then gives two fixed versions for one name. The
  lower decides.

Until 0.3.80 whitehat used OSV.dev's copy of the same notices, which is close
to 1 GB and was downloaded only on request. It is not used any more: the next
download removes it, and `-osv-ecosystems Ubuntu` is accepted and does nothing.

## Installed programs
The same records say which product and which versions a weakness is in.
whitehat compares them with the programs installed on a Windows host, on
your machine; the list of programs is sent nowhere. Two limits are kept on
purpose:

- **Only programs whitehat knows by name**: 7-Zip, Docker Desktop, Git,
  Google Chrome, Java, LibreOffice, Mozilla Firefox, Firefox ESR and
  Thunderbird, Node.js, Notepad++, Oracle VirtualBox, PuTTY, Python,
  Tailscale, Visual Studio Code, VLC media player, WinRAR and Wireshark
  (`internal/feeds/products.go`). A record says "RARLAB WinRAR" and Windows
  says "WinRAR 7.01 (64-bit)"; guessing which record means which program
  would raise findings about the wrong one. Every other program is not
  compared, and the report says so.
- **Only versions written in a way that can be compared.** An entry written
  another way is left out, never guessed. Microsoft Office is not compared:
  Microsoft's records give a web address where the fixed version should be.

How a record is read, so a finding names only what the record says:

- **The maker's entries come first.** CISA adds its own entries to many
  records; where they differ from the maker's, CISA's range is often the wider
  one and would name releases the maker says are fixed. So CISA's entries are
  read for a program only when the maker's say nothing readable about it.
- **Other operating systems.** An entry whose platforms are only macOS, Linux
  or the like is about no Windows program and is left out. A record that
  names no platform, but whose own words, or the maker's words about the same
  part in another of its records, limit it to another system, is left out by a
  stated list per program (`NotHere` in `products.go`: Tailscale, VirtualBox,
  WinRAR, LibreOffice, Mozilla), with those words beside it, not by reading
  text.
  Mozilla files its records about Firefox for Android under the desktop
  programs; those whose title ends "in Firefox for Android" are left out, and
  those that say so in other words ("This bug only affects Firefox on macOS.
  Other operating systems are unaffected.") are on the stated list. An entry
  whose every CPE name is of a build for another system (CISA writes Firefox
  for iOS as "firefox" with target "iphone_os") is left out too.
- **Google Chrome.** Chrome's own records write one statement "X before X",
  which names no release at all, and say what they mean in one fixed
  sentence: "in Google Chrome [on systems] prior to X". For that CNA only, the
  statement is read as "before X" when the sentence has the same X and names
  no system, Windows or Desktop. A record whose sentence names other systems
  only (Android, Mac) is left out, and CISA's entry does not bring it back.
  Anything else is not read; "X before X" from any other maker names nothing.
- **Mozilla since 2025.** Mozilla's records say only where each fix starts:
  `128.6 up to 128.*` for an ESR line, `134 up to *` for the newest release.
  An ESR line is judged only by its own statement, and a release by the
  newest fix. Firefox's entry speaks for Firefox ESR too: 134 and 146.0.1 are
  numbers of releases, 128.6 and 140.10.2 of ESR. A record that names no fix
  for a line names no release of that line.
- **Prereleases.** "From 3.14.0a1" and "before 3.14.5rc1" are read as "from
  3.14.0" and "before 3.14.5": for the final releases installed on a computer
  they say the same. So is ">= 2.45.0-rc0, < 2.45.4" (Git).
- **Java's own numbers.** A patch release keeps all its numbers
  (17.0.21.0.3); an installed build is read from its name
  ("17.0.21.1+2"). A build of OpenJDK that patches a release out of turn
  (17.0.8.1, 8u265) only undoes a regression of it and carries none of the
  next quarter's fixes, and Oracle, which made no such release, names the
  release patched; so the build is compared as that release, unless Oracle's
  records name a patch release of Oracle's own of it (17.0.4.1, 17.0.21.0.2). Oracle's Java SE 8 Enterprise Performance Pack
  ("8u431-perf") is another edition and is not read as Java 8.
- **Last affected release.** Oracle (Java, and VirtualBox since April 2025)
  and, since 2026, Node.js name the last affected release of each line
  ("24.22.0 up to and including 24.22.0", "7.2.6");
  every earlier release of that line is affected too, and the advice is a
  release later than it. Oracle lists GraalVM in the same records with numbers
  that look like Java's ("21.3.8"); those are not Java's and are left out.
- **Whole lines.** "18.0 up to 18.*" is every release of the 18 line, and no
  release of it is fixed: the advice is a newer line.
- **Fixes with no Windows installer.** python.org publishes Windows installers
  for a line only for its first two years or so; later fixes of it (3.12.11 on)
  are source code only. Oracle's last public releases of Java 6 and 7 are 6u45
  and 7u80; its later updates of them are for paying customers only. For such
  a line the advice is a newer line, and the finding says no update can clear
  it.
- **Old Java records CISA lists.** Thirteen Java records of 2010 to 2016 that
  CISA lists as used in attacks give vendor, product and version as "n/a".
  Their releases are read from a stated list (`Stated` in `products.go`) of
  what each description names, quoted beside it ("Oracle Java SE 6u95, 7u80,
  and 8u45"), and only when nothing else in the record names Java.
- **Lines no longer updated.** Oracle's records name only the Java lines
  Oracle still updates, so once Oracle ends a line no record names its last
  release (9, 10, 12 to 16, 18 to 20, 22 to 24, 26). An install of such a
  line, up to that release (24.0.2, 26.0.2.1), is a finding even when no
  record names it, from
  Oracle's Java SE support roadmap; the advice is a newer line. Another
  maker's build later than Oracle's last release of the line is judged by the
  records alone. Oracle's own JDK gives its whole release in its name
  ("Java(TM) SE Development Kit 26.0.2.1"), which is read from there.

From a record whitehat keeps the CVE number, its title (cut to 200
characters, shown as text), its severity word and the versions. A finding
says the installed version is one a record names; it does not say the
weakness can be reached on that computer.

The finding carries whitehat's own fix: "Fix this" on the page, or
`whitehat fix -key programs/<host>/versions`, has winget (the package manager
that comes with Windows) update every program it has a newer version of,
then reads the host again. winget checks each installer against the hash its
source records; whitehat downloads and runs nothing itself, and no model is
asked. A program that is open, or that winget has no newer version of, stays
in the finding. With "Windows: update installed programs through winget"
ticked under Settings, whitehat does the same once a day by itself, so a
program is usually updated before a record names it.

The index is made again from the
archive already downloaded when a new whitehat knows more programs.

## Known attacker addresses

Two public lists name addresses that are used for attacks:

- **abuse.ch Feodo Tracker** (`feodo`): the addresses of botnet command
  servers, each with the malware family that uses it. It is short, a handful
  of addresses on some days and none on others; an empty list is a valid
  list. A server stays on it for a while after it goes quiet.
- **Spamhaus DROP** (`drop` for IPv4, `drop6` for IPv6): ranges of addresses
  that criminals have taken over or use for nothing but attacks, about 1,800
  ranges for IPv4 and about 100 for IPv6.

Each list is downloaded whole, once a day with the rest of the threat data
(stored in `abusech/` and `spamhaus/` of the data folder). The request is a
plain download of the whole list: it says nothing about your computer beyond
the program's version in the User-Agent, and none of the addresses your
computer talks to is sent anywhere. Each file is checked whole before it
replaces the copy whitehat has: Feodo Tracker's must be a JSON array whose
every entry has an address whitehat can read, and each DROP file must end with
Spamhaus's closing line, whose count of ranges must be the number read. A
download that fails the check is thrown away and the last good copy stays in
use.

They are for matching the addresses this computer talks to, on this computer
(`internal/badaddr`): a program that talks to a botnet's command server, or to
a range no honest network uses, is a sign of trouble. Private, local, shared
(100.64.0.0/10), multicast and documentation addresses never match, and a
listed range that touches any of them is left out. An address on both lists is
named by its Feodo Tracker entry, which says which malware uses it. The live
watch matches the open connections every minute, and the report matches 30
days of kept inventories; HARDENING.md ("Known attacker addresses") says what
each does with a match.

The terms, as plain facts: Feodo Tracker's list is CC0. Spamhaus's DROP lists
are free of charge; Spamhaus asks that they be fetched automatically no more
often than once an hour (whitehat fetches them once a day), and its terms
forbid using the Spamhaus name in marketing. Neither list ships with whitehat.
Leave them out with `-sources kev,epss,osv,usn,msrc,ssvc,release`.

## How often

`whitehat feeds update` fetches everything, and a round of the agent runs it
once a day. `whitehat agent -news` asks only the two sources that say a
weakness is being used in attacks: CISA KEV every 5 minutes, with a request
that is answered without the file when nothing changed, and Microsoft's list
of releases once an hour. See AGENT.md, "News within minutes".

## What about zero-days

No list names a weakness before its maker knows of it. What the free
sources give is the nearest things:

- **used in real attacks**: CISA KEV, and Microsoft's "exploited" mark in
  the monthly release, which often covers a weakness attacked before the
  update existed;
- **a public exploit exists**: CISA's SSVC decision "poc";
- **likely to be attacked soon**: FIRST EPSS.

For an attack no list knows, whitehat has the checks that do not need a CVE:
the live watch, the event-log findings, changes between inventories, decoy
files and the case file.

## Looked at and left out

| Source | Why not |
|---|---|
| NIST NVD (public domain) | The yearly files are 25 to 50 MB each and all change daily. They would add CVSS scores, which the Debian and Microsoft data already give for the software whitehat matches. |
| ENISA EUVD (EU) | Its list of exploited weaknesses is close to CISA's, and its API is still marked beta. |
| Exploit-DB, Metasploit, GitHub proof-of-concept lists | Not government sources; they hold exploit code or links to it, which this project does not download. CISA's "poc" says the same thing in one word. |
| PCI DSS | Not a data source and not free text: see PCI.md. |

## whitehat's own release list

With the threat data, `whitehat feeds update` also asks GitHub for the list of
published whitehat versions (`https://api.github.com/repos/DV1-321/whitehat/releases`),
one request that sends nothing about your computer beyond the program's
version in the User-Agent. Only version numbers are read from the reply.
GitHub answers that address at most 60 times an hour for computers that share
one internet address and are not signed in; when it refuses, whitehat reads
the version from the newest release's list of hashes instead
(`https://github.com/DV1-321/whitehat/releases/latest/download/SHA256SUMS.txt`),
which GitHub does not limit that way. When
a newer one exists, the live overview shows "Update available" with a link to
its release page. Leave it out with `-sources kev,epss,osv,usn,msrc,ssvc,feodo,drop,drop6`.

Nothing in that reply is trusted beyond the number. What may be installed is
decided by the signature of the release's owner over its list of hashes, which
whitehat fetches from the release page when it compares its own files with the
release (every six hours in a round), repairs itself, updates itself, or moves
its collector in a cluster: `SHA256SUMS.txt` and `SHA256SUMS.txt.sig`, and for
a repair or an update the setup program. Those requests, too, say nothing about
your computer beyond the program's version. The hourly task with administrator
rights keeps its own copy of the list of versions, which only administrators can
change, and asks for it again at each run, once an hour (from 0.3.68; before,
every six hours), so a computer that updates itself sees a new release within
the hour. See RELEASING.md and "whitehat updates itself" in HARDENING.md.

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
