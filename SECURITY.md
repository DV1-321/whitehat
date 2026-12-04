# Security policy

whitehat is a defensive tool that runs with administrator rights on the
computers it protects. A flaw in it matters more than a flaw in most programs,
so reports are welcome and taken seriously.

## Reporting a vulnerability

Please report privately, not in a public issue:

1. Open the repository's **Security** tab on GitHub.
2. Choose **Report a vulnerability**.

Include what you did, what happened, what you expected, and the output of
`whitehat version`. A small set of steps that reproduces the problem helps
most. Do not include real inventories, charters or reports from your own
environment: they describe your computers.

This is a small project maintained in spare time. Expect a first answer within
a week. Fixes are released as a new version; there are no long-term support
branches, so only the newest release receives fixes.

## What counts

Anything that breaks one of the promises the program makes, for example:

- a host inventory, threat feed, model reply or web request that makes whitehat
  run a command, write outside its environment folder, or take an action the
  charter does not allow;
- a way for a non-administrator to change what an elevated whitehat runs
  (the installed files, a scheduled task, the osquery binary it starts);
- reading the contents of secret files, where only metadata is promised;
- a request from another website or another computer reaching the local
  button page (`whitehat ui`), or a button running anything other than its
  fixed command;
- the setup program installing an osquery binary that fails the SHA-256 or
  signature check;
- log trimming removing a file it does not own, or removing evidence near a
  recorded incident.

The design and its limits are described in [docs/DESIGN.md](docs/DESIGN.md)
and [docs/HARDENING.md](docs/HARDENING.md).

## Reviews

[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) lists what the project's
own review found, which findings are still open, and a scope for an outside
audit. If you audit whitehat, start there. Open findings listed there do not
need to be reported again, but a way to exploit one is welcome.

## What does not

- Findings whitehat reports, or fails to report, about your own computers.
  Missed detections are ordinary bugs; open an issue.
- Vulnerabilities in osquery, Ollama, nmap or the threat data. Report those to
  their publishers.
- Anything that needs administrator rights on the computer to begin with.

## Scope of the project

whitehat is defensive only. It contains no exploit code and will not accept
any. Please do not send proof-of-concept exploits for third-party software.
