# Contributing

Thank you for looking. This is a small project with a narrow purpose, so a few
rules are firm. Reading them first saves you writing something that cannot be
merged.

## Rules that do not bend

- **Defensive only.** No exploit code, no attack tooling, no scanning of hosts
  that are not in the charter.
- **Standard library only.** whitehat has no third-party Go dependencies, and
  a change that adds one will not be merged. Fewer dependencies means less to
  trust in a program that runs elevated.
- **Collectors are read-only.** A query never changes a host. The complete
  list of queries is compiled in (`whitehat collect -list`).
- **Everything read is untrusted.** Host inventories, threat feeds, model
  output and anything typed into the button page are data, never
  instructions. Nothing from them may reach a command line.
- **Actions come from a fixed list.** Whatever changes a computer
  (remediation, fixes of findings, updates, isolation) is a fixed entry in the
  code and, with the few exceptions docs/HARDENING.md names, is allowed or
  forbidden by the charter. Most can be undone; an installed update, for one,
  cannot. The charter is written by the
  owner. The program writes ten rows of it, share_decisions, notifications, auto_actions_also, self_update, auto_actions, self_repair, live_drill, containment, unused_ports and finding_fixes, and only when the owner presses that switch on the Settings page, answers yes to one of the install's questions, or runs "whitehat notify -setup", "whitehat alone" or "whitehat update -auto" (internal/charter/share.go, own.go). auto_actions_also takes only names of a fixed list and needs the owner's own auto_actions: safe; every one of the ten but share_decisions and notifications needs the seal's passphrase on a sealed charter.
- **Secret files: metadata only.** Owner, permissions and size, never
  contents.
- **No private data in the repository.** No real inventories, charters,
  reports, host names or addresses. Test data is made up. Downloaded threat
  data is never committed (see [docs/SOURCES.md](docs/SOURCES.md)).

If you are unsure whether an idea fits, open an issue and ask before writing
code.

## Setting up

You need Go and [gitleaks](https://github.com/gitleaks/gitleaks). The code is
written for the Go 1.22 language level, and `go.mod` names one toolchain. A
`go` command of Go 1.21 or newer that is older than that toolchain downloads
it and builds with it, unless you have set `GOTOOLCHAIN=local`; a newer one
builds with itself. A release is built with exactly the toolchain `go.mod`
names: `build.ps1` sets it and stops if a program came out of another.

```
git clone <this repository>
cd whitehat
git config core.hooksPath scripts
go test ./...
```

The `core.hooksPath` line installs the pre-commit hook, which refuses a commit
that adds a password, key or token.

To build everything, including the release zips and the Windows setup program,
run `.\build.ps1 -Trial` in PowerShell. It scans for secrets and runs the tests
before it builds. Without `-Trial` it builds a release, and only from a folder
that holds exactly what the last commit holds.

## Making a change

1. Keep it small and about one thing.
2. Add or update tests. Anything that deletes, changes a host or handles
   untrusted input needs a test for the refusal as well as for the success.
3. Run `gofmt -l cmd internal` (it should print nothing), `go vet ./...` and
   `go test ./...`.
4. If the change affects what the program does to a computer, what it sends
   over the network, or what it trusts, update
   [docs/HARDENING.md](docs/HARDENING.md) in the same change.
5. Write messages for the owner of a home network, not for a developer: say
   what happened and what to do next, in plain words.

Where things are:

| Folder | What it holds |
|--------|---------------|
| `cmd/whitehat` | the command line |
| `cmd/whitehat-setup` | the Windows setup program |
| `internal/collect` | the read-only queries |
| `internal/assess` | turning inventories and threat data into findings |
| `internal/report` | reports, digests and the overview page |
| `internal/ui` | the local button page |
| `internal/remediate`, `internal/isolate`, `internal/watch` | the fixed actions and the live watch |
| `internal/trim` | log trimming and the incident hold |
| `testdata` | made-up environments and feeds for the tests |

## Reporting problems

- A security problem in whitehat itself: see [SECURITY.md](SECURITY.md). Do
  not open a public issue.
- Anything else: open an issue. Say what you ran, what you saw and what you
  expected, with the output of `whitehat version` and `whitehat doctor`.
  Remove host names and addresses first.

## Licence

The project is under the Apache License 2.0 (see [LICENSE](LICENSE)). By
sending a change you agree that it is offered under the same licence.
