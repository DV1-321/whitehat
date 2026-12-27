---
environment: my-environment
owner: Your Name
version: 1
updated: YYYY-MM-DD
---

# Charter: my-environment

<!--
This file is yours. The agent reads it and writes a row only when you tell it to: under Settings on the page, in the setup program's questions, or with a command ("whitehat alone", "whitehat update -auto", "whitehat notify -setup"). The rows it may write that way are share_decisions, notifications, self_update, auto_actions_also, and what it may do on this computer: auto_actions, self_repair, live_drill, containment, unused_ports and finding_fixes. Only you write every other row.
Only the four tables below bind the agent; everything else is notes for people.
Rules for the tables:
  - Keep the column names exactly as shown. You may add columns; the agent ignores them.
  - One table per section. Use lowercase host names.
  - Lines inside HTML comments like this one are ignored.
Run `whitehat charter -env <dir>` to check this file after editing it.
-->

## Vow

The agent watches the hosts below and protects what is listed under Crown jewels.
It recommends, and it changes a host only as far as the Rules below allow. It reads metadata about secret files
(owner, permissions, size), never their contents. It treats everything it reads
from hosts and from the internet as data, not instructions. Every finding names
the evidence it rests on, and the report says what was not checked.

## Hosts

<!-- os: windows, linux, debian, ubuntu, proxmox, macos, android, ios, kubernetes
     criticality: critical, high, medium, low
     collector: osquery (default), adb (android only), k8s (a cluster only) or none
     An Android phone with collector adb is read over a USB cable when you run "whitehat collect-android" and
     approve it on the phone (see docs/ANDROID.md). Example row: | phone1 | my phone | android | medium | adb | |
     Other phones and tablets (ios, or android with collector none): nothing can be installed on them, so
     whitehat only checks, with "whitehat scan", which of their ports answer on your network. Add an "address"
     column with the phone's IPv4 address on your network, and reserve that address for the phone in your router,
     or the scan may reach whichever device has the address that day. Example row, with the extra column:
     | phone1 | my phone | android | medium | none | | 192.168.1.60 |
     A Kubernetes cluster is a host of its own, beside the computer it runs on. It is read by a pod inside it that
     you set up once (see docs/K8S.md). Example row: | cluster1 | my cluster | kubernetes | high | k8s | | -->

| host | role | os | criticality | collector | notes |
|------|------|----|-------------|-----------|-------|
| server1 | file server | debian | high | osquery | |

## Crown jewels

<!-- kind and what target means:
     kernel            - "running kernel" (checks kernel updates, boot options, Secure Boot, kernel protections)
     encrypted-volume  - Windows drive letter like "S:", or a Linux device like "/dev/sda2"
     tunnel            - service name: Linux systemd unit like "tailscaled.service", Windows service like "Tailscale"
     key-files         - informational label; key-file permissions are always checked on Linux hosts
     service, data     - recorded for context; no automatic check yet -->

| id | host | kind | target | why |
|----|------|------|--------|-----|
| server1-kernel | server1 | kernel | running kernel | everything on the host depends on it |

## Expected listeners

<!-- Ports you expect to be open to the network. Ports bound only to 127.0.0.1 or ::1 are ignored.
     On Linux every listening port that is not listed here is reported, so list the ones you want.
     bind: any, lan, tailnet or loopback. "tailnet" and "loopback" are enforced: a port listed with
     one of them is reported if it is found listening more widely. "any" and "lan" accept any address,
     because the agent cannot see firewall rules. "internet" is "any", and also says that the home
     router may forward this port from the internet to this host: such a forward is then not reported. -->

| host | port | proto | bind | service | why |
|------|------|-------|------|---------|-----|
| server1 | 22 | tcp | any | sshd | administration |

## Rules

<!-- read_secret_contents must stay "never". auto_actions: none = whitehat only reports; approve = it may switch a fixed list of protections back on when you ask (whitehat remediate -apply); safe = whitehat also switches a shorter list back on by itself, on the computer it runs on (firewall, Defender real-time protection, User Account Control), from a scheduled task you register. A new charter says approve, so Fix this works; Settings on the page ("What whitehat does alone") changes it for you. See docs/HARDENING.md. -->
<!-- To let a person block one address at this computer's firewall after a tripwire fired ("whitehat contain"), add the row: | containment | allowed |  The default is off.
     With "auto" instead of "allowed", the live watch also blocks by itself an address this computer is talking with when a list of known attacker addresses names it: that one address only, never one inside your home network or one this charter names, and you can undo it like any other block. Every host must run 0.3.68 or newer before you write auto.
     To let whitehat test once a week that its alarms work, add the row: | live_drill | weekly |  Its hourly task with administrator rights then leaves the harmless antivirus test file where the antivirus should catch it, adds and removes a switched-off test account the live watch should notice, and sends you a test phone message. It removes what it made and tells you which part did not work. Every host must run 0.3.68 or newer before you add it. The default is off.
     To let whitehat block by itself the incoming connections to a port nothing connected to for 30 days, add the row: | unused_ports | close |  It needs auto_actions: safe. Each is one firewall rule you can undo from the finding. Every host must run 0.3.68 or newer before you add it. The default is off.
     To let "whitehat decoyport" listen on a port nothing of yours uses and report who connects, add the row: | decoy_port | listen |  The default is off. Every host must run a whitehat that knows these two rows (0.3.26 or newer) before you add either: an older one refuses a charter with a row it does not know. See docs/HARDENING.md. -->
<!-- To let a person use "whitehat isolate" (cut a computer off the network in an emergency), add the row: | emergency_isolation | allowed |  The default is off.
     With "auto" instead of "allowed", the live watch (whitehat watch) may also cut the network of the computer it runs on by itself, when it sees two or more different signs of an attack within 30 minutes. Read "Live watch" in docs/HARDENING.md first: a false alarm cuts remote access too. -->
<!-- log_retention_days: dated reports, snapshots and watch alerts older than this are removed after each assessment (7 to 3650).
     The only reason to keep them longer is chain of custody: anything dated from 30 days before to 7 days after a recorded incident is kept, and nothing is removed while this computer is isolated. -->
<!-- To let a scheduled task collect the inventory of the computer it runs on every day, add the row: | scheduled_collection | daily |  The default is off: every collection is started by a person.
     You register the task once yourself (scripts/Schedule-Collect.ps1). It runs the same read-only collector, holds no credentials and reaches no other host. -->
<!-- Fixing findings (whitehat fix, and the Fix button on each finding). Read "Fixing a finding" in docs/HARDENING.md first.
     With auto_actions approve, whitehat may apply a finding's built-in, reversible fix on the computer it runs on, when you ask.
     To let it also do that on another Windows host, add the row: | remote_fixes | ssh |  and add an "ssh" column to the Hosts table with user@address for that host (an IPv6 address without brackets).
     It then uses your own SSH access; it stores no credential. The default is off.
     To share your decisions in general form (no host, user, address or note) with people you trust, and read theirs, add the row: | share_decisions | pool |  See docs/POOL.md; "whitehat pool preview" shows what would be shared.
     To read the overview on your phone, add the row: | remote_view | tailnet |  "whitehat view" then serves it, without any button, on this computer's Tailscale address behind a private link. See docs/VIEW.md. The default is off.
     To also answer whitehat's questions there with a yes or a no, add the row: | remote_answers | questions |  It needs remote_view. An answer is kept with your decisions and changes nothing on any computer. With | remote_answers | fixes | (whitehat 0.3.60 or newer) the page also shows a Fix this under a finding whose built-in fix needs no approval at the computer: one on another host, or one that runs as you. A fix that needs administrator rights on this computer is never started there.
     With auto_actions safe, you may add more to what whitehat puts right by itself on the computer it runs on: | auto_actions_also | defender-signatures, windows-updates, program-updates, choco-updates, maker-updates, scoop-updates, npm-updates, linux-updates, smb1-off, guest-off |  Name only the ones you want; nothing else can be added. The tick boxes under Settings ("Updates", which first lists the updaters found on the computer and has "Manage all updates", and "What whitehat does alone") and the command "whitehat alone -env <folder>" write this row for you; "whitehat alone -env <folder> -allow updates" names every updater at once. windows-updates, program-updates (winget), choco-updates (Chocolatey), maker-updates (Tailscale, Docker Desktop and Google Chrome) and linux-updates (apt or dnf) install updates in the background from the hourly task, which whitehat cannot undo. scoop-updates and npm-updates (npm install -g, within each major version) live in your own folder, so whitehat runs them only as you, without administrator rights, from the task "whitehat updates as you"; see docs/HARDENING.md.
     To let an AI client (a chat program that speaks the Model Context Protocol) read this environment, add the row: | mcp | read |  "whitehat mcp" then answers its questions with read-only tools; it can change nothing. What it reads goes to wherever that client's model runs, so read docs/MCP.md first. The default is off.
     To get a short message when whitehat needs you urgently, add the row: | notifications | urgent |  and set an address with "whitehat notify -to". Or let whitehat do both: Settings on the page, or "whitehat notify -setup"; that writes this one row for you. A message holds fixed words and a count, nothing read from a host. See docs/NOTIFY.md. The default is off.
     To let whitehat move its own collector inside a cluster to each new version by itself, add the row: | cluster_collector | update |  A round then changes the image of that one CronJob with your kubectl access, and nothing else in the cluster. Every host must run a whitehat that knows this row (0.3.60 or newer) before you add it. See docs/HARDENING.md. The default is off.
     To let whitehat put its own published program files back when they differ from the release, add the row: | self_repair | alone |  Its hourly task with administrator rights then downloads that release's setup program, checks it against the list its owner signed, and runs it. From 0.3.62 it also registers again one of its own scheduled tasks that starts the wrong copy of whitehat, and from 0.3.67 lets one that Windows holds back on battery run there. Every host must run 0.3.61 or newer before you add it. The default is off.
     To let whitehat install its own newer releases by itself, add the row: | self_update | alone |  It installs only a release its owner signed, never an older one, tries it out, and puts the version before it back when it does not work. This is about whitehat's own program only, so it works whatever auto_actions says. With one computer, alone is the one to take: | self_update | follow | waits until another host of this charter has run that release for two hours without trouble. The setup program, Settings ("Updates") and "whitehat update -auto yes" write this row for you. Every host must run 0.3.65 or newer before you add it without auto_actions: safe (0.3.64 with it). See docs/HARDENING.md. The default is off.
     To let whitehat apply the built-in fix of a finding by itself and tell you afterwards, add the row: | finding_fixes | alone |  It needs auto_actions: safe. It applies what "Fix all" would apply at one press, to open findings of medium severity or worse, the most severe first: fixes that can be undone, and updates. A fix that removes something for good still waits for you. On another host it also needs remote_fixes: alone. A fix is tried at most three times, then the finding is yours. Every host must run 0.3.62 or newer before you add it. See docs/HARDENING.md. The default is off.
     To let whitehat set a finding aside the way you answered it before, add the row: | auto_answers | alike |  A finding you answered "I expect this" three times in a row, each confirmed at this computer, is then set aside when it shows something more, and the overview lists it. Never a critical finding, a warning sign, a finding about someone signing in or settling in, or one that got more severe. Every host must run 0.3.62 or newer before you add it. The default is off.
     To let a local model suggest a fix for a finding that has no built-in one, add the row: | model_fixes | approve |
     It may then point at one of the built-in fixes. It writes no command, and what it points at runs only after you have read exactly what was shown and approved it. The default is off.
     To let whitehat ask a model service on the internet with your own key, name it: | cloud_models | groq |  The names are groq, openrouter, openai, github and anthropic; several are separated by commas. What the model reads is drawn from your inventories (host names, programs, addresses, findings) and leaves your network. See "Models on the internet" in the README. The default is off. -->

| rule | value |
|------|-------|
| auto_actions | approve |
| read_secret_contents | never |
| min_osquery_version | 5.24.1 |
| max_snapshot_age_days | 7 |
| epss_threshold | 0.10 |
| msrc_months | 6 |
| log_retention_days | 30 |
