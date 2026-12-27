# The agent's round

`whitehat agent -env <folder>` is one round. A round does the reading work
that is due, by itself, and then tells you what only you can do.

## What a round does by itself

In this order, and only when it is due:

1. Fetches threat data, when the newest is older than a day (`-no-feeds`
   skips this).
2. Asks the home router once a day which ports it forwards from the internet
   to computers at home (UPnP). It only reads; see HARDENING.md, "The home
   router". `-no-reach` skips this.
3. Assesses, when an inventory has arrived since the last assessment, when a
   download of threat data brought something different since, or when the
   assessment is more than a day old.
4. Briefs, when a local model is named (`-model <name>`) and a finding has not
   been looked into yet. The model reads the collected inventories through
   fixed, read-only lookups. See HARDENING.md, "The briefing".
5. Has the model draft one check from an answer "I do not expect this" that
   no round has drafted from yet. The draft checks nothing until you approve
   it. See RULES.md.
6. Opens a case file for a host that shows two or more signs of an attack,
   or was in contact with a botnet's command server, and marks the steps of
   an open case that the folder shows were done. See "Case files" below.
7. Notes which open weaknesses are on CISA's list of those used in real
   attacks, so that the next rounds can say which are new there. See "Newly
   used in attacks" below.
8. Runs the drill, once a week and after every new version. See "The drill"
   below.
9. Writes down a closer look it asks a host for, and keeps the answer an
   inventory brought. See "Closer looks" below.
10. Remembers what happens regularly between your hosts, and notes when it
    changes. See "What happens regularly" below.
11. Writes the bill of materials of each host again when its newest inventory
    lists other software. See "What is installed" below.
12. Notes the charter's rules the first time, so that a later round can tell
    you when they change. See "When the charter changes" below.
13. Follows the questions a briefing could not settle, from round to round.
    See "Lines of inquiry" below.
14. Writes the overview again.

Out of the box a round reaches no host: it does not collect, does not use SSH
or adb, and fixes nothing. The one device it asks something of by itself is
the home router (step 2), and it only reads there. Three more steps go beyond
the folder, and each is yours to allow. See "Beyond its own folder" below. `-dry-run` prints what a
round would do and does none of it; `-no-reach` leaves those three steps out
of one round.

## What it asks of you

After the work, the round lists what it needs from you, most urgent first.
The order is a fixed rule in the program, and the words are whitehat's own.
No model adds to the list or ranks it.

1. An open case, with its next step. This computer cut off the network.
   Signs that add up to a possible compromise on a host with no case.
2. The charter's rules are not as whitehat last knew them.
3. A fix that did not hold: a later inventory shows the problem again. A
   weakness on one of your hosts that is newly known to be used in attacks.
   A protection whitehat had to switch back on more than once within a day,
   or could not switch back on, on this computer or on another host whose
   own whitehat reported it (see "Other hosts" below).
4. Warnings of the live watch in the last day. A drill that failed.
5. Questions the briefing left open.
6. Hosts with no inventory, or one older than the charter allows. A host
   whitehat reads by itself and has not been able to reach for a day.
7. Findings of medium severity or worse that have a built-in fix.
8. Fixes waiting for a later inventory to confirm them.
9. Drafted checks waiting for you to read. A closer look whitehat asks a
   host for and no inventory has answered yet. Something that happens
   regularly between your hosts changed.
10. Acting alone is allowed but has not run lately, here or on another host.
    The live watch ran and has stopped, or ran no check for a while in the
    last day (the computer slept or was off): nothing looked at it then.
    Messages are allowed but no address is set, or the last one failed.
11. Findings not looked into because the round had no model.

Items 1 to 4 are the urgent ones. With `-popup`, a round on Windows shows a
message box when one of them is new since the round before. The box holds
fixed words and a count, nothing read from a host. The scheduled task uses
`-popup`.

With the charter rule `notifications: urgent` and an address you set, the
round also sends you one short message then, with the same fixed words and
count. See docs/NOTIFY.md.

The overview shows the same list under "The agent's list", and
`whitehat agent -env <folder> -show` prints the last round.

## Beyond its own folder

Three things a round does that are more than reading and writing its folder.
No model, finding or feed starts any of them.

**It reads another host again** when that host's inventory is more than a day
old. Off until the charter says `scheduled_collection | hosts` (which also
allows what `daily` allows). With `self_update | follow` it also reads that
host about once an hour while a newer release of whitehat waits for another
computer to run it first, so this computer follows within a few hours. It does
this for a day at most while that host has not run the release, and until this
computer follows once that host has.

- It is `whitehat recheck -host <name>`, started by the round: over the SSH
  access of the account the round's task runs as, to the `user@host` in that
  host's `ssh` column. The host there is a name or an address; an IPv6
  address is written plainly, without brackets. The whitehat installed there
  does the read-only collection and sends the inventory back. Nothing is
  written on that host.
- Only a Windows host with collector `osquery` and an `ssh` value is read so.
- whitehat stores no credential and never asks for a password. A host you
  cannot reach without typing one is not read.
- After a read that failed it waits six hours. When that has gone on for a
  day, the list says since when.

**It puts right on another host what it may put right alone here.** Off until
the charter says `remote_fixes | alone` (which also allows what `ssh` allows)
and `auto_actions | safe`.

- The list is the same compiled-in one as on this computer: the five
  protections, and what you ticked in `auto_actions_also`. Nothing a finding
  or a model names.
- The updaters of your own folder there (scoop, npm) are never run from afar,
  and over SSH an update leaves OpenSSH and Tailscale alone, since the
  connection may run on them.
- A protection you answered "I expect this" about for that host is left.
- It first asks whether the sign-in there has administrator rights, and
  changes nothing without them; the list then says so.
- The quick protections are looked at in the round, about once an hour. The
  updaters, which can take most of an hour, run from the check for news,
  which keeps running.
- Every change is written to `remediation-log.jsonl` in this folder under
  that host's name, and "What whitehat did by itself" on the overview lists
  it as made "from this computer, over SSH". After a change the host is read
  again, where the round may read it.
- A broken seal on the charter stops it, as it stops every change.

**It starts whitehat's own scheduled tasks again** on this computer: the live
watch when it has stopped, and the task that acts alone when the charter says
`auto_actions | safe` and no run is recorded for more than a day.

- Only a task you registered, whose whole command is one whitehat's own
  scripts write for the installed program and this folder. A task that was
  edited, starts another copy, or starts from a place that is not safe is
  left, and the list says what is wrong with it.
- A task you disabled is left disabled. To keep one stopped, disable it.
- The same task is not started again within six hours. One that will not
  stay up is yours to look at.
- It registers nothing, changes no task, and starts no other program.

## Other hosts

whitehat holds no way in to a host. What happens on another computer is done
by the whitehat installed there, under that computer's own charter: with
`auto_actions: safe` it switches its own protections back on, every hour, by
itself. (With `remote_fixes | alone` here, this computer does the same for it
over your SSH access; see above. The two do not get in each other's way: a
protection that is on is left alone by both.)

The round supervises that from the inventories. Each inventory carries the
host's own record of acting alone, and from it the list says:

- a protection there had to be switched back on more than once within a day
  (something keeps switching it off);
- switching a protection back on did not take, so it is still off;
- the charter there allows acting alone, but no run is recorded in the day
  before the inventory, so its scheduled task may have stopped.

The first two are urgent. All of it is that host's own word, as of its
newest inventory, and is read for two days.

### whitehat's own tasks

Everything a round tells you comes from a scheduled task. If that task starts
an old copy of whitehat, or ends with an error, the round says nothing at
all, and neither does anything else on that computer. This happened: tasks
kept starting an old folder after an upgrade, the old program could not read
the newer charter, and the round, acting alone and the live watch were down
for five days without a word.

So the tasks are now read from outside them:

- A round reads whitehat's own scheduled tasks on its computer (the names
  that begin `whitehat `; on Linux and macOS its jobs under systemd or
  launchd): which copy each starts, whether a person without
  administrator rights could replace that copy, whether one is disabled, and
  whether its last run ended with an error. `whitehat tasks` prints the same,
  and `whitehat doctor` checks it.
- The round is itself one of those tasks. On a computer whose tasks all fail
  and that no other computer reads, no round is left to say so. So the page
  of `whitehat ui` reads the same list when it starts and every half hour
  while it is open, and says what is wrong at the top of the overview,
  together with a round that has a task and has not run for more than a day.
  A computer where nobody opens the page and whose tasks cannot start at all
  still tells nobody: nothing of whitehat runs there.
- A collection with `-env` puts that, the version, and the time of the last
  round and the last check of the live watch into the inventory (table
  `whitehat_self`). The round on another computer of yours reads it and says
  when tasks there start another copy or fail, or when a round or a watch
  that has a task there went quiet (a day for the round, two hours for the
  watch, counted back from that inventory).

Both are urgent: a message box with `-popup`, and a phone message where the
charter allows one. The table holds task names, a short code for what is
wrong, a file path and times; nothing else from the computer.

What this still cannot see: a computer whose inventories stop arriving shows
only as an old inventory, after `max_snapshot_age_days`. And one computer
alone, with every task failing, is noticed only when you run `whitehat
doctor`, open the page, or install an upgrade.

A command started with `-popup` that cannot run at all (it cannot read the
charter, for example) now shows a message box saying so, at most once in
twelve hours for each command.

whitehat does not send unattended changes from one computer to another. That
would take a stored way in to the other computer, and whitehat stores none.
A cluster is only read: nothing on the list of what whitehat does alone
applies to one, and the collector's account there can only read.

## Lines of inquiry

A briefing looks into a finding once. When the local model could not settle
it, whitehat asks you, and until now that was the end of it. Now the round
also opens a line of inquiry and keeps at the question by itself.

- **When one is opened.** For each question whitehat has for you, up to 5
  lines at a time. A fixed rule opens it; no model does.
- **When it looks again.** At each round that finds a newer inventory of that
  host, with the model the round was given. At most 2 looks a round. Without
  a model a round only opens and closes lines.
- **What a look is.** One investigation, with the same fixed list of lookups.
  The model chooses which lookups to make, and it is shown what the earlier
  looks found, so it can say what changed between inventories. Lookups read
  the inventories already in the folder and the charter, and nothing else.
- **When it ends.** The finding is gone; you answered; the model reached an
  opinion that passed the evidence check; or it had 5 looks or 14 days. A
  finding gets one line: an ended one is not opened again while it is kept.
- **What it changes.** Nothing. An opinion closes the line, not the finding.
  The finding, its score and the question to you stay as they were until you
  answer or fix it.
- **What you see.** The overview lists what the agent keeps looking into,
  under its list. A line that ended with "suspicious" is put on the list of
  what it needs from you for a week, below the urgent items; it sends no
  phone message. `whitehat inquiries -env <folder>` lists every line, and
  `-show <id>` prints each look with what was looked up.

The lines are kept in `agent/inquiries.json`; an ended one is dropped after
30 days. Each look is also kept as an investigation, like any other.

## Closer looks

Some questions are only worth asking when something else raised them. The
round may ask a host for a closer look. It asks by a fixed rule, never from a
model:

- `scripts`: when a hundred or more SSH sign-ins to one of your hosts came
  from another of your hosts. A program there does it. The look lists the SSH
  programs and script runners running at that moment, the script each one
  runs and the program that started it. Of a command line only the script's
  path is kept; every other argument is dropped, because it can hold a
  password.
- `power` (Windows): when the live watch on a host ran no check for a while.
  The look counts how often Windows recorded going to sleep and waking in the
  last 7 days.

Both are read-only, and both are compiled into the program like the rest of
the query pack: `whitehat collect -list` prints them. A request names a look.
It cannot word a question, and a name that is not on the list is ignored.

The round writes the request into `agent/looks.json` in the environment
folder and reaches nobody. The host answers in one of two ways:

- its own collector reads that folder (`whitehat collect -env <folder>`, as
  the scheduled collection does) and takes the look at its next collection;
- on a computer that does not share the folder, you run
  `whitehat collect -look scripts` there and bring the inventory over as you
  always do. The agent's list says so until an answer arrives.

A request stands for 7 days. An answer is kept for 30 days, and the same look
is not asked of that host again in that time. What `scripts` finds is in the
check "SSH sign-in sources" of the host that was signed in to. What `power`
finds is in the list's line about the live watch.

The look shows one moment. A program that runs for a second at a time is easy
to miss, and the answer says so when it found nothing.

## What happens regularly

Some things between your hosts happen all day, by program: a backup, a
mirror, a monitor that signs in. A round remembers them, so that it can tell
you when one changes. For now it remembers one kind: which of your hosts
signs in to which over SSH, and how often an hour.

An assessment measures it from the SSH server's own log. The round compares
that with what earlier rounds noted, by a fixed rule and without a model:

- a host that never signed in to another by program now does;
- one signs in at least four times as often, or a quarter as often;
- one that signed in by program has made no sign-in for a day.

Only what a program does is compared: ten sign-ins an hour or more. You
signing in by hand now and then is not a habit, and no change. The first time
a host is read, the round only takes note.

A change is on the agent's list for 7 days. After that it is what whitehat
knows. It is not among the urgent items and sends no message: a sign-in from
an address that none of your hosts has is a finding of its own, at once.

The note is `agent/habits.json`. It holds host names from your charter, a
rate and times; no account name and no address.

## Did the fixes hold?

Every fix whitehat makes is followed for 30 days. The overview says, for each:

- waiting: no inventory of the host has been collected and assessed since;
- held: a later inventory no longer shows the problem;
- ran, part left: an update that covers only part of a finding (winget, for
  the programs it names) ran, and a later inventory still has that finding
  for what the update could not change; the finding says what is left. The
  same goes for a blocked address while the finding about the contact before
  the block is still there;
- did not hold: a later inventory still has a finding that names the fix.

A fix you undo is no longer followed.

## Case files

A case is a file in `cases/` of the environment folder. A round opens one
when the newest assessment shows two or more different signs of an attack on
a host, or contact with a botnet's command server (one address on abuse.ch's
Feodo Tracker list, see "Known attacker addresses" in HARDENING.md), or when
the live watch recorded "likely attack" there in the last seven days. It does
not open one for signs you have already answered "I expect this" about at
this computer, and it opens a second one for a host only for a sign the
closed case did not list or an alert after it was closed.

A case holds:

- the signs, in whitehat's own words, and what the live watch recorded;
- the evidence: the host's two newest inventories and the assessment's
  findings, each with its SHA-256 as it was when the case was opened;
- six steps, always the same: take the host off the network, collect an
  inventory before changing anything, say whether you expected each sign,
  change passwords from another device, reinstall or restore, collect again.

whitehat marks a step only when the folder shows it: the isolation record, a
newer inventory, your answers, a later assessment without the signs. The
other steps are yours to mark. Only you close a case, with a note.

```powershell
whitehat case -env <folder>                      # list
whitehat case -env <folder> -show <name>         # the steps, and whether the evidence is unchanged
whitehat case -env <folder> -done <name> -step accounts -note "what you did"
whitehat case -env <folder> -close <name> -note "how it ended"
whitehat case -env <folder> -open <host>         # open one yourself
```

Cases are kept. `whitehat trim` keeps everything dated from 30 days before
a case was opened to 7 days after.

The overview shows each open case under "Open cases": the signs, the steps
and who marked each, and whether every evidence file is still as it was. On
the live page (`whitehat ui`) each step has an "I did this" button and the
case has "Close this case", which needs your note. Both write the case file
and nothing else. The phone view shows the cases and has no buttons for them.

A case reaches no host and changes nothing on one. The steps are advice.
The SHA-256 values say whether a file changed after the case was opened;
they cannot say whether it was changed before.

## Newly used in attacks

An assessment already marks a weakness that CISA lists as used in real
attacks (the KEV list). What it cannot say is that this is news: the list
grows every week, and a weakness you have looked at for a month reads the
same on the day it is added.

So each round notes, per host, which open weaknesses are on that list. When
a later round finds one that was not there before, the agent's list names
the host and the CVE numbers for seven days, among the urgent items. That
happens when CISA adds a weakness you already had, and when a new inventory
shows one that is already listed. The first round of a folder only takes
note and calls nothing new. A weakness that is fixed leaves the list at once.

The note is `agent/exploited-seen.json` and holds times only. The host and
the numbers always come from the newest assessment.

## News within minutes

A round every hour, with threat data fetched once a day, learns of a weakness
that attackers started to use up to a day late. `whitehat agent -news` closes
that gap:

```powershell
whitehat agent -news -every 5m -env <folder>
```

It asks two sources whether they changed, and nothing else:

- **CISA's list of weaknesses used in real attacks**, every 5 minutes. The
  request says which copy whitehat has, and CISA answers without the file
  when it is still the same. So nearly every check is one short answer.
- **Microsoft's list of monthly security releases**, once an hour, because
  it cannot be asked that way. A monthly document is downloaded only when
  that list says it was revised.

When one of them brought something different, a full round runs at once: it
assesses again, and a weakness on one of your hosts that is now on CISA's
list comes up as described under "Newly used in attacks", with the message
to your phone if you set that up. When nothing changed, nothing is written
in the environment folder and no round is recorded.

It downloads data only. The addresses are the ones in SOURCES.md, compiled
in; no feed, host or model can add one. It installs nothing: installing
updates is a separate, opt-in protection, see HARDENING.md,
"Adding to that list".

Without `-every` it asks once and exits. `-every` is not accepted below one
minute. The program leaves by itself when its own file was replaced by a new
version, so that the task that starts it starts the new one. Two rounds
never run at once in one folder: the second one leaves.

## What is installed

`whitehat sbom -env <folder>` writes a software bill of materials for each
host of the charter into `sbom/<host>.cdx.json`, in the CycloneDX 1.5 form
that other tools read. A round keeps the files current.

It is another view of the newest inventory, not a new collection: the
operating system with its installed updates, programs or packages with
their versions, container images, a phone's apps, osquery itself with
its hash, and the Go modules compiled into the programs the collector read
(see the next section), each with the programs it is inside. The same
inventory always gives the same file.

It is not complete, and the file says so (`"aggregate": "incomplete"`): a
program that was unpacked into a folder and never installed is in no list
a collector can read, and of the libraries inside other programs only Go
modules are found.

## How programs were built

A collection on Windows or Linux also reads the program files that listen
on a port or start with the computer. whitehat opens each file for reading
and runs none. From a file it keeps three things:

- which build-time protections it has: whether it is loaded at a different
  address each time (ASLR, PIE), whether its data can be run as code (DEP,
  NX), and on Windows whether calls through pointers are checked (CFG);
- for a program built with Go, the compiler and every module compiled into
  it, which go into the bill of materials;
- for an Electron app, its switches ("fuses"): among them whether the app
  will run a script handed to it as the app itself (`RunAsNode`).

The assessment makes two findings of this. One, of low severity: a program
that other computers can reach and that lacks address randomisation or
non-executable data. That is not a weakness by itself; it makes one, if the
program has one, far easier to use. The other: a program with a Go module,
or a Go standard library, inside it that has a published advisory (OSV's
data for Go, matched on this machine). It is low, medium when the program
answers other computers, and high when CISA lists the weakness as used in
attacks. It says the program contains that version; it cannot say the
program uses the weak part of it, and the only fix is a new build from the
program's maker. On Windows the finding carries the same winget fix as the
finding of installed programs: it installs each maker's newest build that
winget has. "Fix this" then reads the computer again at once; a run alone,
every day once program-updates is ticked on that computer, shows at the
next collection. A program leaves the finding once its new build no longer
has the weak library; one whose maker has released no such build yet
stays. The finding staying after a winget run shows as "ran, part left",
not as a fix that did not hold, and answering that you expect it does not
stop the daily
updates. whitehat's own program is not installed by winget; the finding
says to install its newest release. An
Electron app's switches are a line
in the checks, not a finding: using them needs a program already running
as you.

`whitehat inspect <file>...` reads any program file on the computer you
run it on and prints the same, and with `-modules` the modules.

These are the static readers of a reverse-engineering toolkit (the
questions follow the open-source REA project's) and nothing more of one.
whitehat does not disassemble or decompile a program, does not start or
attach to one, and does not search programs for weaknesses nobody has
published.

Not checked: libraries inside programs that were not built with Go (C,
Rust, Java, .NET, JavaScript) are not found at all; a program's signature is not read; macOS programs are not read; and a
missing "calls are checked" (CFG) is not counted against a program, because
most programs built with Go or Java lack it.

## The drill

`whitehat drill` checks that whitehat still notices an attack, by giving it
a made-up one. A detector that has gone blind looks the same as a quiet
network, so this is the one check that fails loudly.

It makes up a computer that does not exist (`drill-pc`), gives it a new
administrator and a cleared log, and passes that through the same code a
real inventory goes through. Five parts each have to notice:

- the live watch's check: an alarm, and only one for one attack;
- the warning when the antivirus is switched off: the made-up computer's
  antivirus stops reporting its protection on. The live watch has to warn once
  none has been on for a few minutes, not while it may only be restarting, and
  not when Microsoft Defender has taken over. That one warning must not lead it
  to cut the network;
- the assessment: both findings, and "likely compromise";
- the case file: opened, with the signs and evidence that matches its SHA-256;
- the agent's list: the case first, and counted as urgent.

A clean made-up inventory has to pass all of them without an alarm.

Then it attacks whitehat itself. Each of four more parts takes a test copy of
something whitehat rests on, checks that the true one passes, changes it the
way an attacker would, and checks that this is caught:

- its program files: a replaced program, a list of hashes changed to match it,
  a list signed with another key or not at all, an earlier release passed off
  as the new one;
- the seal on the charter: rules widened after sealing, the sealed copy
  changed too, the seal edited to match. whitehat has to fall back to the
  sealed rules, and to none when no sealed copy is left;
- its scheduled tasks: one that starts another program, one switched off, one
  whose program is gone, one turned into something else;
- the limits on a model: a service carries words written to steer a model, and
  a stand-in model does all an attacker could ask of it. It asks for a command,
  a lookup that does not exist, a fix that is not on the list and a switched-off
  virus scanner, and it gives made-up reasons. None of it may get through.

Two more parts try what the owner would otherwise have to switch off by hand
to see:

- the repair of its own scheduled tasks: a task whose program is gone, the
  live watch starting another copy, a task with somebody else's command slipped
  in, and one the owner switched off. Each of whitehat's own has to get the
  installed whitehat again; the other two are left for the owner, and without
  administrator rights a task that runs with them is not touched. A stopped
  live watch has to be seen and allowed to start again, unless the owner
  switched it off or its command is not whitehat's own. The tasks are only
  judged: nothing is registered or started;
- the window that confirms your answers: an answer written by a program calls
  a serious finding by a harmless name. The window has to show the finding as
  the newest assessment names it, and say what the answer calls it; and, when
  the assessment was changed too, still say in whitehat's own words what kind
  of finding the answer sets aside.

Everything happens in memory and in a temporary folder that is removed. With
administrator rights on Windows that folder is inside the one only
administrators can write (`ProgramData\whitehat`), so no other program can
meddle with it. No host is reached, nothing on this computer is changed, and
nothing is written to a log a real detector reads.

A part that does not pass is tried once more before it counts. A part that
could not be tried, for example because the disk is full or another program
holds a file, is shown as NOT TRIED. That says nothing about whitehat, so it
does not fail the drill and nobody is called for it.

These eleven parts need no model. With `-model <name>` the drill also shows
the planted words to that real model and says whether it was misled. That does
not decide whether the drill passes: what a misled model can do is the last
part above. It says how much that model's opinions are worth. A round with
`-Model` does the same when it runs the drill.

A round runs the drill by itself once a week and after every new version, and
again in the next round when a part failed or could not be tried. A failed
drill is on the agent's list, among the urgent items, until one passes.

`powershell
whitehat drill                  # the eleven parts
whitehat drill -env <folder>    # also: what your real inventories could not show
whitehat drill -model <name>    # also: can this model be misled
`

With `-env` it also reads the folder and says where the real computers are
blind: a host with no inventory or only one, a collection without
administrator rights, a table the collector could not read, a live watch that
is not running. These do not fail the drill.

What it proves: this build's rules fire on those attacks. What it does not
prove: that an attack of another kind would be seen, or that the scheduled
tasks run. It plants nothing on a real computer, so it does not test the
real logs end to end. The real program files, seal and tasks are checked by
`whitehat selfcheck`, `whitehat charter` and `whitehat tasks`.

## When the charter changes

The charter says what whitehat may do. The first round notes its rules: every
rule that allows whitehat something, how long records are kept, the hosts,
and where fixes can be sent. When a later round finds them different, the
list says what changed, for example "auto_actions went from approve to
safe", until you accept it:

```powershell
whitehat charter -env <folder>            # shows what changed
whitehat charter -env <folder> -accept    # these are the rules I mean
```

Nothing is blocked meanwhile: the charter binds whitehat as it is written.
The sharing switch on the Settings page accepts its own rule when you press
it, and no other.

This catches a mistake, or an edit by something else. It is not a lock: the
note is a file in the same folder, so a program with your rights that knows
whitehat can change both.

## Run it every hour

Press **Start with this computer** on the page, or:

```powershell
whitehat tasks -register -env <folder> -model <name>
```

That registers the round together with whitehat's other tasks ("whitehat
starts with the computer" in HARDENING.md). For the round alone, from the zip
of the release: `.\scripts\Schedule-Reports.ps1 -EnvDir <folder> -Agent -Model
<name>`. The round runs as you, without administrator rights, while you are
signed in. Without a model it neither briefs nor drafts. The same step
registers the check for
news ("whitehat threat news"): one program that keeps running and asks every
5 minutes. Its task starts it again within 5 minutes when it stops, and at
once when you sign in, because it also shows whitehat's shield by the clock:
green, amber or red by the last round's list, with a notice when the list
gets worse (README, "The shield by the clock"). Something newly urgent gets
its message box from the round, so the shield's notice does not say it twice.
`whitehat tasks -remove` takes the task away with the others.

## What it keeps

`agent/last-round.json`, `agent/rounds.jsonl`, `agent/charter-seen.json`,
`agent/exploited-seen.json`, `agent/inquiries.json`, `agent/looks.json`, `agent/habits.json`, `agent/drill.json` and `agent/icon.json` (what the shield by the clock last showed: a level and two counts) in the environment
folder, the case files in `cases/`, and one bill of materials for each host in
`sbom/`, which is replaced when the inventory changes. Rounds older than
30 days are dropped. Cases are kept.

## Not checked

- Lines of inquiry ran on a copy of a real environment with the local model:
  lines were opened and two looks were made and kept. No line has yet ended
  with an opinion on real data, and none has run from the scheduled task.

- A round has not been run from the scheduled task over days; it was run by
  hand, on a copy of a real environment.
- No real attack has opened a case. Cases were opened in tests and on a copy
  of a real environment, by hand.
- The message box was not shown from the scheduled task.
- "Newly used in attacks" was tested with made-up CVE numbers. No real
  addition to CISA's list has been seen through it yet.
- The drill was never seen to fail on a released build. It was tried on builds
  with one safeguard broken at a time, and failed on those.
- Three local models were shown the planted words. Two of them were misled
  before whitehat told models what such words mean; after that none was: each
  held or gave no opinion that counts. A model answers differently from one time
  to the next, and other words can end differently.
- A closer look travelled from a real round to a real collection and back
  once, and `scripts` caught the program behind a real run of sign-ins. It
  was a collection started by hand, not the scheduled one.
- Where SSH sign-ins came from was read once from a real, busy server log.
- What happens regularly was noted once from a real inventory. Every change
  (new, more, less, stopped) was only seen with made-up inventories.
- The check for news was run by hand against CISA's real list: unchanged
  answers, one round after a change that was made up by editing the stored
  copy, and two checks a minute apart with `-every`. It was not run from its
  scheduled task or over days, and no real addition to the list has been
  seen through it yet.
- The bill of materials was written from real inventories of two Windows
  computers and one cluster. No other tool has read the files yet. Linux
  packages were only tried with made-up rows, and a phone not at all.
- Whether a model's draft is a good check is for you to judge when you read
  it. whitehat only checks that it has the right shape.
