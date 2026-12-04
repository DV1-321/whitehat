# The agent's round

`whitehat agent -env <folder>` is one round. A round does the reading work
that is due, by itself, and then tells you what only you can do.

## What a round does by itself

In this order, and only when it is due:

1. Fetches threat data, when the newest is older than a day (`-no-feeds`
   skips this).
2. Assesses, when an inventory has arrived since the last assessment or the
   threat data is newer than it.
3. Briefs, when a local model is named (`-model <name>`) and a finding has not
   been looked into yet. The model reads the collected inventories through
   fixed, read-only lookups. See HARDENING.md, "The briefing".
4. Has the model draft one check from an answer "I do not expect this" that
   no round has drafted from yet. The draft checks nothing until you approve
   it. See RULES.md.
5. Opens a case file for a host that shows two or more signs of an attack,
   and marks the steps of an open case that the folder shows were done. See
   "Case files" below.
6. Notes the charter's rules the first time, so that a later round can tell
   you when they change. See "When the charter changes" below.
7. Writes the overview again.

A round reaches no host. It does not collect, does not use SSH or adb, and
fixes nothing. `-dry-run` prints what it would do and does none of it.

## What it asks of you

After the work, the round lists what it needs from you, most urgent first.
The order is a fixed rule in the program, and the words are whitehat's own.
No model adds to the list or ranks it.

1. An open case, with its next step. This computer cut off the network.
   Signs that add up to a possible compromise on a host with no case.
2. The charter's rules are not as whitehat last knew them.
3. A fix that did not hold: a later inventory shows the problem again.
4. Warnings of the live watch in the last day.
5. Questions the briefing left open.
6. Hosts with no inventory, or one older than the charter allows.
7. Findings of medium severity or worse that have a built-in fix.
8. Fixes waiting for a later inventory to confirm them.
9. Drafted checks waiting for you to read.
10. Acting alone is allowed but has not run lately. The live watch ran and
    has stopped.
11. Findings not looked into because the round had no model.

Items 1 to 4 are the urgent ones. With `-popup`, a round on Windows shows a
message box when one of them is new since the round before. The box holds
fixed words and a count, nothing read from a host. The scheduled task uses
`-popup`.

The overview shows the same list under "The agent's list", and
`whitehat agent -env <folder> -show` prints the last round.

## Did the fixes hold?

Every fix whitehat makes is followed for 30 days. The overview says, for each:

- waiting: no inventory of the host has been collected and assessed since;
- held: a later inventory no longer shows the problem;
- did not hold: a later inventory still has a finding that names the fix.

A fix you undo is no longer followed.

## Case files

A case is a file in `cases/` of the environment folder. A round opens one
when the newest assessment shows two or more different signs of an attack on
a host, or when the live watch recorded "likely attack" there in the last
seven days. It does not open one for signs you have already answered "I
expect this" about at this computer, and it opens a second one for a host
only for a sign the closed case did not list or an alert after it was closed.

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

A case reaches no host and changes nothing on one. The steps are advice.
The SHA-256 values say whether a file changed after the case was opened;
they cannot say whether it was changed before.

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

```powershell
.\scripts\Schedule-Reports.ps1 -EnvDir <folder> -Agent -Model <name>
```

The task runs as you, without administrator rights. Leave out `-Model` and
the round neither briefs nor drafts. `-Remove` takes the task away with the
others.

## What it keeps

`agent/last-round.json`, `agent/rounds.jsonl` and `agent/charter-seen.json`
in the environment folder, and the case files in `cases/`. Rounds older than
30 days are dropped. Cases are kept.

## Not checked

- A round has not been run from the scheduled task over days; it was run by
  hand, on a copy of a real environment.
- No real attack has opened a case. Cases were opened in tests and on a copy
  of a real environment, by hand.
- The message box was not shown from the scheduled task.
- Whether a model's draft is a good check is for you to judge when you read
  it. whitehat only checks that it has the right shape.