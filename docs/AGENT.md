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
5. Writes the overview again.

A round reaches no host. It does not collect, does not use SSH or adb, and
fixes nothing. `-dry-run` prints what it would do and does none of it.

## What it asks of you

After the work, the round lists what it needs from you, most urgent first.
The order is a fixed rule in the program, and the words are whitehat's own.
No model adds to the list or ranks it.

1. Signs that add up to a possible compromise.
2. A fix that did not hold: a later inventory shows the problem again.
3. Questions the briefing left open.
4. Hosts with no inventory, or one older than the charter allows.
5. Findings of medium severity or worse that have a built-in fix.
6. Fixes waiting for a later inventory to confirm them.
7. Drafted checks waiting for you to read.
8. Acting alone is allowed but has not run lately.
9. Findings not looked into because the round had no model.

The overview shows the same list under "The agent's list", and
`whitehat agent -env <folder> -show` prints the last round.

## Did the fixes hold?

Every fix whitehat makes is followed for 30 days. The overview says, for each:

- waiting: no inventory of the host has been collected and assessed since;
- held: a later inventory no longer shows the problem;
- did not hold: a later inventory still has a finding that names the fix.

A fix you undo is no longer followed.

## Run it every hour

```powershell
.\scripts\Schedule-Reports.ps1 -EnvDir <folder> -Agent -Model <name>
```

The task runs as you, without administrator rights. Leave out `-Model` and
the round neither briefs nor drafts. `-Remove` takes the task away with the
others.

## What it keeps

`agent/last-round.json` and `agent/rounds.jsonl` in the environment folder.
Rounds older than 30 days are dropped.

## Not checked

- A round has not been run from the scheduled task over days; it was run by
  hand, on a copy of a real environment.
- Whether a model's draft is a good check is for you to judge when you read
  it. whitehat only checks that it has the right shape.