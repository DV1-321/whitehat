# Sharing decisions with people you trust

Several people can each run whitehat on their own network and learn from
each other's answers, without showing each other their networks. This is off
until your charter says `share_decisions | pool`.

## Join from the page

You need whitehat installed, git, and access to the group's private
repository. Open the page (`whitehat ui`) and press **Settings**.

1. Under Sharing, type a name for yourself and the repository's address, and
   press **Connect**. Nothing is shared by that.
2. Tick **Share my decisions** and press Save. The page shows the list of
   what others would read from you. Press **Yes, share this**.
3. Tell the others your code, shown on the same page, and enter theirs.

While the page runs it then shares once a day; **Share now** does it at once.
Unticking the box switches sharing off.

The second press in step 2 writes one row of your CHARTER.md:
`share_decisions`. Every other line stays as it was. The only other rule the
page can change is `notifications`, the switch for messages to your phone
(docs/NOTIFY.md). Each change is noted in
`charter-changes.log` next to the charter.

## Join in one command

The same from a terminal. On Windows:

```
scripts\Join-Pool.ps1 -EnvDir C:\envs\home -Name ann -RepoUrl <the group's repository>
```

It clones the repository, gives you a name and a key, and prints the list of
what others would read from you, and your **code**. If your CHARTER.md does
not yet say `| share_decisions | pool |`, it stops there and nothing has left
your computer. Read the list, add the row to the Rules table yourself, and run
the same command again: it then shares once and registers a daily task.

On Linux or macOS:

```
git clone <the group's repository> ~/whitehat-pool
whitehat pool join -env ~/envs/home -repo ~/whitehat-pool -name ann
scripts/pool-sync.sh ~/envs/home ~/whitehat-pool     # now, and daily from cron
```

Then tell the others your code, and enter theirs (see "Whom you believe").

Starting a group: create an empty private repository, give the others access,
and join it yourself. The first to join writes the two files it needs.

## What leaves your computer

One small signed file, your bundle. `whitehat pool preview -env <folder>`
prints exactly that file, and nothing else is ever written for others.

| In the bundle | Not in the bundle |
|---|---|
| The kind of each finding you answered (`kernel/secureboot`) | Host names, user names, addresses, personal folders |
| Its category, severity, and its title with names taken out | The finding's detail and evidence |
| Your answer: expected or unexpected | Your note, in your own words |
| The month you answered | The day and time |
| How often whitehat switched each protection back on by itself (counts) | Inventories, lookups, logs, reports |
| The whitehat version and operating system | Anything a model wrote |

whitehat takes out the names it knows: the charter's hosts, owner,
environment name and the names of what it protects, and the computer and
account names in your inventories, plus anything that looks like an address,
a mail address, an account identifier, a folder or a network share. A
decision whose kind would still carry one of those names is not shared at
all. A name whitehat does not know would stay in a title, so read the list
before you switch sharing on, and hold back what you do not want read:

```
whitehat pool hold -env C:\envs\home -kind events/service-path
```

`-release` shares that kind again. The commits the scripts make carry no name
or mail address of yours. The service that hosts the repository still knows
which account pushed.

## How it travels

Through a private git repository that the group has, cloned into a folder on
each member's computer. whitehat only reads and writes files in that folder.
git carries them, with your own git access: the scripts start git, and so do
the Settings page and `whitehat pool sync -git`, with a fixed list of
arguments. whitehat itself opens no connection for this and holds no
credentials. From the page, a repository address has to be `https://`,
`ssh://` or `user@host:path`.

Everyone who can read the repository can read every bundle in it. Keep the
repository private and its member list short.

## Whom you believe

Each member signs their bundle with their own key, and puts the public half
in the shared folder. That file proves nothing by itself: anyone who can write
to the repository could put a key there. So each member also has a **code**,
twenty characters that stand for their key (`whitehat pool status` prints
yours). You ask the person for their code, in a call or a message you know is
theirs, and enter it:

```
whitehat pool trust -env C:\envs\home -name bob -code 3f9a-22c1-77e0-b4d2-9a10
```

whitehat trusts the key in the shared folder only if it matches that code.
It never shows you another member's code, so the code cannot be copied from
the screen instead of asked for. (`-key <their whole key>` works too.)

Nothing in the shared folder can add a member: until you have entered a
member's code, their bundle is not opened. A bundle that was changed, that claims another
member's name, or that is older than the one you already have is refused.

## What other people's answers may do

Inform, and nothing else.

- On a question whitehat puts to you, and on each open finding of the
  overview, a line says how many of the people you share with expect this kind
  of finding and how many do not. It names nobody.
- A model that investigates a finding can ask for the same counts (the lookup
  `peer-decisions`), labelled as other people's networks.
- They answer no question for you, close no finding, change no score, and
  never add to what whitehat does by itself.

What arrives is read as untrusted even after the signature matched: only
well-formed kinds, the two answers, short titles and counts are kept.

## Step by step

`Join-Pool.ps1` runs these for you; they also work one at a time.

```
git clone <the group's private repository> C:\pool
whitehat pool join -env C:\envs\home -repo C:\pool -name ann
whitehat pool trust -env C:\envs\home -name bob -code <the code bob tells you>
scripts\Schedule-Pool.ps1 -EnvDir C:\envs\home -Repo C:\pool -RunOnce
scripts\Schedule-Pool.ps1 -EnvDir C:\envs\home -Repo C:\pool
```

`join` remembers the shared folder, so later commands need no `-repo`.
`whitehat pool preview` prints the exact file that would be written;
`whitehat pool status` shows your code, who you trust, what you have from
them, and who is in the shared folder that you have not trusted yet.

## Stopping

- Untick the box under Settings, or set the rule back to
  `share_decisions | off` by hand. Sync then refuses.
- `whitehat pool trust -env <folder> -name bob -forget` stops counting a
  member and removes what was kept of theirs.
- Your bundle stays in the repository and its history until someone removes
  it there. A decision you forget (`whitehat decisions -forget`) is gone from
  your next bundle, not from copies others already fetched.

## What can go wrong

- **A title gives something away.** The generalizing is a list of patterns
  and known names, not understanding. The preview is the check.
- **A member's key is stolen.** Whoever has it can sign answers as that
  member. They still only inform. Take the trust back with `-forget`.
- **Many wrong answers look like agreement.** Five people expecting something
  on their networks says little about yours. The page and the model are told
  so every time.
- **The group is small.** With two or three members, a count is close to
  knowing who answered what.

## For training a model

Bundles hold answers in general form, without the lookups a training example
needs, so they do not train a model by themselves. Your own examples come from
`whitehat decisions -export`, and `whitehat eval` scores a model on them; see
[TRAINING.md](TRAINING.md).
