# Sharing decisions with people you trust

Several people can each run whitehat on their own network and learn from
each other's answers, without showing each other their networks. This is off
until your charter says `share_decisions | pool`.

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

whitehat takes out the names it knows: the charter's hosts, owner and
environment name, and the computer and account names in your inventories,
plus anything that looks like an address, a mail address, an account
identifier or a personal folder. A name it does not know would stay in a
title. Read the preview before you switch sharing on.

## How it travels

Through a private git repository that the group has, cloned into a folder on
each member's computer. whitehat only reads and writes files in that folder.
git carries them, with your own git access. whitehat opens no connection for
this and holds no credentials.

Everyone who can read the repository can read every bundle in it. Keep the
repository private and its member list short.

## Whom you believe

Each member signs their bundle with their own key. A bundle counts on your
computer only if its signature matches a key **you** entered with
`whitehat pool trust`, having got it from that person directly. Nothing in
the shared folder can add a member: a folder under a name you have not
trusted is not opened. A bundle that was changed, that claims another
member's name, or that is older than the one you already have is refused.

## What other people's answers may do

Inform, and nothing else.

- On a question whitehat puts to you, a line says how many of the people you
  share with expect this kind of finding and how many do not. It names nobody.
- A model that investigates a finding can ask for the same counts (the lookup
  `peer-decisions`), labelled as other people's networks.
- They answer no question for you, close no finding, change no score, and
  never add to what whitehat does by itself.

What arrives is read as untrusted even after the signature matched: only
well-formed kinds, the two answers, short titles and counts are kept.

## Setting it up

Each member, once:

```
git clone <the group's private repository> D:\pool
whitehat pool init -env D:\envs\home -name ann
whitehat pool preview -env D:\envs\home
```

`init` prints a line with your name and key. Give it to the others yourself.
For each member whose answers you want, enter the line they gave you:

```
whitehat pool trust -env D:\envs\home -name bob -key <their key>
```

Then add the row `| share_decisions | pool |` to the Rules table of your
CHARTER.md and run it:

```
scripts\Schedule-Pool.ps1 -EnvDir D:\envs\home -Repo D:\pool -RunOnce
scripts\Schedule-Pool.ps1 -EnvDir D:\envs\home -Repo D:\pool
```

The first line shares and fetches once; the second registers a daily task
that does the same. `whitehat pool status` shows who you trust and what you
have from them.

## Stopping

- Set the rule back to `share_decisions | off`. Sync then refuses.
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
`whitehat decisions -export`, and `whitehat eval` scores a model on them.
