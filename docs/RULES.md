# Checks you add

whitehat's own checks are built in. This is for one more of your own: "tell
me when a host has a program with this in its name", for example.

A check only reads what a collected inventory already holds. It runs no
command, reaches no host and fixes nothing. It can only raise a finding.

## Where a check comes from

- You write one (below), or
- a local model drafts one: `whitehat rules -env <folder> -draft -key <finding> -model <name>`,
  or `-draft -about "<what to look for>" -host <name>`. The agent's round also
  drafts one from an answer "I do not expect this". The model is shown table
  and column names only, never the rows.

Either way it is a draft until you approve it. A draft checks nothing.

## Read it, then approve it

```
whitehat rules -env <folder> -list
whitehat rules -env <folder> -show <id>
whitehat rules -env <folder> -approve <id> -sha <hash>
whitehat rules -env <folder> -remove <id>
```

`-show` prints the check in plain words, how many rows of your newest
inventories it would match today, and a hash. `-approve` needs that hash, so
what you approve is what you read: a draft changed after you read it is
refused.

## Write one yourself

Save a file and add it with `whitehat rules -env <folder> -add <file>`. It
arrives as a draft, like a model's.

```json
{
  "id": "remote-control-tools",
  "title": "A remote-control program is installed",
  "why": "Remote-control programs are a common way in for support scams.",
  "todo": "If you did not install it, remove it and change your passwords.",
  "severity": "medium",
  "os": "windows",
  "table": "programs",
  "when": "any",
  "match": [
    { "column": "name", "op": "contains-any", "value": "anydesk|teamviewer" }
  ]
}
```

- `severity`: low, medium or high. A check of yours cannot be critical.
- `os`: windows, linux, macos, android or any.
- `table`, `column`: names as `whitehat collect -list` shows them.
- `when`: `any` raises the finding when a row matches; `none` raises it when
  no row does.
- `match`: 1 or more comparisons; a row must pass all of them. Comparisons:
  equals, not-equals, contains, contains-any (alternatives separated by `|`),
  not-contains, starts-with, ends-with, above, below.
- The texts and values may not hold a link, a command or markup.

A finding from your check has the key `custom/<host>/<id>` and says who wrote
the check and when you approved it.

## Where they are kept

`rules/<id>.json` in the environment folder; drafts in `rules/drafts/`. A file
put into `rules/` by hand is not used: only a check approved through
`whitehat rules -approve` runs.