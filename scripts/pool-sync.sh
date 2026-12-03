#!/bin/sh
# Shares your decisions, in general form, with the people you trust, and
# fetches theirs, through a private git repository the group has. For Linux
# and macOS; on Windows use scripts/Join-Pool.ps1.
#
# git moves the files with your own git access. whitehat opens no connection
# for this, and shares only while CHARTER.md says "share_decisions | pool".
# See what would leave:  whitehat pool preview -env <folder>
#
# First time:  git clone <the group's repository> ~/whitehat-pool
#              whitehat pool join -env <folder> -repo ~/whitehat-pool -name <your name>
# Then, and once a day from cron:
#   scripts/pool-sync.sh <environment folder> <clone of the group's repository>
#   45 7 * * *  /path/to/scripts/pool-sync.sh /path/to/env /path/to/whitehat-pool
set -eu
env_dir=${1:?usage: pool-sync.sh <environment folder> <clone of the group repository>}
repo=${2:?usage: pool-sync.sh <environment folder> <clone of the group repository>}
whitehat=${WHITEHAT:-whitehat}
[ -f "$env_dir/CHARTER.md" ] || { echo "no CHARTER.md in $env_dir" >&2; exit 1; }
[ -d "$repo/.git" ] || { echo "$repo is not a clone of the group's repository" >&2; exit 1; }

# A repository nobody has written to yet has nothing to pull.
if [ -n "$(git -C "$repo" ls-remote --heads origin)" ]; then
  git -C "$repo" pull --quiet --rebase
fi
"$whitehat" pool sync -env "$env_dir" -repo "$repo"
git -C "$repo" add -- members .gitattributes README.md
if git -C "$repo" diff --cached --quiet; then
  echo "nothing new to send."
else
  # The commit carries no name or mail address of yours.
  git -C "$repo" -c user.name=whitehat -c user.email=whitehat@pool.invalid commit --quiet -m "whitehat pool sync"
  git -C "$repo" push --quiet -u origin HEAD
  echo "sent."
fi
