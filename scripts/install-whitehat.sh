#!/bin/sh
# Installs whitehat and osquery on a Linux or macOS computer without asking
# anything and without letting anything start by itself: for a host that is
# only read, such as a server you collect from over SSH.
#
# Copy this script and the program to the host, then as root:
#   sh install-whitehat.sh ./whitehat-linux-amd64
# In an unpacked release the program is found by itself:
#   sudo sh scripts/install-whitehat.sh
#
# The work is done by "whitehat install", which checks the SHA-256 of osquery's
# download and puts both programs in /opt/whitehat, where only root can change
# them. Run "whitehat install" itself to be asked whether whitehat starts with
# the computer and keeps itself up to date.
set -eu
BIN="${1:-$(dirname "$0")/../whitehat}"
[ -f "$BIN" ] || { echo "usage: install-whitehat.sh <path to whitehat-linux-amd64>" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
chmod 0755 "$BIN"
case "$BIN" in */*) ;; *) BIN="./$BIN" ;; esac
"$BIN" install -quiet
echo "Collect with: cd /root && /opt/whitehat/whitehat collect -host <name-in-charter>   (it writes <name>-<time>.json; keep that name)"
