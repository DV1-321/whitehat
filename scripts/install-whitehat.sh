#!/bin/sh
# Installs the collector on a Linux host (the Proxmox host) without installing
# an osquery service or package: only the osqueryd binary is extracted into
# /opt/whitehat, owned by root, next to the whitehat binary.
#
# Copy this script and bin/whitehat-linux-amd64 to the host, then as root:
#   sh install-whitehat.sh ./whitehat-linux-amd64
set -eu
BIN="${1:?usage: install-whitehat.sh <path to whitehat-linux-amd64>}"
VER=5.24.1
TAR="osquery-${VER}_1.linux_x86_64.tar.gz"
# SHA-256 as downloaded from GitHub on 2026-11-30; cross-check at https://osquery.io/downloads
SUM=31435ee69c43449eba612d0f3df3f2bccfe59805ab9a14fadc550bdc34814f2e
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
curl -fsSL -o "$TMP/$TAR" "https://github.com/osquery/osquery/releases/download/${VER}/${TAR}"
echo "$SUM  $TMP/$TAR" | sha256sum -c -
tar -xzf "$TMP/$TAR" -C "$TMP" opt/osquery/bin/osqueryd
install -d -o root -g root -m 0755 /opt/whitehat
install -o root -g root -m 0755 "$TMP/opt/osquery/bin/osqueryd" /opt/whitehat/osqueryd
install -o root -g root -m 0755 "$BIN" /opt/whitehat/whitehat
/opt/whitehat/whitehat version
/opt/whitehat/osqueryd -S --version
echo "installed; no service was created. Collect with: cd /root && /opt/whitehat/whitehat collect -host <name-in-charter>   (it writes <name>-<time>.json; keep that name)"
