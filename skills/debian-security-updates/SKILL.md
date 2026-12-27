---
name: debian-security-updates
status: draft
applies_to: pending-updates and package-vulns findings on Debian, Ubuntu and Proxmox VE hosts
risk: medium
reversible: partly (packages can be downgraded only if the old version is still available)
requires_reboot: when a kernel, systemd or core library is updated
approved_by:
approved_on:
---

# Install pending security updates on a Debian, Ubuntu or Proxmox VE host

## When to use it

A report lists security updates waiting on the host, or advisories with a fixed
version newer than what is installed.

## Before you start

1. Make sure recent backups of the VMs and containers exist (Datacenter → Backup,
   or Proxmox Backup Server). On plain Debian or Ubuntu, back up whatever the host serves.
2. Read the package list in the finding. If it includes a kernel
   (`proxmox-kernel-*` or `linux-image-*`), plan a reboot (see the kernel-reboot skill).
3. On Proxmox VE, check that the package repositories are set up correctly
   (Node → Updates → Repositories). Use either the enterprise repository with a
   subscription or the no-subscription repository, not neither.

## Steps

On Proxmox VE you can use the web interface: Node → Updates → Refresh, then
Upgrade. From a root shell on the host:

```
apt update
apt full-upgrade
```

On Proxmox VE always use `full-upgrade` (or `dist-upgrade`), never `apt upgrade`:
a plain upgrade can leave the system with held-back packages it needs.
Read the list apt shows before you answer yes, and stop if it wants to remove
packages you did not expect (`proxmox-ve` in particular).

On Ubuntu, put `sudo` before each command. When the finding says that the fix
comes only with Ubuntu Pro, those two commands do not bring it. Ubuntu Pro is
free for personal use on up to five computers:

1. Sign in at https://ubuntu.com/pro and copy your token.
2. On the host, run `sudo pro attach <token>`.
3. Run `sudo apt update` and `sudo apt full-upgrade`.

`pro status` shows whether a host has it, and `sudo pro detach` takes it away
again.
## Check that it worked

1. Run the collector on the host again and re-run the assessment; the finding
   should be gone.
2. `apt list --upgradable` should show no security updates.
3. On Proxmox VE, `pveversion -v` shows the new versions.

## Undo

Downgrade a single package with `apt install <package>=<old version>` if the old
version is still in the repository. Kernel problems are handled by booting the
previous kernel (see the kernel-reboot skill).
