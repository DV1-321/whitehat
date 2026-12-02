---
name: kernel-reboot
status: draft
applies_to: kernel-reboot findings (a newer kernel is installed than the one running)
risk: medium
reversible: yes (boot the previous kernel)
requires_reboot: yes
approved_by:
approved_on:
---

# Reboot into the newest installed kernel

## When to use it

The report says a newer kernel is installed than the one running. Kernel fixes
do nothing until the host boots the new kernel.

## Before you start

1. On Proxmox VE, shut down or migrate the VMs and containers, or let the host
   shut them down if they are set to start at boot.
2. Make sure you can reach the host's console (keyboard and screen, or IPMI)
   in case it does not come back on the network.

## Steps

```
reboot
```

## Check that it worked

`uname -r` shows the newest installed kernel, and the next assessment no longer
reports the finding.

## Undo

If the new kernel misbehaves on Proxmox VE, list the kernels and pin the old one:

```
proxmox-boot-tool kernel list
proxmox-boot-tool kernel pin <previous version>
reboot
```

Remove the pin later with `proxmox-boot-tool kernel unpin`, once a fixed kernel
is installed.
