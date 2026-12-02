---
name: windows-cumulative-update
status: draft
applies_to: windows-updates findings (the host is missing a Microsoft security update)
risk: low
reversible: yes (most updates can be uninstalled from Update history)
requires_reboot: yes
approved_by:
approved_on:
---

# Install the missing Windows cumulative update

## When to use it

The report says the Windows build is older than the build that contains
Microsoft's latest security fixes.

## Before you start

1. If any drive uses BitLocker, confirm the recovery key is saved somewhere you
   can reach without this computer (Microsoft account, printout, or a password
   manager). Updates that touch boot components can ask for it.
2. Save open work.

## Steps

1. Settings → Windows Update → Check for updates.
2. Install everything listed as a security update or cumulative update.
3. Restart when asked.

For a computer you reach over SSH (a remote or headless one), sign in at its console or over
Remote Desktop to run Windows Update, or schedule a restart outside working hours.

## Check that it worked

In PowerShell:

```
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
  Select-Object DisplayVersion, CurrentBuild, UBR
```

The build and UBR should be at or above the fixed build in the finding. Then run
the collector and the assessment again.

## Undo

Settings → Windows Update → Update history → Uninstall updates.
