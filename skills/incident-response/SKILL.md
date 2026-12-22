---
name: incident-response
status: draft
applies_to: change findings (new administrator, account, SSH key or listening port you did not create) and listeners run from a temporary folder
risk: medium (containment interrupts the host's services)
reversible: yes, except wiping and reinstalling
requires_reboot: no
approved_by:
approved_on:
---

# Respond to a suspected break-in

This is the standard incident-response sequence, cut down for a home
environment. It follows NIST SP 800-61 Revision 3 (detect, respond, recover,
then improve) and the six SANS steps (prepare, identify, contain, eradicate,
recover, lessons learned). Sources are at the end.

It is defence only. Do not try to break into, scan or disrupt whoever you
think is responsible: it is illegal in most places, and attackers usually work
through other victims' machines.

## When to use it

A report shows something on a host that you did not do and cannot explain: a
new administrator or account, a new SSH key, a new listening port, or a
program listening from a temporary folder.

Most such findings turn out to be something you or an installer did. Step 1 is
there to find that out before you disrupt anything.

## Before you start

1. Work from a different computer than the suspect one, and do not type
   passwords on the suspect host.
2. Open a text file for notes. Write down the time and what you do at each
   step; you will not remember it afterwards.
3. Do not reboot or shut down the suspect host yet. Memory and running
   processes are evidence, and some malware removes its traces at shutdown.

## Steps

### 1. Identify: is it real?

Rule out the ordinary explanations first.

- Did you install or update something around the time between the two
  snapshots? Installers create accounts, services and listeners.
- Run `whitehat changes -env <environment> -host <host>` and read everything
  that changed in the same interval, not only the finding.
- Look at the program behind the finding. Windows: Task Manager, Details tab,
  right-click the process, Open file location, then Properties, Digital
  Signatures. Linux: `ps -fp <pid>` and `ls -l /proc/<pid>/exe`.
- Check recent sign-ins. Windows: Event Viewer, Windows Logs, Security,
  event 4624 (sign-in), 4720 (account created), 4732 (added to a local
  group). Linux: `last -a` and `journalctl -u ssh --since "-7 days"`.

If you can explain it, stop here. Add expected ports to the charter; the
finding clears with the next snapshot.

### 2. Contain: stop it spreading

If you cannot explain it, treat the host as compromised.

- Disconnect it from the network: unplug the cable or turn Wi-Fi off. For a
  virtual machine, disconnect its network device in the hypervisor. Leave it
  powered on.
- From a clean computer, change the passwords of accounts that were used on
  that host, starting with email and anything that can reset other passwords.
- Remove that host's keys from other machines: delete its public key from
  every `authorized_keys` file, and expire its node key in the Tailscale
  admin console.
- Collect fresh snapshots of the other hosts and run `whitehat assess`, to
  see whether the same change appears elsewhere.

### 3. Preserve evidence

Only if you want to understand what happened or may report it.

- Copy the newest snapshot, the previous one and the report somewhere off the
  host. They are already hashed in the report's Evidence table.
- Save the logs before they rotate, onto a USB drive or another disk that
  you then take away: a copy left on the suspect computer can be changed or
  deleted by whoever is on it. With the drive at `E:`, in a PowerShell
  window opened as administrator:
  `wevtutil epl Security E:\ir-security.evtx` and the same for `System`.
  Linux, with the drive mounted at `/mnt/usb`:
  `journalctl --since "-14 days" > /mnt/usb/ir-journal.txt`.
  If you have no drive at hand, save them on the computer for now and copy
  them off it as soon as you can.
- For a virtual machine, take a snapshot including memory before changing
  anything.

### 4. Eradicate

- If you are sure the change is small and you know how it got there (for
  example a key added through a password you have since changed): remove the
  account, key or program, and check scheduled tasks, services, startup
  folders, cron and systemd units for anything that would put it back.
- If you are not sure, wipe and reinstall. Once an attacker has had
  administrator rights, nothing on the host can be trusted to tell you it is
  clean. This is the normal recommendation, not a last resort.

### 5. Recover

- Reinstall from the vendor's installation media, not from a backup image
  taken after the first sign of trouble.
- Install every update before reconnecting to the network.
- Restore data only, from a backup older than the incident. Do not restore
  programs or scripts.
- Use new passwords and new SSH keys; do not copy the old ones back.

### 6. Lessons learned

Within a week, while you remember: how did they get in, what would have shown
it sooner, and what would have stopped it? Turn the answers into changes: a
port closed, a charter entry, an update schedule.

## Check that it worked

- A fresh `whitehat collect` and `whitehat assess` no longer show the finding,
  and the Changes section shows only what you did in steps 4 and 5.
- `whitehat scan` from another host shows only ports the charter lists.
- Collect again after a few days. An account, key or listener that comes back
  means something is still on the host: go back to step 2 and reinstall.

## Undo

Containment is undone by reconnecting the network. Removed accounts and keys
can be created again. Wiping a host cannot be undone, which is why step 3
comes before step 4.

## Sources

- NIST SP 800-61 Revision 3, Incident Response Recommendations and
  Considerations for Cybersecurity Risk Management (2025):
  https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CISA, Cybersecurity Incident and Vulnerability Response Playbooks (2021):
  https://www.cisa.gov/resources-tools/resources/federal-government-cybersecurity-incident-and-vulnerability-response-playbooks
- SANS Institute, Incident Handler's Handbook (the six steps):
  https://www.sans.org/white-papers/33901/
