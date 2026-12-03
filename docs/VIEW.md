# The overview on your phone

`whitehat view` serves the overview, without any button, to your other
devices on a [Tailscale](https://tailscale.com) network. There is no app to
install: you open a link in the phone's browser and can add it to the home
screen.

It is off unless the charter allows it.

## Switch it on

1. Tailscale runs on the computer that holds the environment and on the
   phone, both signed in to the same network.
2. Add this row to the Rules table of `CHARTER.md`:

   ```
   | remote_view | tailnet |
   ```

3. Start it and leave it running:

   ```
   whitehat view -env <folder>
   ```

   It prints a link such as `http://100.101.102.103:47700/abcdefghijklmnop/`.
4. Open the link on the phone. In Chrome, "Add to Home screen" keeps it one
   tap away.

### Windows Firewall

Windows blocks incoming connections unless a rule allows them, and whitehat
adds no rule itself. From an elevated PowerShell, once:

```powershell
New-NetFirewallRule -DisplayName 'whitehat view' -Direction Inbound -Action Allow `
  -Protocol TCP -LocalPort 47700 -InterfaceAlias 'Tailscale' -RemoteAddress 100.64.0.0/10
```

The rule covers the Tailscale interface and Tailscale addresses only. Remove
it with `Remove-NetFirewallRule -DisplayName 'whitehat view'`.

## What it can and cannot do

- It answers for one page. There is no button, form, script or cookie, and
  nothing in it runs a command, collects, assesses or changes a file other
  than the link file below.
- It shows what the overview shows: host names, findings, the score, the
  briefing. Links to report files do not open; the reports stay on the
  computer.
- The page is written again at most twice a minute, from the assessments
  already saved. It is as fresh as the last assessment.

## Who can open it

Three things must all hold:

- **The address.** `whitehat view` listens on this computer's Tailscale
  address and no other. There is no option for another address, so it cannot
  be put on the local network or the internet by a flag.
- **The caller.** The device that asks must have a Tailscale address.
- **The link.** Its last part is 16 random letters (80 bits), kept in
  `view-link` in the environment folder so that a bookmark keeps working.

If the environment folder is a git repository, add `view-link` to its
`.gitignore`.

Your tailnet's access rules decide which devices reach this computer at all;
check them if you share your tailnet with other people. Anyone who is in the
network and has the link can read the overview. The sign-in of `whitehat ui`
(passkey or passphrase) does not stand in front of this page.

The page travels as plain HTTP inside Tailscale's encrypted tunnel. It is not
encrypted a second time.

## Change or end the link

```
whitehat view -env <folder> -new-link   start with a new link; the old one stops working
whitehat view -env <folder> -off        end the link and serve nothing
```

Taking the `remote_view` row out of the charter closes the page too, without
a restart: the charter is read again before the page is written.

## Not checked

Showing the overview on a phone does not check that phone. An Android phone
can be checked separately, over a USB cable: see [ANDROID.md](ANDROID.md).
There is no collector for iOS.
