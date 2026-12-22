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

Instead of typing: Settings on the page (`whitehat ui`) shows, under "The
overview on your phone", a code for the phone's camera that opens the
Tailscale app in Google Play and, while `whitehat view` runs, a code that
holds the link. To show it, the view notes its address and port in `view-at`
in the environment folder and takes the note away when it ends. The code is
the private link: treat a photo of it like the link.

### Windows Firewall

Windows blocks incoming connections unless a rule allows them, and whitehat
adds no rule itself. From a PowerShell window opened as administrator, once:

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

## Answering whitehat's questions there (off by default)

With one more row in the charter, the page shows a "Yes, I expect this" and a
"No, I do not expect this" under each question whitehat asks you:

```
| remote_answers | questions |
```

It needs `remote_view | tailnet`. Take the row out and the buttons are gone
at the next page load; no restart is needed.

What an answer is:

- One more line among your decisions, marked as given on the phone page.
- It closes no finding, starts no fix and runs nothing. A "yes" given there
  does not stop whitehat from switching a protection back on by itself; only
  an answer given on the computer does.
- To take one back: `whitehat decisions -forget <id>` on the computer.

What keeps it narrow:

- Only the questions whitehat asks now can be answered. There is no text box.
- The request holds a yes or a no and a value that stands for one question as
  the page showed it. It never holds a finding's name. When the evidence of a
  finding changes, an old page can no longer answer it.
- The same three checks as for reading the page, and the request must come
  from the page itself (a browser says so; another site cannot fake it).
- At most 30 answers an hour. A restart of `whitehat view` ends every page
  that was open before it.

Anyone who has the link and a device in your Tailscale network can answer.
If that is more than you, leave the row out.

## Starting a fix there (off by default)

With this value instead, the page also shows a "Fix this" under a finding
whose fix needs no approval at the computer:

```
| remote_answers | fixes |
```

It includes the yes and the no above, and needs `remote_view | tailnet`.

Which fixes it offers:

- A built-in fix on another host of your charter, which whitehat reaches over
  your SSH access, as "Fix this" on the computer does.
- A built-in fix that runs as you on the computer whitehat runs on.
- Never a fix that needs administrator rights on the computer whitehat runs
  on. Windows asks for those at the computer, and nothing on this page can
  answer for you. Start those at the computer.
- Never a fix a model drafted, and never one that asks you something first.

What keeps it narrow:

- The request holds only a value that stands for one finding and the fix it
  named when the page was written. It holds no command and no host name.
  whitehat finds the finding again, checks the charter again, and runs its own
  built-in fix: the same `whitehat fix -key <key> -yes` the computer's page
  starts.
- One fix at a time. A second press while one runs starts nothing.
- A press counts against the same 30 an hour as an answer.
- The fix is written to the log like any other, and the page shows what
  happened when it is done.

A phone message never carries a button or a link: it holds fixed words and a
count, nothing else. Open the page from your saved link.

Anyone who has the link and a device in your Tailscale network can start
these fixes. If that is more than you, keep the value at `questions` or leave
the row out.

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
