# Checking an Android phone

A phone cannot run osquery, and an app on a phone is not allowed to look at
other apps. What works is a cable: you connect the phone to the computer that
holds your environment, approve that computer on the phone's screen, and
`whitehat collect-android` asks the phone a fixed list of questions through
adb, Google's debugging tool.

It tells you how the phone is set up. It is not an antivirus: Google Play
Protect and the maker's updates remain the phone's defence.

iPhones and iPads have no such door. They stay scan-only.

## What you need

- **adb** on the computer: Google's
  [Android SDK Platform-Tools](https://developer.android.com/tools/releases/platform-tools).
  Put it next to `whitehat`, or on the PATH, or pass `-adb <path>`.
- **A USB cable** that carries data.
- **USB debugging** on the phone, for the minutes the collection takes:
  Settings > About phone > Software information, tap "Build number" seven
  times; then Settings > Developer options > USB debugging.

## Set it up

1. Give the phone a row in the Hosts table of `CHARTER.md` with collector
   `adb`. The address is optional; with it, `whitehat scan` also checks which
   ports the phone answers on.

   ```
   | host   | role     | os      | criticality | collector | address      |
   |--------|----------|---------|-------------|-----------|--------------|
   | phone1 | my phone | android | medium      | adb       | 192.168.1.60 |
   ```

2. Connect the phone, unlock it, and run this from an ordinary window (not
   "as administrator"):

   ```
   whitehat collect-android -env <folder> -host phone1
   ```

3. The phone asks "Allow USB debugging?". Tap **Allow**. Leave "Always allow
   from this computer" unticked.
4. When it has finished, **switch USB debugging off again** on the phone.
5. `whitehat assess -env <folder>` as usual.

The inventory of a phone ages like any other: the charter's
`max_snapshot_age_days` applies, so a phone you do not connect again shows up
as stale.

## What it reads

`whitehat collect-android -list` prints every command. In short:

| What | How |
|---|---|
| Android version, security patch level, maker and model | a fixed list of system properties |
| Whether the bootloader is locked, the system verified and a release build, the storage encrypted | the same list |
| Whether a screen lock is set, whether Android's access control is enforcing | two commands |
| USB debugging, wireless debugging, developer options, Play Protect scanning | four settings |
| Which apps may read the screen, read notifications, or administer the device | two settings and the device administrator list |
| Installed apps: internal name, version number and which store or program installed each | the package list |
| Which apps may install other apps | one command |

It does not read messages, photos, contacts, call logs, files, accounts,
location, app data, the phone number, serial numbers or network names. No
command in the list writes, installs, removes or restarts anything, and none
takes a value from the phone, a file or the network.

The list of your apps is personal: it can show which bank, health or dating
apps you use. It stays in the inventory folder, like every snapshot. Findings
name the apps they are about, and findings appear in reports and on the
overview, `whitehat view` included.

## What is checked

- **Security patch level** older than 90 days (medium) or 180 days (high).
- **A system that is not the maker's locked one**: an unlocked bootloader,
  failed verified boot, a development build, test keys, Samsung's Knox bit, or
  access control that is not enforcing.
- **Storage that is not encrypted.**
- **No screen lock.**
- **Wireless debugging** left on, and **Play Protect scanning** switched off.
- **Apps that did not come from a store**, with how each got there.
- **Installed apps that hold the rights spying apps ask for**: accessibility,
  device administrator, notification access. Rated high when the app did not
  come from a store. A store app that only reads notifications is not listed.
- **Installed apps that may install other apps.**
- **What changed since the collection before**: an app that arrived from
  outside the stores, and an installed app that gained one of the rights
  above. Like every change finding, these last until the next collection.

## What the agent does with it

A phone's findings go the same way as a computer's. The briefing has the
local model look into them, with lookups that read the collected snapshot
only (`whitehat investigate -list`: phone-app, phone-app-history,
phone-rights, phone-system). Where the model cannot settle one, the overview
asks you a question in whitehat's own words, such as "Did you install these
apps yourself?", and your answer is kept with your other decisions.

whitehat changes nothing on a phone. There is no fix for a phone finding: the
report says where on the phone to change it.

## What is not checked

- What any app does. whitehat sees names and rights, not behaviour.
- Single vulnerabilities. The patch level's age is reported; the bulletins are
  not matched one CVE at a time.
- Whether the maker still supports the model.
- The kind and strength of the screen lock; only whether one is set.
- Permissions such as camera, microphone and location.
- Work profiles and second users: the apps of the main user are read.
- Whether USB debugging was switched off after the collection. It has to be
  on while the phone is read, so the snapshot always says "on".

A phone that hides things from adb (a rooted phone with a tool for that) can
answer falsely. The same holds for every host: the snapshot is what the host
says about itself.

## How the collection is contained

- **You start it and you approve it.** Nothing is scheduled, and the phone
  answers only after you tap Allow on its screen.
- **A key for one collection.** The adb server that whitehat starts keeps its
  key in a temporary folder that is deleted at the end, and the server is
  stopped. A later connection from this computer has to be approved again,
  even if "Always allow" was ticked.
- **An adb server that is already running** (Android Studio, for one) holds
  the cable, so whitehat uses it, leaves it running, and records that in the
  snapshot. That server has its own lasting key; stop it first
  (`adb kill-server`) if you want the one-collection key.
- **adb itself.** Its path, version and SHA-256 are recorded in the snapshot.
  adb needs no administrator rights; started as administrator, whitehat
  refuses an adb that an ordinary user could replace.
- **What comes back is untrusted.** App names are kept only if they have the
  shape of an app name; everything else passes the same cleaning as any
  snapshot before it reaches a report or a model.

## Tested on

The parsers and checks are tested against sample output. See the release
notes for the phones a collection has been run on; Android makers change the
output of these commands, and a part that cannot be read is reported as not
read, never as fine.
