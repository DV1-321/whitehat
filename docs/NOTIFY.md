# Messages when whitehat needs you

whitehat can send you one short message when it needs you urgently and you
are not at the computer. It is off until you switch it on: a rule in the
charter and an address, which one step can set together.

## What is sent

Fixed words, a count, and a name for the computer that you chose yourself.
Nothing else. No host name, user, address, path, finding or word of a model
is ever in a message. These are all the messages there are:

| When | Words |
|---|---|
| A round of the agent has urgent things that were not there the round before | "whitehat on *name* has *N* urgent thing(s) for you that were not there before. Open the overview and read the agent's list." |
| The live watch saw two or more signs of an attack, or a decoy that was tripped (a decoy file read, a sign-in attempt on the decoy account), and did not cut the network | "whitehat on *name* saw signs of an attack in the last 30 minutes: two or more different signs, or a decoy that was tripped. It did NOT cut the network. If you cannot explain them, disconnect that computer." |
| The live watch is about to cut the network (`emergency_isolation: auto`) | "whitehat on *name* saw two or more signs of an attack and is cutting that computer off the network now. Programs already running there keep running." |
| whitehat's own program files were not the published ones, and it put them back (`self_repair`) | "The program files of whitehat on *name* were not the published ones, and whitehat put the published files of its release back. ..." |
| whitehat installed a newer release of itself (`self_update`) | "whitehat on *name* installed its newest release by itself, as its charter allows, and checked that it works." |
| That release did not work there, and the one before it was put back | "whitehat on *name* installed its newest release, found that it did not work there, and put the version before it back. ..." |
| The one before it could not be put back either (whitehat tries again every six hours) | "whitehat on *name* could not finish an update of itself, and could not put the version before it back either. ..." |
| What is published as a release is not signed by its owner | "What is published as a release of whitehat is not signed with its owner's key. whitehat on *name* installs nothing from it. ..." |
| The live watch saw this computer in contact with an address on a list of known attacker addresses | the same words as for signs of an attack above |
| The weekly alarm test (`live_drill: weekly`) | "This is the weekly alarm test of whitehat on *name*. Nothing needs doing: this message arriving is the test passing. Test code: *12 random characters*." |
| The backups of the computer stopped | "whitehat on *name* found that the backups of that computer have stopped: the newest is *N* day(s) old. ..." |
| You asked for a test | "This is a test from whitehat on *name*. ..." |

Without a name, a message says "a computer".

"Urgent" is items 1 to 4 of the agent's list (docs/AGENT.md): a case, a cut
network, a changed charter, a fix that did not hold, a protection something
keeps switching off, a weakness newly used in attacks, a warning of the live
watch, a failed drill. A round sends at most one message, and only for things
that are new since the round before.

## Where it goes

To one address you set. The message is a plain-text POST with a `Title`
header. That is what [ntfy](https://ntfy.sh) takes as it is, whether you run
your own or use the public one, and its phone app shows the message.

- The address must start with `https://`. `http://` is taken only for the
  computer itself (`localhost`).
- It must not carry a user name or password.
- whitehat never follows it to another place, and does not read what the
  other side answers: only whether it said yes.
- The one exception is the weekly alarm test. After sending its message with
  a test code it made at random, whitehat asks the ntfy topic once for the
  messages of the last minutes and looks only for that code, to know the
  message got there. Nothing else of the answer is kept or shown. An address
  that is not an ntfy topic is not asked; the test then says it could not
  check.

What the other side learns: that a whitehat exists at your network's public
address, when it called, and the words above. If you would not tell the
operator of that address this much, run your own.

## Switch it on, the short way

Either of these does it all. whitehat makes an address with a topic nobody
can guess (20 random characters), on the public ntfy.sh or on your own
server, and tells you what to type into the phone.

- On the page (`whitehat ui`): Settings, **Messages to your phone**. Make the
  address, subscribe on the phone, press **Switch messages on and send a
  test**.
- In a terminal: `whitehat notify -env C:\envs\home -setup -label desk`, with
  `-server https://ntfy.example` for your own server. When you register the
  scheduled tasks, `Schedule-Reports.ps1 -Notify` runs the same command.

On the phone: install the app **ntfy**, press **+**, type the topic shown.
The page also shows two codes for the phone's camera: one opens the app in
Google Play, the other subscribes the app to your topic (the `ntfy://` link,
which the Android app opens; on an iPhone, type the topic). The second code
is the topic itself, so treat a photo of it like the topic.

Both write one row of `CHARTER.md` for you, `notifications`, and note it in
`charter-changes.log`. It is one of the few rows whitehat may write. The others
are `share_decisions`, `self_update`, `auto_actions_also` and the rows of
"What whitehat does alone" under Settings (`auto_actions` and its tick boxes;
see docs/HARDENING.md). All are switches you press yourself; every other row
only you write.

## Switch it on by hand

1. Add the rule to `CHARTER.md`, in the Rules table:

   `| notifications | urgent |`

   then accept the change: `whitehat charter -env C:\envs\home -accept`
2. Set the address, and a name if you want one:

   `whitehat notify -env C:\envs\home -to https://ntfy.example/your-topic -label desk`
3. Send a test: `whitehat notify -env C:\envs\home -test`

The address is kept in the environment folder (`agent/notify-to.json`). Treat
it like a password: anyone who knows a topic can read it and post to it.

`whitehat notify -env C:\envs\home` says how things stand and how the last
message went. `-off` forgets the address.

Either switch alone sends nothing. If the rule is on and no address is set,
or the last message failed, the agent's list says so.

## Not covered

- A message that failed is not sent again. The next round sends one only if
  something urgent is new again.
- After the network is cut, nothing can be sent. That is why the message goes
  just before the cut. If the cut then fails, the message has already said
  the network is being cut; the alerts on that computer say what happened.
- Services that want JSON in their own form (chat webhooks) are not
  supported. Put an ntfy in front of them.