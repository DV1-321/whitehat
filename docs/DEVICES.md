# Other devices, the order to fix in, and the history

Three things an assessment and the page add to what you already had. None
of them reaches a host, sends anything outside your computers, or needs a
credential.

## Other devices on your network

whitehat only knows the hosts in your charter. A device that is on your
network and not in the charter is one nobody checks.

Every computer keeps a short list of the devices it has just talked to on
its own network (the ARP cache). The collector reads that list with one more
fixed query. It sends nothing onto the network to fill the list: this is not
a scan, and the limits on `whitehat scan` are unchanged.

The assessment compares the list with what it knows: the addresses your
hosts report for themselves, and the addresses you wrote in the charter.
What is left over is reported once, as one low finding, with each address,
its hardware address, and which of your computers saw it.

For each one, find out what it is; your router's device list names most of
them. Add the ones that are yours to the Hosts table of the charter, with
the address and `collector` set to `none`. The next assessment knows them.

A Windows computer with WSL, Docker or Hyper-V also talks to its own virtual
machines, over virtual switches Windows names "vEthernet (...)". These
machines come back with a new address every time they start, so they are
left out. One is treated as such a machine only when all of these hold:

- both its hardware address and the computer's own end of the connection
  start with 00:15:5d, the range Hyper-V uses;
- its address is inside the network of one of the computer's vEthernet
  adapters;
- that network holds no address from the charter and no address of any
  other adapter in any inventory, so a switch that carries your home
  network is never one, whatever it is named.

Only as many as the computer's earlier snapshots showed behind that switch
are left out. One more, or one behind a switch that never had one, is listed
as "a virtual machine on <host> behind <switch>". The check line for each
computer says how many were left out.

The finding lists its devices one per line. "I expect this" then covers it
as long as no device is added and none moves to another address; one that
goes away needs no new answer.

What this cannot tell you:

- A device that was quiet in the last minutes is not on the list. An empty
  result does not mean there is no other device.
- Only IPv4 addresses of a local network are compared (10.x, 172.16 to
  172.31, 192.168.x).
- The charter knows a device by its address. If your router hands a device
  another address, it is reported again.
- whitehat does not look up which maker a hardware address belongs to. A
  hardware address the device made up for itself, as phones do, is marked.
- The list is the host's own word. A host that was taken over can leave a
  device out.
- An inventory collected before this version has no such list; the report
  says "skip" for that host until it is collected again.

Hardware addresses of devices near you are in the inventory file from then
on. They stay in your environment folder like everything else in it.

## The order to fix in

`whitehat report -period daily` (and weekly, monthly) now starts with "Fix
first": the open findings in one order, each with the reason for its place.
The order is a fixed rule in the program. No model takes part.

1. Weaknesses that CISA lists as used in real attacks, or whose CISA SSVC
   decision says exploitation is active.
2. Weaknesses with a public exploit (CISA's SSVC decision "poc"), and those
   likely to be attacked soon: an EPSS score at or above `epss_threshold`
   in the charter.
3. Everything else of medium severity or worse.

Within each of the three, the worse severity comes first, then the host
that more of the network can reach, then the higher EPSS score.

"The host that more of the network can reach" is about the host, not the
weak program. whitehat sees that a host listens on its local network; it
cannot tell which program a weakness sits in is the one listening. Treat it
as a tie-breaker.

Every ranked finding carries its place and the reasons in the findings file
of the assessment (`risk`).

## The history page

On the live page (`whitehat ui`), History shows:

- **Changes that passed without your answer.** A change, such as a new
  administrator, is a finding only until the next inventory. One that you
  never answered used to leave the overview by itself. It stays listed here
  until you answer it or its assessment is trimmed.
- **Open the longest**: the findings that are open now, oldest first.
- **Assessments**: every one whitehat still has, with how many findings
  were new and resolved against the one before, and a link to its report.

The page reads the saved findings and your decisions. It writes nothing and
has no buttons. It goes back as far as the charter keeps records
(`log_retention_days`), not further. The phone view does not have it.

## Not checked

- The new query was not run against a real osquery by me: collections are
  yours to start. The first collection with this version shows whether the
  list is read on each of your systems.
- No real network was assessed with it. The tests use made-up neighbours.
- The history page was read in tests and on a copy of a real environment,
  not over weeks of real use.
