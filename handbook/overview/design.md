# Why it is built this way

Each decision below says what was chosen, why, and what was turned down. The
figures come from the project's own measurements. Those from AWS, and those on
certificates, are from November and December 2026, before the latest changes
to the memory a connection takes; [Capacity](capacity.md) has the dates.

## The device connects out, once, over QUIC

**Chosen.** A device opens one QUIC connection to a relay and keeps it. Its
signals, its voice and its downloads all travel on it.

**Why.**
- A device behind NAT, on a mobile line or on a network nobody controls can
  connect out wherever UDP is let through; nothing can reliably connect in. One
  connection kept alive is the whole of what a device needs from its network.
- QUIC carries independent streams, so a packet lost on one does not hold up
  the others, and datagrams, so voice never waits for a lost packet to be
  sent again.
- Signals and voice share one connection, one identity and one failure: if
  the connection is up, the device can be called and can talk.
- QUIC survives a change of address (a new mobile cell, a NAT that restarts)
  without a new handshake.
- A server can refuse a QUIC connection before the costly part of its
  handshake, which is what keeps storms cheap.

**Turned down.**
- The classic way of calling devices: a signalling protocol whose devices
  register again and again, with registrations that expire and contacts that
  go stale, and voice on a separate path through the NAT.
- A message broker over TCP: one lost packet stalls everything behind it,
  and voice does not fit.

## Publish and subscribe, by MoQT

**Chosen.** Everything is publish and subscribe, as Media over QUIC Transport
(MoQT) defines it. A device publishes under its own name and subscribes to
what it needs. A device holds a waiting subscription to its own incoming
track; a server that wants it publishes there, or subscribes to what the
device publishes, even before the device is online.

**Why.**
- A waiting subscription is a registration that needs no renewal: it exists
  as long as the connection does. Of a device that vanishes without a word,
  that is until the connection's idle time is up.
- Relays can be chained: a relay below forwards what is asked of it to the
  relay above, and many subscribers to one track cost one subscription
  upstream.
- MoQT already has what a network of relays needs: a way to send a session
  elsewhere (GOAWAY with an address), fetching ranges of a track for
  downloads, and subscribing to whole prefixes.
- It is an open IETF draft, so devices and servers can be written by anyone.

**Pinned to one draft, written from it.** The code follows
`draft-ietf-moq-transport-23` for what it uses, and is the project's own; what
it leaves out is
[listed](../building/extensions.md#what-of-the-draft-is-not-handled). The wire
format is one crate, with no I/O, so most of what a new draft changes is in one
place. Where the draft leaves room, the project adds a few extensions in the
number ranges the draft keeps free ([What daphnis
adds](../building/extensions.md)). Outside code for MoQT was not taken, so that
nothing outside can change or break the heart of the network.

## Rust, from scratch

**Chosen.** Every part is new code in Rust. Outside libraries are used for
QUIC (quinn), TLS (rustls), cryptography and the like, chosen with care and
checked for known flaws by the lint run.

**Why.** The aims were a small program, little CPU per call, faults that stay
where they happen, and parsers that cannot be made to misbehave by what they
read. Rust gives memory safety without a garbage collector, so the relay's
cost per packet is predictable. The code that is not safe Rust is small and
kept apart, and the main readers of what comes from the network are fuzzed
([which](quality.md#fuzzing)).

## No database anywhere

**Chosen.** Where every device is lives in memory, in location servers that
hold nothing else. Every location server of a region holds every device, from
the relays, each of which pushes its devices to every location server of its
region. Only a server that starts takes the table from another one, until the
relays have connected to it. The regions tell each other: a location server
follows one of each other region, so each holds every device of the network.
With a device they say at which addresses its core relay is reached, which that
relay told them, so no relay keeps a list of the others.

**Why.**
- Device locations change all the time. A database with disks, replication
  and locking breaks under that churn long before it runs out of space.
- In memory the whole table is small: about 120 bytes a device, 120 MB for a
  million.
- A location server that starts empty is filled from another one of its region
  (a million devices in 0.10 to 0.13 s on one machine), and says "busy" until
  it is. If there is none, the relays' snapshots fill it as they connect again,
  which takes them up to a minute. So there is no primary, no consensus and no
  recovery: a broken copy is thrown away and started again.
- The core relays carry voice. A server that fills another carries none, so
  the relays may take their time; and a relay that pushed to every region
  would send each change as often as there are location servers.
- A region cut off from the others is not a region without devices: what it
  told stays as last known. The device's connect count decides which of two
  reports is newer, so no region needs to agree with another on anything.

**Turned down.** A database of any kind; every core relay holding the whole
table (every relay would pay for every device); a home relay for each device
chosen by hash (the table is better kept apart from the relays that carry the
connections, and whole, so a region cut off from others still finds all its
devices); every core relay pushing to the location servers of every region (it
costs the relays, which carry voice, and each new region means new settings at
every relay); three location servers for the whole world (a region cut off
could not find even its own devices).

## Which session is newer: the device's clock

**Chosen.** A device sends its clock in milliseconds as its connect count when
it connects, at least one more than last time. Of two sessions of one device,
anywhere in the network, the higher count is the newer.

**Why.** Relays cannot compare counters of their own with each other's; the
device is the only party at both connects. A count more than ten minutes
ahead of the receiver's clock is refused, so a broken clock cannot hold a
name for ever. A device without a clock gets one from the relay's SETUP.

## Directors choose relays by measured round trips

**Chosen.** A device asks a director where to connect. Directors hear every
relay's load and its round-trip times to the networks its devices come from,
and name the relay with the shortest measured round trip from the asker's
network, unless it is busy, taken in turn among near-equals. For a network no
relay has measured yet, the configured order of the regions and the load
decide, and the device's race between the relays named brings the first
measurement. The answer holds for an hour and names failover relays in other
regions.

**Why.**
- Measured round trips are the truth about the path; an IP location database
  would estimate what is measured here. It may be added later, for networks no
  relay has seen.
- DNS sees the resolver, not the device, and its answers are cached for
  minutes to days. DNS is used only to find the directors themselves.
- Directors keep no state but what relays tell them, and share none of it:
  each hears every relay and forgets one silent for 15 s. A new director only
  makes itself known to a running one.
- Because an answer holds for an hour and carries failover relays, a storm
  after an outage goes to the relays and not to the directors.

## Certificates that live a short time, instead of revocation

**Chosen.** Every device and server has a certificate: a device's lives 30 days,
a server's 7 (a site's relay and the enrollment door 30). It is renewed over the
network before it ends, with a new key each time. A blocked device is simply
renewed no more.

**Why.**
- A certificate that is not renewed ends by itself. There is no revocation
  list to publish, fetch or forget, and the lifetime is the only setting.
- Any relay can check any device with nothing but the issuer's certificate:
  no call to a central service, so a site cut off from the rest still admits
  its devices.
- Renewal runs over the connection the device already has; for that, nothing
  needs to reach the issuer directly. First enrollment does.

**Turned down.** Shared secrets with a key service (a central verifier on
every connect, and a master key to lose); tokens (more to operate);
revocation lists. Short certificates cost about 60 µs more per full
handshake than a shared secret did; connections resumed with a TLS ticket
are a third cheaper.

## One relay per CPU core, all on one port

**Chosen.** A relay server runs an independent relay on each core. The kernel
hands each packet to its core by one byte of the QUIC connection ID: the
client's choice at first, then the ID the core gave out. The cores share nothing
on the path of a packet; they share only the register of verified devices,
touched when a device connects or leaves. One core is left to the kernel's
network work.

**Why.** Nothing shared means no locks, and a cost per packet that rises only
by a third from one busy core to sixteen (9.3 µs a datagram on one core of a
Graviton4 server, 12.6 µs with all sixteen busy). Leaving one core to the
kernel saved about a quarter per datagram on a server of four cores; on
sixteen, each about half busy, it made no difference. A fault on one core
stops only that core, if the relay has somewhere to send the others' devices.

**Turned down.** A port per core (more to open and configure); one shared
table of tracks (locks, and the linear scaling lost); choosing the core by the
sender's address (a whole site behind one NAT would land on one core); moving
live connections between cores (the QUIC library keeps a connection on one
thread).

## Limits before the handshake

**Chosen.** A relay counts the handshakes it has in progress and refuses new
connections beyond a limit (1,024 a core) before the costly part, the key
exchange and the certificates. A handshake not done in 10 s is dropped.

**Why.** Refusing costs next to nothing; a handshake costs hundreds of
microseconds. In a storm a relay that takes everything spends its CPU on
handshakes that the devices have already given up on. With the limit it finishes
what it takes: 150,000 devices were back on one core in half the time or less.
The limit counts handshakes in progress, so it follows what the core really
finishes on any server. A limit per second also exists, off by default.

## Make before break

**Chosen.** Whenever a session or link changes (a device moving to another
relay, a relay hopping to a better uplink, a certificate being renewed, a
relay draining), the new one is opened and running before the old one is
closed.

**Why.** A device's running call is moved, not cut, when its relay drains or a
certificate is renewed. Measured: no voice lost, and none heard twice, with up
to 600 calls moving from a relay of two cores. The exceptions: a call server
at a draining relay is not moved yet, a device that does not say it can move
is ended when it connects again, and a call that is still running four hours
after the certificate it was opened with has ended is cut.

## Draining at a pace

**Chosen.** A relay that is stopped sends its devices elsewhere at 300 a
second a core, idle devices first, and gives calls 25 s to end before they
move too.

**Why.** Sending every device away at once makes a storm at the next relay.
Cutting devices after a fixed short time lost up to half the voice of running
calls. At this pace no voice was lost with up to 600 calls; with 1,000, the
relay that took them had no CPU left, and 7 % was. The price is time (about
260 s for 150,000 devices on two cores), which the system that stops relays
must allow.

**What a call is.** A device "in a call" is one whose voice flowed in the last
3 s. A track that merely has a listener does not count, or a device that is
being watched would never be drained.

## Keep-alive is the client's to choose

**Chosen.** The relay offers a long idle time (6 minutes); each client picks
its own in the QUIC handshake, and keeps alive as its network needs.

**Why.** Keep-alives are most of what an idle device costs. At 25 s instead
of 5 s, 150,000 idle devices cost a relay core 6 % instead of 24 %, and a
mobile line much less data. A device can measure how long its NAT keeps a
mapping (a probe the relay answers) and keep alive no more often than that.

## One port, and the time from the network

**Chosen.** Everything a device needs (director, enrollment, relays) listens
on one UDP port. Directors and relays tell a device the time, from a clock
known to be synchronised, over the authenticated connection.

**Why.** A firewall needs one rule. A device with no clock of its own gets the
time from a party it has authenticated, not from a time protocol anyone on
the path could fake.

## Post-quantum key exchange as a hybrid

**Chosen.** Every server takes ML-KEM-768 combined with P-256 first, and P-256
alone from clients that do not offer the hybrid yet. Each server counts its
handshakes of each kind; P-256 alone is turned off by configuration once
nobody uses it.

**Why.** Traffic recorded on a hybrid connection cannot be decrypted later by a
quantum computer. The hybrid stays safe if a flaw is found in the new algorithm,
because P-256 still protects it. The counts say when the old kind can go. The
cost is measured: [Post-quantum key exchange](../running/relay/post-quantum.md).

**Turned down.** ML-KEM alone: no safety net if it proves weak.

## Own copies of the QUIC and TLS libraries

**Chosen.** Three libraries are used as copies with changes:
- `quinn-proto` with a fix that is upstream but in no release yet, and three
  small changes of the project's own: a stricter check of the handshake,
  datagrams dropped once they are too old, and faster probing between relays;
- `quinn`, changed so that one task drives all connections of an endpoint, in
  place of a task for each, and hands the kernel many packets at a time;
- `rustls`, changed to keep less for each connection.

**Why.** The upstream fix saves about a fifth of the CPU of a connect. One
task for all connections of an endpoint, with one timer for all and many
packets in one system call, saves between a tenth and a third of the CPU of a
datagram: a full core carries 6,000 devices talking at once, and carried 4,000
before. The other changes in these copies, with others in the relay itself,
halved the memory a device costs the relay: from 61 KB to 31 KB a device with
a waiting subscription, on loopback. A new upstream release is taken by hand,
with the changes carried over and measured before and after again. See
[vendor/README.md](../../vendor/README.md).

## Tested and measured, not argued

**Chosen.** A change comes with a test that fails before it and the whole
suite, with randomised fault runs over a whole network in it, and one that
touches a path under load with its figures before and after. Since 17 December
2026 a second AI model reads each change to the code, and every finding is
checked.

**Why.** No published work covers MoQT at this scale for this use, so the
project's own measurements are the evidence. Measuring also corrects the
project itself: a storm that seemed to collapse a relay turned out to be the
test's simulated devices behaving unlike real ones. The test was fixed, and
then the relay got its limit of handshakes in progress, which halved the time.
See [Quality](quality.md).
