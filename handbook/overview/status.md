# Where it stands, and what is not done

## Status

daphnis is work in progress, nowhere near a release. It follows
`draft-ietf-moq-transport-23`, an IETF draft that still changes; its own
options, files and wire extensions change without notice. Nothing has run in
production. What this handbook describes is built and tested as of the commit
it is in. Figures are from November and December 2026; those on AWS are from
before the latest changes to the memory a connection takes.

## Not built

- **Watching by prefix across regions.** A device is found and reached in any
  region. But what is watched by prefix a core relay asks only of the core
  relays of its own region: a server that watches devices of several regions
  subscribes at a core relay of each.
- **Less traffic when a relay connects again to a location server:** it
  sends its whole list, though the server may have most of it.
- **A relay of several cores** cannot yet link up to a relay above or answer
  local discovery: relays below run on one core.
- **A server in a call that moves** to another core relay keeps the call, but
  where neither relay is the device's own, the new one is heard only once the
  old track has ended: a few milliseconds of voice may be lost. A server in a
  call at a draining relay is not moved: its call ends with the relay. The
  same when the server's own relay dies: its calls are lost, unless the server
  connects again and publishes anew.
- **Directors** send devices only where they ask; they do not yet move
  devices that are already connected to a better relay.
- **A hard limit of calls per core.** A relay can be given a soft limit of
  sessions, which sends new ones elsewhere; it does not refuse a call when its
  core is near full.
- **A spare issuer** trusted in advance, for the case of a stolen issuer key.
- **Permissions for one device to reach another directly**, and a role for
  operators who command relays.
- **Of MoQT:** priorities, delivery timeouts of streams, authorization tokens,
  REQUEST_UPDATE beyond pausing and resuming, TRACK_STATUS, fills, filters, a
  second subscription of a session to one track; see
  [What daphnis adds](../building/extensions.md#what-of-the-draft-is-not-handled).
- **QUIC Retry**, against floods from forged addresses (see the gap below).
- **The call server's side.** A call server that uses this network is a
  separate project, [telesto](https://github.com/emblaze182/telesto).

## Known gaps

- **A draining relay's CPU rises as its devices leave.** The cause is known:
  the sessions that end leave freed memory in pieces of many sizes, and the
  system's allocator (glibc's) spends more and more time keeping them sorted.
  Profiled, that was 2 % of the relay's CPU early in a drain and 36 % late.
  It is answered by the pace: at the default of 300 devices a second a core,
  a relay of two cores sent 150,000 devices away with 600 calls running,
  used at most 1.4 of its cores and lost no voice. Another allocator, tried
  in an experiment, took the cost down to 2.5 %; the relay was not changed to
  it, as the pace is enough. Raising `--drain-pace` brings the cost back: at
  500 a second a core, voice was lost at 700 calls.
- **30,000 devices subscribing at the same moment** make the relay drop
  some datagrams at its socket, 640 to 11,400 in five runs, which QUIC sends
  again; no device is lost, with the 8 MB receive buffer.
- **A flood of silent handshakes keeps new devices out.** About 100 a second
  fill the places of one core while they last; connected devices and their
  calls go on ([Security](security.md#where-the-protection-ends)).
- **A stolen device key can be used to renew** until the name is blocked, and a
  call server's or director's session is held to no list of names at a relay
  ([Security](security.md#where-the-protection-ends)).
- **One stall not explained.** In one of the AWS runs of 10 minutes, with
  150,000 devices and 300 calls on one core, about 2 s passed in which 50,353
  datagrams were dropped.
- **One fault of the chaos test** stays open: a stopped relay's port still taken
  (see [Quality](quality.md#chaos-over-the-whole-network)).

## Not measured

- The issuer's door under load.
- Storms above a few thousand connects a second on a core, or over many
  servers at once.
- CPU on AWS since the latest changes to the QUIC and TLS copies (memory and
  CPU are measured on one machine only since then).
- Real devices on real mobile networks at scale.

## Risks

- **The draft changes.** MoQT is not a standard yet. Each new draft changes
  the wire format; the code keeps it in one crate, but every device and
  server must move with it.
- **Changed libraries.** Three libraries are used as changed copies. New
  upstream releases have to be taken by hand until the changes are upstream
  or no longer needed; the lint run says when an advisory covers a copy.
- **One issuer key.** Its theft is the worst case until a spare exists.
- **Relays see the traffic** they carry: encryption is per hop.
- **Figures from simulation.** Every figure in this handbook comes from
  simulated devices; real devices and networks will differ.
