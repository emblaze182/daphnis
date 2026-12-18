# Where it stands, and what is not done

## Status

daphnis is work in progress, nowhere near a release. It follows
`draft-ietf-moq-transport-18`, an IETF draft that still changes; its own
options, files and wire extensions change without notice. Nothing has run in
production. What is described in this handbook is built, tested and, where
figures are given, measured, as of the commit it is in.

## Not built

- **Regions that share locations.** Location servers of one region know every
  device in it; a region does not yet tell another.
- **A relay of several cores** cannot yet link up to a relay above or answer
  local discovery: relays below run on one core.
- **A server in a call that moves** is not followed without a gap: its track
  from the new relay is taken a few milliseconds after the old one ends. A
  server in a call at a draining relay is not moved; its call ends with the
  relay.
- **Directors** send devices only where they ask; they do not yet move
  devices that are already connected to a better relay.
- **A hard limit of calls per core.** A relay has a soft limit of sessions,
  which sends new ones elsewhere; it does not refuse a call when its core is
  near full.
- **A spare issuer** trusted in advance, for the case of a stolen issuer key.
- **Permissions for one device to reach another directly**, and a role for
  operators who command relays.
- **Of MoQT:** priorities, delivery timeouts, authorization tokens,
  REQUEST_UPDATE, TRACK_STATUS, joining fetches; see
  [What daphnis adds](../building/extensions.md#what-of-the-draft-is-not-handled).
- **QUIC Retry**, against floods from forged addresses.
- **The call server's side.** A call server that uses this network is a
  separate project, [telesto](https://github.com/emblaze182/telesto).

## Known gaps

- A relay's CPU grows during a long drain, in its memory allocator; at the
  paces measured it stays below its limit, but the cause is not fixed.
- When 30,000 devices subscribe at the same moment, a relay drops a few
  hundred thousand datagrams at its socket, which QUIC sends again; no
  device is lost, with the 8 MB receive buffer.
- Two rare faults of the chaos test stay open (see [Quality](quality.md)).

## Not measured

- The issuer's door under load.
- Storms of hundreds of thousands of connects a second.
- CPU on AWS since the latest changes to the QUIC and TLS copies (memory and
  CPU are measured on one machine only since then).
- Real devices on real mobile networks at scale.

## Risks

- **The draft changes.** MoQT is not a standard yet. Each new draft changes
  the wire format; the code keeps it in one crate, but every device and
  server must move with it.
- **Changed libraries.** Three libraries are used as changed copies and must
  be taken anew with each upstream release until the changes are upstream or
  no longer needed.
- **One issuer key.** Its theft is the worst case until a spare exists.
- **Relays see the traffic** they carry: encryption is per hop.
- **Figures from simulation.** Every figure in this handbook comes from
  simulated devices; real devices and networks will differ.
