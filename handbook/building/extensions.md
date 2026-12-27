# What daphnis adds to MoQT

daphnis speaks `draft-ietf-moq-transport-23` (ALPN `moqt-23`) between every
device, relay and server. Where the draft leaves room, it adds a few things of
its own: SETUP options, one control message, one parameter, one track property,
one error detail, some namespaces and tracks, and a few protocols beside MoQT on
the same port. This page lists every one of them. A client that uses none of
them still talks to a relay as the draft says; what each one is for says when a
client needs it.

Our numbers are 0x3F00 and up. Our namespaces start with a dot, but for the
location feed's, `relay/<name>` ([Location protocol](location-protocol.md)).

## SETUP options

The draft's rule holds: an even option carries a number (vi64), an odd one
carries bytes. A peer that does not know an option ignores it.

| Option | Type | Sent by | Meaning |
|---|---|---|---|
| `0x3F01` device | bytes | a device | Its name, such as `xx/acme/site1/d7`. Where the relay checks certificates the name comes from the certificate, and this option, if given, must be the same |
| `0x3F02` connect count | number | a device; a relay below; a relay or location server renewing its certificate | The sender's clock in milliseconds since 1970 when it connects, and at least one more than the last count it sent. Of two sessions of one device or relay, the higher count is the newer, everywhere in the network. Required of each of them. A count more than `--count-ahead` (600 s) ahead of the relay's clock is refused |
| `0x3F05` relay | bytes | a relay below, linking up | Its name. The relay above enters it in its location feed as "this relay is below me", so devices below it are found through it |
| `0x3F07` peer | bytes | a core relay, linking to another | Its name. Marks the session as a peer link, which carries what one core relay fetches from another for its own subscribers |
| `0x3F08` wants REACH | number, 1 | a relay below; any session that wants it | Asks the relay for [REACH](#reach-0x3f10) messages |
| `0x3F0A` move | number, 1 | a device | This session moves the device make before break: what it publishes again moves over from the older session, which is ended once it carries no call. Without it a new session ends the older one at once, as after a crash. Both hold at one relay server; a session at another relay is the device's to close |
| `0x3F0C` cores | number | a relay | How many cores the relay runs, all behind one port. Absent: one. A server that needs every core connects to each by naming it (see [Cores](#reaching-a-given-core)) |
| `0x3F0E` time | number | a relay | Its clock, Unix milliseconds, sent only while its clock is synchronised (Linux only). A device without a clock of its own sets it from this, so its next connect count is right. The relay sends it before it checks the device's count, so a device it refuses has the time already. A relay below without a synchronised clock numbers its location feed by it |
| `0x3F0F` addresses | bytes | a core relay, pushing to a location server | Where it is reached, internally and publicly (see [Pushes](location-protocol.md#pushes-core-relay-to-location-server-port-4460)) |

Every end also sends the draft's `MOQT_IMPLEMENTATION` (`0x07`) as
`moqt-quic/<version>`.

## REACH (0x3F10)

A control message of our own, sent by a relay to a session that asked for it
with `0x3F08` (a relay below, or a device), on the control stream: at once if
the relay is cut off, then each time that changes:

```
REACH {
  core (u8),        1: this relay reaches the core; 0: it is cut off
  cut_off_ms (vi64) how long it has been cut off, 0 when it reaches it
}
```

A relay below uses it to hop to another link when the one it is on is fine but
the relay above has lost the core, and to count from when the break happened,
not from when it heard of it. A client that sends REACH breaks the protocol.

## TRACK_NAME (0x3F30)

A parameter of our own on SUBSCRIBE_TRACKS, bytes, at most 4,096: only tracks
of this name under the prefix. To a relay of another make it is an unknown
parameter, which ends the session: send it only to a daphnis relay. The issuer
uses it to see only the `cert-request` tracks of every device and server below
a prefix.

## Who publishes a track (0x3F31, 0x3F32)

Between relays only. A track that somebody publishes in a namespace other than
its own, such as what a server sends to a device, carries the publisher's
certified name as a track property of our own, `0x3F31`, bytes. The first
relay that takes the track sets it, whatever the publisher says there itself;
the relays after it pass it on, and leave it out where the track goes to
anyone but a relay. So every relay knows whether a second PUBLISH of a track is
its publisher coming another way or somebody else, whom it refuses.

That refusal has a detail of our own, `0x3F32`, number, 1, beside
NOT_SUPPORTED: somebody else publishes this track. A relay asks the ones that
would know by offering them the track: the relay above, the core relay of the
device, or the relay below that the device is at. It waits up to 1 s for their
answers before it accepts its own publisher, usually one round trip, and refuses
that one the same way if one of them says so. An answer that comes later still
counts: the publisher loses the track then.

## Namespaces and tracks

| Namespace | Track | Who publishes | What it carries |
|---|---|---|---|
| a device's own name | anything | the device | Whatever it publishes. A device may always publish and subscribe under its own name; a rules file allows more |
| a device's own name | `cert-request`, `cert` | the device; the issuer | [Renewal of its certificate](certificate-protocols.md#renewal-over-moqt) |
| `.relay/<role>/<name>` | `cert-request`, `cert` | a server; the issuer | Renewal of a server's certificate. Each server may use only its own |
| `.relay` | `directors` | the relay itself | The directors it holds, as JSON, one object a group. Served to devices only |
| `relay/<name>` or `relay/<name>/<core>` | `locations` | a core relay; a relay below | Which devices it has, to the location servers and to the relay above ([Location](location-protocol.md)) |
| `location-server` | `locations` | a location server | Its whole table, to another one that starts ([Filling](location-protocol.md#filling-a-location-server-port-4460)) |
| `location-server/own` | `locations` | a location server | What the relays that push to it have, to those of other regions ([The other regions](location-protocol.md#the-other-regions-port-4460)) |
| `location-server/every-core-relay` | `locations` | a location server | Which core relays there are, in its region and in others, to those of its region ([The core relays there are](location-protocol.md#the-core-relays-there-are-port-4460)) |
| `.director/state`, `.director/state/<core>` | `state` | a relay | Its region, addresses, load and draining, to the directors ([Director](director-protocol.md)) |
| `.director/times`, `.director/times/<core>` | `times` | a relay | Round-trip times to its devices' networks |
| `.director/directors` | `directors` | a director | The directors of the network |

Every other namespace that starts with a dot is the draft's to reserve, and a
relay refuses it.

## Protocols beside MoQT

The same UDP port serves more than MoQT. TLS chooses by ALPN.

| ALPN | Port | Who answers | What it is for |
|---|---|---|---|
| `moqt-23` | 17443 | relays; directors (for relays and other directors) | MoQT |
| `nat-probe/1` | 17443 | relays | [NAT probes](probes-and-discovery.md#nat-probes): how long a device's NAT keeps a mapping |
| `<network>-direct-1` | 17443 | directors | [Asking where to connect](director-protocol.md#asking-the-director) |
| `<network>-enroll-1` | 17443 | the issuer's door | [First certificates and codes](certificate-protocols.md#the-door) |
| `moqt-23` | 4460 | location servers | Location pushes from core relays; filling another location server; telling those of other regions |
| `<network>-lookup-4` | 4461 | location servers | [Lookups](location-protocol.md#lookups) |
| (plain UDP) | 17373 | relays with `--discovery` | [Local discovery](probes-and-discovery.md#local-discovery) |

`<network>` is the network's name, such as `relay-net`: two networks on one
machine cannot mistake each other's connections.

## GOAWAY: where to go

When a relay sends a session elsewhere (draining, or full), its GOAWAY names
the place as the draft's session URI:

```
moqt://<address:port>?n=<name>[&c=<core>]
```

- The address is IPv4, or IPv6 in brackets. A session from a global IPv6
  address is sent to an IPv6 address where there is one; every other to IPv4.
- `n` is the name the certificate there must give, such as
  `c2.core-relay.relay-net`.
- `c` names the core of a relay with several.
- At most 255 bytes.

An empty URI means: connect to this same relay again. A relay sends that when
its certificate is renewed, and a session moves to a new connection make
before break.

## Reaching a given core

A relay server with several cores serves them all on one port. The first byte
of the client's first destination connection ID, modulo the number of cores,
picks the core; connection IDs are 8 bytes. A client that wants core `c`
(because a GOAWAY's `c=` or a director's answer named it) puts `c` there. One
that does not care leaves it random.

## Names in certificates

- A server's certificate names it `NAME.ROLE.NETWORK`, such as
  `l3.relay.relay-net`. The roles are `core-relay`, `relay`,
  `location-server`, `call-server`, `director`, `enroll` and `provisioner`.
  A name that does not end in the network's name is a device's; one that does
  but is no such server name is nobody's.
- A relay below carries in its certificate what it may serve, as URIs:
  `<network>-serves:PATTERN` (devices it may have),
  `<network>-hears:PATTERN` (what its devices may subscribe to above) and
  `<network>-relays:PATTERN` (relays it may have below it). See
  [Files](../running/relay/files.md).

## What of the draft is not handled

- Priorities are read and written but nothing is scheduled by them.
- Delivery timeouts (`0x02`, `0x06`) count for datagrams only: one that
  could not be sent for the shorter of the two, as a subscriber asks or the
  track says, is dropped, and any after 500 ms, whether somebody asked or
  not. Objects on streams are never dropped for their age.
- Authorization tokens are kept as bytes and not read; identity comes from
  the certificate.
- TRACK_STATUS is refused with NOT_SUPPORTED.
- REQUEST_UPDATE pauses and resumes a subscription (PAUSED). The relay
  pauses its own subscription to the publisher too while all who take the
  track from it have it paused, and resumes it as soon as one has not. What
  else an update asks is not looked at (priority, tokens, a new group, the
  delivery timeouts, which stay as the subscription began), or refused as on
  SUBSCRIBE (a fill, a filter with an end, range filters), and a refusal ends
  the subscription with PUBLISH_DONE UPDATE_FAILED. On any other request
  REQUEST_UPDATE is refused, and the request ends with it.
- A subgroup stream under way when a subscription is paused runs to its end;
  one that began while it was paused is not sent after it resumes.
- A session holds a track once. A second SUBSCRIBE for it is refused with
  UNAVAILABLE and a time to ask again. A session may watch overlapping
  prefixes with SUBSCRIBE_TRACKS, but a track under two of them is offered
  for the one that was there first; the other hears its name in
  PUBLISH_SKIPPED.
- A track has one publisher: somebody else's PUBLISH of it is refused with
  NOT_SUPPORTED, at whatever relay ([Sending to a
  device](server.md#sending-to-a-device)).
- A track with a property the relay would have to understand (0x4000 to
  0x7FFF) is refused with UNSUPPORTED_EXTENSION, which names each: it
  understands none.
- FETCH is ascending only. Its FILL_TIMEOUT is not read: a relay waits up to
  60 s for a file it does not have yet, also where 0 asks it not to wait.
- A location filter on a SUBSCRIBE or SUBSCRIBE_TRACKS that has an end is
  refused with NOT_SUPPORTED; every other one means "from now". Older
  objects come by FETCH: a subscription with FILL_PARAMETERS is refused with
  NOT_SUPPORTED.
- Range filters (`0x25` to `0x29`) are refused with INVALID_FILTER: the relay
  allows none in its SETUP.
- A relay sends no PUBLISH_STATE_NOTIFY and passes none on. From one it
  receives it takes the LARGEST_OBJECT, which it tells those who subscribe
  later.
- There is no MAX_REQUEST_ID: the QUIC stream limits bound how many requests
  a session holds.
