# The director on the wire

Two protocols: devices and relays **ask** a director where to go, and relays
**report** to directors what they are and how they do. How a director
chooses, and how to run one, is in [Director](../running/relay/director.md).

## Asking the director

- QUIC on UDP 17443, ALPN `<network>-direct-1` (`relay-net-direct-1`), TLS 1.3
  with a client certificate: a device's birth certificate, or any working
  certificate from the issuer. No 0-RTT. The director's certificate names it
  `NAME.director.NETWORK`; an asker that does not know the director's name
  checks only the role.
- The asker opens one bidirectional stream, writes its request, at most 256
  bytes, and finishes the stream, within 5 s. The text is not read, except
  `drain` from a draining relay; a device may send anything, and a relay
  below sends `relay`.
- The director writes one JSON object, finishes its stream, and waits up to
  5 s for the asker to close.

An answer:

```json
{
  "version": 1,
  "valid_for": 3600,
  "first":  {"address": "198.51.100.10:17443", "address6": "[2001:db8::10]:17443",
             "name": "c1.core-relay.relay-net", "core": 3},
  "second": {"address": "198.51.100.11:17443", "name": "c2.core-relay.relay-net"},
  "third":  {"address": "198.51.100.12:17443", "name": "c4.core-relay.relay-net"},
  "failover": [
    {"address": "203.0.113.10:17443", "name": "w1.core-relay.relay-net"}
  ],
  "enroll":  {"address": "198.51.100.50:17443", "name": "e1.enroll.relay-net"},
  "directors": [
    {"address": "198.51.100.2:17443", "name": "d1.director.relay-net"}
  ],
  "time": 1766000000000
}
```

- `valid_for`: how many seconds the asker may use the answer without asking
  again. A device is meant to ask again only when every relay it keeps has
  failed.
- `first`, `second`, `third`: the relays to try, in that order, each present
  only if chosen. An asker may race them and keep the fastest.
- `failover`: up to two relays of other regions, for when none of the three
  answers.
- `enroll`: the issuer's door, only for an asker with a birth certificate.
- `directors`: every director known, this one first.
- `time`: the director's clock, Unix milliseconds, only while it is
  synchronised.

A place has `name` (the certificate the asker must find there), `address`
(IPv4), `address6` (IPv6) or both, and `core` on a relay server of several
cores. Our reader refuses the whole answer if one of its places has no name,
no address, or an address of the wrong family.

**Refusals** close the connection with an application error code:

| Code | Reason |
|---|---|
| 0 | `no request`: none within 5 s, or over 256 bytes |
| 1 | `a certificate is needed` |
| 2 | `no relay known yet`, `no relay of the plan's regions below its limit`, or `no relay to drain to` |

A refused asker asks the next director. Connections beyond
`--per-address` a minute from one address, or `--per-second` in all, are
refused before the handshake.

## Relays report

A relay reports if it is given directors to report to (`--director` or
`--directors`, with `--region` and `--announce`); one that takes its links up
from the directors (`--upstream directors`) does not. Each core of it connects
to every director with MoQT (`moqt-18`) on the director's port, with its
server certificate, and publishes two tracks. The director takes them only
from certificates of the roles `core-relay` and `relay`, under the name in
the certificate; anyone else is closed with code 1, "only relays and
directors report here".

All payloads are fields: a field number, then a value, both MoQT
variable-length integers. An odd field's value is a length followed by that
many bytes. Unknown fields are skipped.

**State**, namespace `.director/state` or `.director/state/<core>`, track
`state`, alias 1. One object a group, a group a stream, sent at once and
every `--state-every` seconds (5):

| Field | Value |
|---|---|
| `0x01` region | text |
| `0x02` cores | number |
| `0x03` address | `ip:port`, repeated |
| `0x04` sessions | number |
| `0x05` director | `name address address`, repeated: the directors this core holds |
| `0x06` in calls | number |
| `0x08` max sessions | number, optional |
| `0x0A` CPU | thousandths of one CPU |
| `0x0C` draining | 0 or 1 |

A state without a region, an address or at least one core is not taken.

**Times**, namespace `.director/times` or `.director/times/<core>`, track
`times`, alias 3. The round-trip times of the core's connections, grouped by
network (/16 for IPv4, /32 for IPv6 by default), at most 4,096 networks: a
full list at once and every 300 s, changes every 30 s.

| Field | Value |
|---|---|
| `0x02` full | 1 for a full list, 0 for changes |
| `0x01` network | repeated: a family byte (4 or 6), the 4 or 16 address bytes, a prefix length byte, then connections, minimum and median round trip in µs as variable-length integers. Connections 0 in a change list: the network is gone |

**Directors**, namespace `.director/directors`, track `directors`, alias 2:
published by a director on each reporting relay's session, and by a joining
director on its session to the director it joins.

| Field | Value |
|---|---|
| `0x01` entry | `name address …`, repeated |
| `0x02` leaving | 1 when this director is about to stop |

A relay that is told of a director connects to it too, and checks that its
certificate names it.
