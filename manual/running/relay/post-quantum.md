# The post-quantum key exchange and what it costs

Every server here takes a post-quantum key exchange: ML-KEM-768 with
P-256 (the TLS group `SECP256R1MLKEM768`, 0x11EB), a hybrid that stays
as safe as P-256 if ML-KEM fails. This page says where it is used, how
to turn the old key exchange off, and what the hybrid costs, measured.

- [Where it is used](#where-it-is-used)
- [Turning P-256 off](#turning-p-256-off)
- [What it costs](#what-it-costs): [bytes](#bytes-on-the-wire),
  [connect time](#connect-time), [CPU a connect](#cpu-a-connect),
  [memory](#memory), [a reconnect storm](#a-reconnect-storm),
  [running calls](#running-calls), [the director](#the-director),
  [the location server](#the-location-server)
- [What was changed to make it cheap](#what-was-changed-to-make-it-cheap)
- [How it was measured](#how-it-was-measured)

## Where it is used

| Server | Takes, by default | Its option |
|---|---|---|
| Relay (devices, peers, relays below, NAT probes) | the hybrid and P-256 | [`--key-exchange`](relay-options.md#key-exchange) |
| Director | the hybrid and P-256 | [`--key-exchange`](director.md) |
| The issuer's enrollment door | the hybrid and P-256 | `issuer serve --key-exchange` ([commands](../certificates/commands.md)) |
| Location server, both ports | the hybrid and P-256 | [`--key-exchange`](location-server-options.md#key-exchange) |

- **Our own ends offer the hybrid first:** a relay connecting out (to
  relays above, peers, directors, location servers), our servers asking
  at the enrollment door, and every lookup asker. They also send a P-256
  share, so an older server that does not know the hybrid answers on
  P-256 at once.
- **A device takes what it offers.** A device that offers P-256 alone
  gets P-256 without a second round trip.
- **The hybrid wins wherever a client lists it,** also behind P-256. A
  client that lists both but sends a share for P-256 alone is asked again
  for the hybrid's, one round trip more: it should send both shares, or
  list only what it wants.
- **A client that offers another group first** (X25519, for example,
  which many TLS libraries offer first by default) is asked again for a
  P-256 share (a HelloRetryRequest). That costs one round trip more, and
  it lands on P-256.
- Only the hybrid group comes from aws-lc-rs. The rest of TLS (the
  ciphers, the signatures, P-256 alone) stays on ring.

## Turning P-256 off

Each server counts its handshakes by key exchange, `handshakes_hybrid`
and `handshakes_p256`: the relay in its statistics, the location server
at the end of each period's figures, the director and the door on a
line printed once a minute when the counts have moved.

`--key-exchange hybrid` on a server turns P-256 off there. A client
that offers P-256 alone, or no hybrid, then cannot connect
("NoKxGroupsInCommon").

- **The relays' counts are the ones to watch.** A device is meant to ask a
  director only on its first connect and when every relay it keeps has
  failed, and comes to the door only to enroll and when its certificate has run
  out. Their counts cannot show when every device has moved.
- **Every client counts, not only devices.** Anything else that
  connects to a relay on P-256 (a service with its own TLS library, a
  tool) keeps `handshakes_p256` above zero, and is shut out once P-256
  is off.
- **The relays' counts decide for every server.** Once
  `handshakes_p256` has stayed at zero on every relay over a time in
  which every device has connected again, P-256 can go everywhere. A
  device long kept in its box that still offers P-256 alone is then shut
  out everywhere, the door included, so it cannot fetch what would move
  it.

## What it costs

In short:

- **Each connect:** 1.2 KB and one datagram more each way, a few
  hundredths of a millisecond more of the relay's CPU, and no time a
  user would notice on a working link.
- **Once connected:** next to nothing. The packets are the same size, and
  a device's session keeps 0.1 KB more at the relay. With 2,000 calls the
  relay's CPU was the same (+0.4 % a datagram); in the voice test of one
  core, full of devices talking, it was about 5 % higher
  ([below](#running-calls)).
- **When every device comes back at once,** the bulk is back about a
  second later.

The figures below compare devices on P-256 with devices on the hybrid,
against the same relay (for the location server, the build before on
X25519 with the build after on the hybrid). Medians of the runs named;
where a figure is only within the spread of its runs, it says so.

### Bytes on the wire

A device's connect, full and resumed with a TLS ticket, counted at the
device until its ticket arrived:

| A connect | P-256 | Hybrid | Difference |
|---|---|---|---|
| Up, full | 2,626 B, 5.0 datagrams | 3,826 B, 6.0 datagrams | +1,200 B, +1 |
| Down, full | 2,012 B, 3.1 datagrams | 3,212 B, 4.1 datagrams | +1,200 B, +1 |
| Up, resumed | 2,608 B, 4.3 datagrams | 3,806 B, 5.2 datagrams | +1,198 B, +1 |
| Down, resumed | 2,014 B, 3.2 datagrams | 3,213 B, 4.2 datagrams | +1,199 B, +1 |
| A voice datagram afterwards (120-byte frame) | 149 B | 149 B | none |

- The hybrid adds 2.4 KB a connect in all (+52 %), full or resumed. A
  resumed connect costs the same bytes as a full one: QUIC pads every
  datagram that carries an Initial packet to 1,200 bytes, which hides the
  certificates the resumed one leaves out.
- **The device's first flight takes two Initial packets instead of
  one,** and the relay's answer one packet more.
- **After the handshake nothing changes.** The packet protection does not
  depend on the key exchange.
- In a storm of 30,000 devices reconnecting once, that is about 72 MB
  more in all.
- ML-KEM-768 alone, without P-256, would save nothing on the wire: the
  padding takes up P-256's 65 bytes.

### Connect time

From the device's first packet to its session, 1,000 to 5,000 devices,
16 at a time, P-256 and the hybrid in turn, 3 runs each (µs):

| Link | P-256 p50 | Hybrid p50 | P-256 mean | Hybrid mean |
|---|---|---|---|---|
| Loopback, full | 901 | 1,014 | 949 | 1,060 |
| Loopback, resumed | 1,143 | 1,235 | 1,254 | 1,355 |
| 80 ms round trip, full | 82,954 | 83,308 | 83,229 | 83,781 |
| 80 ms round trip, resumed | 82,873 | 82,989 | 83,243 | 83,429 |
| 80 ms, 2 % loss, full | 82,636 | 82,816 | 120,393 | 126,302 |
| 80 ms, 2 % loss, resumed | 82,187 | 82,345 | 124,940 | 124,769 |
| 80 ms, 5 % loss, full | 82,677 | 82,873 | 181,521 | 191,367 |
| 80 ms, 5 % loss, resumed | 82,176 | 82,379 | 195,047 | 183,250 |

- **On a working link, no difference:** a connect takes one round trip
  and a little more either way. The hybrid's extra computing, about
  0.1 ms, vanishes in it.
- **On a lossy link the median is the same and the tail a little
  longer.** With one more datagram each way, about twice as many packets
  are lost (2 % loss: 38 against 20 a thousand connects; 5 %: 101 against
  54), so a few more connects wait for a retransmission. The mean of a
  full connect is 5 % longer; the slowest of a thousand took a
  retransmission timeout or two more (5.65 s against 2.17 s at 5 %).
  p99 was about 1.17 s either way: one lost packet and the first
  retransmission.
- Both ends here were quinn. A device's own stack has its own timers,
  and a device that computes ML-KEM in software adds its own time to
  every connect: measure it on the device.

### CPU a connect

The relay's CPU for a device's handshake:

| Where | P-256 | Hybrid | Difference |
|---|---|---|---|
| One Graviton4 core, 1,500 connects a second, with device certificates | 389 µs | 418 µs | +29 µs (+7.5 %) |
| Loopback, full handshake | 253 µs | 268 µs | +6 % |
| Loopback, resumed | 216 µs | 225 µs | +4 % |
| Idle devices, 10,000, session only | 131 µs | 148 µs | +13 % |
| Idle devices, 10,000, with a waiting SUBSCRIBE | 164 µs | 177 µs | +8 % |

The Graviton4 row was measured on 16 December 2026 with a trial build,
before the present copies of quinn and rustls, and not since. By
calculation it comes to about 2,570 connects a second on one core with
P-256 and 2,390 with the hybrid. Pushed beyond that, at 20,000 connects a
second, the core took about 2,730 and 2,490 a second, 9 % fewer, and many
handshakes ran past the device's 10 s.

### Memory

What a connected device keeps at the relay, 10,000 idle devices without
certificates:

| | P-256 | Hybrid | Difference |
|---|---|---|---|
| Session only | 25.08 KB | 25.17 KB | +0.09 KB |
| With a waiting SUBSCRIBE | 32.58 KB | 32.67 KB | +0.09 KB |

The hybrid first cost 5.9 KB a device, kept for the session's life:
buffers the larger handshake had filled. With our copies of quinn and
rustls, which keep none of them after the handshake, it costs 0.09 KB
([below](#what-was-changed-to-make-it-cheap)). Devices that show a
certificate each keep more: 37.0 KB on P-256 and 38.7 KB on the hybrid
with a waiting SUBSCRIBE, measured before the change to rustls and not
since.

### A reconnect storm

30,000 idle devices with certificates on one relay core; the relay
restarted. The devices come back by their own rule: a random wait over
a window that starts at 5 s and doubles up to 60 s. 3 runs each.

| | P-256 | Hybrid | Difference |
|---|---|---|---|
| Restart (SIGTERM): half back | 4.3 s | 5.3 s | +1.0 s |
| 90 % back | 10.5 s | 11.6 s | +1.1 s |
| 99 % back | 17.9 s | 19.9 s | +2.0 s |
| All back | 41.9 s | 43.0 s | within the spread |
| Tries that failed | 14,047 | 15,766 | +12 % |
| Relay CPU a device back | 311 µs | 333 µs | +7 % |
| Crash (SIGKILL): half, 90 %, 99 %, all back | 91.0, 96.2, 100.4, 105.5 s | 89.9, 95.1, 99.3, 105.5 s | none |
| Relay CPU a device back | 343 µs | 365 µs | +6 % |

- **When every device comes at once, the bulk is about a second later.**
  The core is full either way for the first seconds; each handshake
  costs it about 7 % more, so it gets through fewer, refuses more at its
  limit of handshakes in progress, and those devices wait longer.
- **The last device is not later:** the devices' own windows set the
  tail, not the relay.
- **After a crash, nothing in time:** the devices notice it over their
  keep-alive, so the core never fills.

### Running calls

2,000 calls (4,000 voice legs, a 120-byte frame every 20 ms each way,
about 400,000 datagrams a second into the relay) for 60 s over 6,000
connected devices, a relay on 4 cores, 3 runs:

| | P-256 | Hybrid | Difference |
|---|---|---|---|
| Relay CPU during the calls | 2.199 cores | 2.209 cores | +0.5 % |
| Relay CPU a datagram | 5.51 µs | 5.53 µs | +0.4 % |
| Delivered, each way | 100.00 % | 100.00 % | |
| Delay up, p50 / p99 | 0.75 / 3.79 ms | 0.68 / 3.47 ms | within the spread |
| Delay down, p50 / p99 | 1.02 / 4.86 ms | 0.95 / 4.55 ms | within the spread |

- **No traffic more:** a call opens no connection, and its packets are
  the same size.
- **CPU: none more here, about 5 % in another test.** In the voice test of
  one core with 4,000 devices a datagram cost 4.39 µs on hybrid sessions and
  4.18 µs on P-256 (18 December 2026, medians of 5 runs whose ranges do not
  overlap). With 1,000 devices the runs of one kind differ more than the two
  kinds do. The cause is not known. What rustls kept of the larger handshake
  was suspected, but the difference stayed after the change that lets it go.

### The director

1,000 relay cores reporting every second, 2,000 askers, each on a new
connection, 8 at a time, 5 runs:

| | Asker on P-256 | Asker on the hybrid | Difference |
|---|---|---|---|
| Director CPU an answer | 137.5 µs | 155.2 µs | +18 µs (+13 %) |
| Time to an answer, p50 | 1.11 ms | 1.32 ms | +0.2 ms |
| Time to an answer, p99 | 2.23 ms | 2.73 ms | +0.5 ms |

- A device on P-256 costs the director what it did before the hybrid.
- The relays' reports run on hybrid sessions. In four series they cost
  the director 3 to 14 µs more a report than on P-256 sessions: at 200
  reports a second, 0.1 to 0.3 % of a core. Ten runs of one build
  varied from 43 to 63 µs a report, so that difference is within this
  tool's spread.

### The location server

One lookup connection, 1,000,000 devices known, 5 runs:

| Lookups in flight | X25519 session | Hybrid session |
|---|---|---|
| 1: server CPU a lookup | 19.45 µs | 19.35 µs |
| 1: p50 / p99 | 52 / 76 µs | 52 / 75 µs |
| 64: server CPU a lookup | 1.69 µs | 1.66 µs |
| 64: p50 / p99 | 141 / 261 µs | 137 / 264 µs |

The key exchange is paid once a connection, and an asker keeps one
connection. The issuer's door has no load test; its handshake is the
same work as the director's, and it takes at most 100 connections a
second by default.

## What was changed to make it cheap

At first a hybrid session kept 5.9 KB more at the relay than a P-256
one. The handshake's larger messages had grown buffers that quinn and
rustls kept for the connection's whole life:

- **quinn's send buffer,** sized for the largest burst a connection ever
  sent: the relay's first answer, 11 packets with the hybrid.
- **rustls's input buffer,** grown to the handshake's largest flight,
  about 2,200 bytes with the hybrid; its list of message spans (640
  bytes) and its queue of messages to send (128 bytes).

Our copy of quinn has no send buffer for a connection any more: a few serve
all connections of an endpoint. Our copy of rustls lets its own go after the
handshake ([vendor/README.md](../../../vendor/README.md)). This saved memory with
the classical exchange too: a device keeps 20 to 25 % less with the quinn
changes (measured with X25519), and on P-256 1.3 KB less again with the
rustls change.

## How it was measured

- Docker on a laptop (15 CPUs given to Docker), one container,
  loopback, unless said otherwise. On loopback the seconds and microseconds are this
  machine's; the differences between P-256 and the hybrid are what
  carries over.
- CPU a connect on AWS: a relay with one core on an r8g.xlarge
  (Graviton4), pinned, the load on an r8g.4xlarge.
- P-256 and the hybrid alternated in every case, against the same program
  (but for the location server, as said above), so that a change in the
  machine's load falls on both.
- The tools, all in `tools/`:
  - `moqt-idle-load`: memory, CPU a connect, the storm, the calls;
  - `device-handshake-bench`: bytes, connect time, loss with `tc netem`,
    CPU of a full and a resumed handshake on loopback;
  - `moqt-relay-load`: CPU a datagram;
  - `director-load`: the director;
  - `moqt-location-load`: the location server.
- Each but `moqt-location-load` takes `--key-exchange` for what its
  devices or askers offer: `p256` by default, as devices offer today, or
  `hybrid-or-p256`.
