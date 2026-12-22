# Every counter

What each program prints about itself. Counters marked "now" are current
values; the others count up from the start.

## The relay

With `--stats SECONDS`, the relay prints `Stats { … }` every period: with one
core one line, then one `LinkStatus` line for each link to a relay above it
holds, connected or not; with several cores one line per core (`core N: Stats { … }`) and no link
lines.

**Sessions and tracks**

| Counter | Meaning |
|---|---|
| `sessions` | Sessions open now, of every kind |
| `devices` | Devices connected now |
| `tracks` | Tracks known now, with a publisher or waiting for one |
| `waiting` | Of those, tracks whose subscribers wait for a publisher |
| `namespaces` | Namespaces announced now |
| `located` | Devices and relays below on the location feed now |
| `redirected` | New sessions sent elsewhere by the soft limit (`--max-sessions`) |

**Objects**

| Counter | Meaning |
|---|---|
| `datagrams_in` | Datagrams received |
| `datagrams_out` | Datagrams sent, counted per subscriber |
| `datagrams_dropped` | Datagrams for no known track, too large for a subscriber's path, or for a connection already closed. Not counted: those pushed out of a slow subscriber's send buffer, or too old once they could be sent, and those that come while 16,384 already wait to be passed on |
| `streams_in` | Subgroup streams received |
| `streams_out` | Subgroup streams opened, counted per subscriber |
| `streams_dropped` | Subgroup streams a subscriber had no free stream for within 2 s, or lost for being too far behind |

**Connections**

| Counter | Meaning |
|---|---|
| `handshakes` | Handshakes in progress now |
| `handshakes_refused` | Connections refused because `--handshakes` were in progress |
| `handshakes_late` | Handshakes closed for not being done within `--handshake-within` |
| `handshakes_paced` | Connections refused for coming faster than `--handshakes-per-second` |
| `handshakes_hybrid`, `handshakes_p256` | Handshakes done with the post-quantum hybrid, and with P-256 alone, probes included |
| `probes`, `pongs`, `probes_refused` | NAT probes held now, pongs sent, probes refused (no device certificate, or one too many) |

**Devices and certificates**

| Counter | Meaning |
|---|---|
| `devices_verified` | Devices that showed a valid certificate |
| `devices_replaced` | Older sessions ended because the device connected again with a higher connect count |
| `devices_older` | Connects refused because a session of the device with the same or a higher count is here |
| `devices_moved` | New sessions of devices moving make before break, their older session kept until it carries no call |
| `devices_refused` | Sessions closed because their certificate does not back what they claim: none, another name, a role that may not do it, or a device name that is no namespace |
| `devices_ahead` | Devices closed because their connect count was too far ahead of the clock |
| `devices_ruled` | Verified devices whose requests the rules check now |
| `requests_outside` | Requests the rules do not allow, refused |
| `requests_revoked` | Running requests ended because changed rules no longer allow them |
| `sent_to_reconnect` | Sessions asked to reconnect as the certificate they were opened with ends |
| `closed_at_expiry` | Sessions closed as that certificate ended |

**Links up and moves**

| Counter | Meaning |
|---|---|
| `hops` | Moves from one link up to another, counted when the old link closes |
| `hops_unsettled` | Hops whose old link still carried tracks when it was closed |
| `duplicates_dropped` | Objects and streams that came over both links of a moving track, or again from the source a track found after its source went away, dropped the second time |
| `rerouted` | Tracks whose publisher went away, looked for anew with their subscribers kept |
| `taken_over` | Tracks that came, or were asked for, from a peer or the relay above and are now taken from a nearer publisher, as when a device moved here |
| `offered_after` | Tracks sent after a device offered again at its core relay. One that keeps rising is a track nobody there takes |
| `cut_off` | 1 while this relay tells those below it is cut off from the core |
| `reach_sent` | REACH messages sent |

**Relays below**

| Counter | Meaning |
|---|---|
| `relays_scoped` | Relays below connected now whose certificate says what they may serve |
| `relay_lines_outside` | Lines of their location feeds outside that, dropped |

**Draining and discovery**

| Counter | Meaning |
|---|---|
| `drained` | Devices sent elsewhere while the relay drains |
| `discovery_questions`, `discovery_answers`, `discovery_refused` | Local discovery: questions, answers sent, questions refused (short, malformed, or over the sender's limit) |

**Downloads**

| Counter | Meaning |
|---|---|
| `fetches` | FETCHes taken in hand |
| `fetches_forwarded` | Of those, forwarded as they were |
| `fetch_cache_hits` | Served from the cache |
| `fetch_fills` | Fills of the cache from upstream |
| `fetch_cache_bytes` | Bytes the cache holds now |
| `fetches_too_slow` | FETCHes reset because the device took nothing for 30 s |
| `fetch_turns_given_back` | Turns given back while a device took nothing, or the source brought nothing |

**A link up** (`LinkStatus`, one line each):

| Field | Meaning |
|---|---|
| `name` | The link: the address above, with `@LOCAL` where a local address was given; or the name, and `/core`, of a relay a director named |
| `up` | Connected, as standby or active |
| `active` | Carrying everything |
| `rtt`, `min_rtt` | Round-trip time now, and the least seen |
| `loss` | Share of packets lost in the last sample |
| `degrading` | Whether the last sample found it getting worse |
| `sent` | UDP datagrams sent on it so far |

**At the end of a drain** the relay prints how many devices it sent away, how
many were left, the relays below that had no other link, and the devices sent
away in calls.

## The location server

Every `--stats` seconds (10):

```
DirectoryStats { devices, changes, older_ignored, departures_ignored,
  snapshots, counts_ahead, dropped } reconnects=N moved=N
  closed_at_expiry=N handshakes_hybrid=N handshakes_p256=N
```

| Counter | Meaning |
|---|---|
| `devices` | Devices in the table now, those of other regions included |
| `changes` | Arrivals and departures received, snapshots included, also those ignored or refused |
| `older_ignored` | Arrivals ignored because a newer one was known |
| `departures_ignored` | Departures ignored because the device had moved on, or was not known |
| `snapshots` | Snapshots taken |
| `counts_ahead` | Arrivals refused for a connect count too far ahead. Should stay 0: anything else is a device with a clock far off, or a relay that lies |
| `dropped` | Devices dropped because their relay was lost or left them out of a snapshot, because another server's table no longer had them, or because they were last known in another region for a day |
| `reconnects` | Connections asked to reconnect, as the certificate they were opened with ends |
| `moved` | Relays' pushes that moved to a new session when asked, in time |
| `closed_at_expiry` | Sessions closed as their certificate ended |
| `handshakes_hybrid`, `handshakes_p256` | Handshakes by key exchange |

With `--fill-from`, once after its start: `filled from another location
server: N devices in T`, or `not filled from another location server within
90s: N devices known` ([A server that
starts](../running/relay/location-server-options.md#a-server-that-starts)).

With `--other-region`, each time one of them has told all it has: `told by
another region's location server at ADDRESS in T: N devices known`
([Other regions](../running/relay/location-server-options.md#other-regions)).

## The director

Once a minute, when they changed, `handshakes_hybrid=N handshakes_p256=N`. On
standard error, at most once a minute each: an address at its limit of
connections a minute, and the limit of connections a second reached. See
[Director](../running/relay/director.md).

## The issuer

`issuer status` prints how many names have a certificate and those that need a
look (`--all yes`: every one), and exits with 2 when anything does. `issuer
serve` prints its door's `handshakes_hybrid=N handshakes_p256=N` once a
minute, when they changed. See [Certificate
operations](../running/certificates/operations.md).
