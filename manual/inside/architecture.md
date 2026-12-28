# Inside: how the code is built

For someone who reads or changes the code. Each crate's own documentation
(its `lib.rs`) says more; this page is the map.

## Crates

| Crate | Holds | Depends on |
|---|---|---|
| `moqt` | The MoQT wire format of draft 23, with no I/O: control messages, object datagrams, subgroup and fetch streams, the session's rules (request IDs, SETUP, GOAWAY), and our own extensions | nothing of ours |
| `moqt-quic` | A MoQT session over one QUIC connection, as requester and responder; the TLS and QUIC configurations, key exchanges and certificate swaps; the shared port for several cores; stateless resets; the NAT probe; options from the command line and TOML | `moqt`, `device-auth` |
| `device-auth` | Who a peer is: names and roles from certificates, the network's name, scopes of relays below | |
| `moqt-location` | The location service (the table, pushes, lookups, the `location-server` program); the SETUP options of devices and relays; enrollment and renewal for the requester's side | `moqt`, `moqt-quic`, `device-auth` |
| `moqt-relay` | The relay and the `moqt-relay` program: sessions, tracks, rules, links up, peers, fetch and cache, draining, discovery, the cores' shared register | all of the above, `director` |
| `director` | The director and its program; the state, times and directors tracks; asking a director | `moqt-quic`, `moqt-location`, `device-auth` |
| `issuer` | The certificate services and the `issuer` program: the factory CA, the working issuer, the door, codes, renewals, status and blocking | `moqt`, `moqt-quic`, `moqt-location`, `device-auth` |

`tools/` holds the load tools ([Tools](tools.md)); `fuzz/` the fuzz targets;
`vendor/` the changed copies of `quinn`, `quinn-proto` and `rustls`.

## One relay, one core

A relay runs on one thread, inside a Tokio `LocalSet`, with all its state on
that thread and no locks. Its state is one `Hub`: the sessions, the tracks
and their subscribers, the waiting subscriptions, the rules, the links up,
the peers, the counters. Every session is a task on the same thread; they
share the hub through `Rc` and `RefCell`, never across threads. A session's
task sleeps while voice passes: one task of our `quinn` copy drives all
connections of an endpoint, and one task of the relay passes the datagrams of
all sessions on.

`--cores N` runs N such relays, one a pinned thread, all on one UDP port. A
small classic BPF program in the kernel hands each packet to its core by the
first byte of the connection ID (`moqt_quic::shared_port`). The cores share
two things, neither touched on a packet's way: the register of verified
devices (`moqt_relay::cores`), behind one lock, used only when a device
connects or leaves, so a device back on another core ends its old session; and
the certificate the relay shows, swapped for all of them at a renewal. A core
that looks devices up (`--lookup`) reaches those of another core as a peer,
over QUIC, like another core relay; without lookups it does not reach them.

### The relay's files

All of them work on the one `Hub` in `lib.rs`. In `crates/moqt-relay/src/`:

| File | Holds |
|---|---|
| `lib.rs` | What the relay does, its limits and counters, the `Hub`, starting and stopping |
| `tracks.rs` | The tracks, their subscribers and those who wait: the data, and what keeps its parts in step |
| `sessions.rs` | A connection from the handshake to its end: requests, streams, datagrams |
| `identity.rs` | Who a session is by its certificate, and what it may ask for |
| `rules.rs` | The rules on the name tree and the scopes of relays below |
| `subscribe.rs` | Subscriptions, both ways: joining a track here, subscribing where its publisher is |
| `publish.rs` | PUBLISH and PUBLISH_NAMESPACE, and the sessions that watch for them |
| `streams.rs` | The hot path: datagrams and subgroup streams to the subscribers |
| `fetch.rs` | FETCH and the cache |
| `follow.rs` | A device's tracks when it leaves, goes silent or turns up elsewhere |
| `moves.rs` | Moving live tracks to another session, make before break |
| `uplinks.rs` | The links to the relay above: holding, judging, hopping |
| `links.rs` | The rules those links are judged by |
| `peers.rs` | The other core relays: finding a device there, asking them for what is watched here |
| `below.rs` | The location feed: devices here and at the relays below |
| `directors.rs` | Reports to the directors, and links taken from their answers |
| `drain.rs` | Sending sessions elsewhere before maintenance |
| `discovery.rs`, `probe.rs` | Answers to devices looking for a local relay, and to NAT probes |
| `cores.rs`, `turns.rs`, `renewal.rs` | The cores' shared register, tasks that take turns, the certificate's renewal |
| `tests.rs` | The tests that look inside |

## What happens to a datagram

1. quinn's driver reads a batch from the socket, gives each packet to its
   connection, and puts the DATAGRAM frames of all of them in one pool, each
   with its session's number.
2. The relay's reader takes what is in the pool. For each it reads the object
   datagram's header and finds the track by its alias. Before a track ends,
   what still waits in the pool is passed on.
3. It writes the header once with the alias its subscribers know (every
   subscriber of a track gets the same alias) and hands the same bytes to each
   live subscriber's connection, without waiting. What a connection cannot
   send yet waits in its send buffer, 1 MiB; when that is full, the oldest are
   dropped, and quinn does not say so, so they are not counted.
4. The driver collects what all these connections have to send and hands it to
   the kernel, on Linux up to 16 sends in one system call.

That is about 3 to 5 µs of one busy core on a desktop machine, and was 7.5 to
13 µs on a cloud server's core before one task drove all connections
([Capacity](../overview/capacity.md)).

Subgroup streams go one stream per subscriber, each object checked and passed
on as sent. A subscriber that cannot take a stream at once loses that stream,
so it delays nobody else.

## Tracks and subscriptions

- The first subscriber of a track makes one SUBSCRIBE toward its publisher
  (a local session, the relay above, or a peer found by a lookup); later
  subscribers join it.
- A SUBSCRIBE with a rendezvous timeout waits for a publisher. An idle
  device holds one. It is held at each relay above too, and a core relay that
  looks devices up makes one lookup for it.
- A track ends when its publisher ends it or its last subscriber leaves. A
  publisher that goes away leaves its subscribers GOING_AWAY, and those who
  asked to wait keep waiting while the track is looked for anew, each for as
  long as it asked, and are told GOING_AWAY then. One search runs for a track,
  as long as any of them waits, and ends with the track. A relay
  found next may be behind the source that went; for the drain time, what
  passed already is not passed again. A publisher found next starts a
  publication of its own, taken as it comes.
- Requests from a peer core relay are never passed on, and nothing that came
  from above goes back up, so nothing loops.

## Memory

Sizes of the structures kept per connection are asserted in tests
(`crates/moqt-quic/tests/footprint.rs`): the pair of QUIC connections and
sessions one device costs, client and server together, must stay under a
bound, so a change that grows it fails a test. The relay keeps about 23.5 KB a
device that holds no subscription and 31 KB with a waiting one, measured with
10,000 devices. The structures held many times over (a relay's tracks and
their subscribers, the location table's parts and entries) have their sizes
asserted in the code as measured on 64 bits; a 32-bit build, smaller, is
checked only not to grow past them, so nothing about 64 bits gives way to it.

## Timing and order

Nothing in a relay waits on another session: a slow subscriber gets its
datagrams late and then loses the oldest, or loses streams, a slow peer holds up
only what it serves, a location server that falls behind gets a new snapshot.
Work over very many devices, such as a whole location list that is sent, taken
or dropped, is done in portions, and everything else on the thread has its turn
after each. The requests of a relay below, thousands on one session and a task
each, have one turn together (`turns.rs`): when its link closes they all wake at
once, and voice does not wait behind them. The relay also has the system's
allocator (glibc's) join small pieces of freed memory at once; left alone, it
joins them all in one go some time later, which took 30 ms after a million
devices had gone.
QUIC keeps no order between streams, so a track's first stream can come before
the SUBSCRIBE_OK that names its alias. While a session still owes the relay an
answer, a stream with an alias nobody knows is held for it, 10 s at most;
otherwise it is cancelled at once.
Timers (wind-down before a certificate ends, drain pacing, hop decisions,
reconnects) run as tasks on the same thread.

## Programs

Each program (`moqt-relay`, `location-server`, `director`, `issuer`) is a thin
`main` that reads its options, builds the library's objects and runs them.
Options come from the command line or a TOML file given with `-f`
(`moqt_quic::options`). A panic anywhere stops the core or the program at
once (`moqt_quic::panics`), never a task alone, so no half-broken state
lives on.
