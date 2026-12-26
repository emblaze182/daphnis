# Patched dependencies

Copies of published crates with changes no release has, used through
`[patch.crates-io]` in the workspace `Cargo.toml`. Each keeps its own
licence files. A copy is dropped as soon as a release of its crate has
its changes.

cargo-deny checks only what comes from a registry and passes over a crate
used from a folder, whatever its version. So `./run lint` also runs
`scripts/advisories-of-copies.sh`, which checks the published crate of
each copy's version against the advisories. A copy does not follow new
releases by itself: each is taken by hand, with our changes carried over.

## quinn-proto 0.11.19

Licence: MIT OR Apache-2.0 (unchanged).

Four changes, one from upstream and three of our own.

The first, in `src/frame.rs`, `Iter::try_next`: a run of PADDING bytes
is read as one frame instead of one frame per zero byte. It is the
change of upstream commit `0f9432f` ("quinn-proto: Decode a run of
PADDING bytes as one frame"), which is merged in quinn's main branch
and in no release yet.

QUIC pads a client's first packets to 1,200 bytes (RFC 9000 14.1).
Reading every zero byte as a frame, with a variable-length integer
decode each, was about a fifth of the relay's CPU per connect. PADDING
frames carry nothing and are not ack-eliciting, so reading a run as one
changes nothing else.

Find the change with `grep -n "upstream 0f9432f" -r vendor/`.

The second passes the level on that each piece of the handshake came at
(Initial, Handshake or after it): `crypto::Session::read_handshake` takes
the packet number space, `src/connection/mod.rs` gives it, and
`src/crypto/rustls.rs` hands it to rustls's `read_hs_in_space`, new in
rustls 0.23.47, in place of `read_hs`, which is deprecated since. With it
rustls refuses a handshake message begun at one level and ended at the
next; without it such a message was taken
(`crates/moqt-quic/tests/handshake_levels.rs`). quinn's main branch still
called `read_hs` on 18 December 2026. Find it with
`grep -rn "daphnis:" vendor/quinn-proto`; the same mark is on two small
things around it, `SpaceId` made public and a deprecation allowed, and on
the two changes below.

The third gives a datagram a time after which it is not sent any more
(`Datagrams::send_until`, `DatagramState::drop_late`). Upstream keeps what
cannot be sent, on a path gone dark or a full one, and sends it once it can,
oldest first: voice seconds old, before any that is new. A datagram grows by
16 bytes while it waits.

The fourth is for the connections of a relay, which carry calls and must be
found again at once when their line is back; nothing changes for a
connection that does not ask for it (`Connection::set_probe_every`):

- a peer that does not answer is probed at least that often, or every two
  round trips if that is longer. RFC 9002, 6.2.1, has the wait doubled each
  time without a limit, so after a break of 10 s the path is found up to
  10 s late. Between two probes a full congestion window holds back whole
  packets, acknowledgements too, so the peer hears nothing. **This departs from
  a MUST of the RFC**, for the sake of two small packets each half second on
  a line between two relays, and each second to a device or a server;
- the first answer after such a silence is not taken for a round-trip time:
  it may be to a packet from before the break, and tells how long that was;

and `Connection::awaits_answer` says whether anything sent still waits to be
acknowledged, which tells a silent peer from one with nothing to say.

Once a `quinn-proto` release contains the first two, the last two remain:
carry them over, or drop them if upstream has its own by then. Its own unit
tests, with ours, are not built with the workspace, as they need crates of
their own: run `cargo test --lib` in a copy of this folder when it changes.

`moqt-quic` turns on the crate's feature `__rustls-post-quantum-test`,
which adds the key exchange a handshake chose to its handshake data
(`negotiated_key_exchange_group`); the relay counts its handshakes by
it. The feature's name marks it as upstream's own, for its tests: on
any update, check that the field is still there, or that a release has
made it public. With the feature on, the handshake data panics if it is
asked for while a server waits for the key share it asked again for:
read it only from a connection that is up, as `moqt_quic::key_exchange`
says.

## quinn 0.11.12

Licence: MIT OR Apache-2.0 (unchanged).

Our own changes, not proposed upstream: one task drives all connections of
an endpoint, in place of a task for each, and a connection at rest keeps
little. Find them with `grep -rn "daphnis:" vendor/quinn`. The copy
leaves out the crate's examples, benches and integration tests (its
`examples/`, `benches/` and `tests/` folders), and its manifest no longer
names them as targets. Its unit tests, `src/tests.rs`, are kept, with the
dev-dependencies they need; they are not built with the workspace.

- `src/endpoint.rs`, `EndpointDriver`: it takes turns. Each turn reads a
  batch from the socket and gives the packets to their connections. Then it
  looks once at each connection that got a packet, whose timer is due, or
  that the application did something with: what it has to send, its timer,
  what the application is to hear. Upstream, each connection is a task that
  the endpoint wakes through a channel, with a timer and a handle on the
  socket of its own. A turn looks at 256 connections at
  most, and a connection stops sending after about 20 datagrams. All
  connections of an endpoint are so served by one thread at a time, their
  handshakes included: a program that wants several threads gives each an
  endpoint of its own, as a relay does.
- What the connections send in a turn is collected, 16 transmits at a
  time, and handed to the socket together. What a full socket does not
  take stays there and goes first; meanwhile packets are still read and
  timers still run. Answers of the endpoint itself, such as a refusal or a
  Retry, are sent at once, and dropped if the socket is full, as upstream.
- `src/connection.rs` has no driver any more: whatever the application does
  that the driver has to act on puts the connection on the driver's list,
  once, and wakes the driver if it rests. The locks are taken in one order:
  endpoint, connection, then the list or a pool.
- `src/mutex.rs` and `EndpointInner::state`: a lock is taken also after a
  panic of whoever held it. A panic in the driver so ends its connections;
  a second one, while they are told, would end the process.
- `src/wheel.rs`: the timers of all connections, in buckets of a
  millisecond, 24 bytes a connection. It needs only `std`, so its tests run
  with the workspace, from `crates/moqt-quic/tests/quinn_wheel.rs`.
- `src/pool.rs`, `Connection::pool_datagrams`: the datagrams of many
  connections go to one `DatagramPool`, each with the number its connection
  was given, and one task reads them all. A pool nobody reads keeps 16,384
  and drops what comes after. The tasks that streams wake may have their
  turn before the reader: one that ends what datagrams belong to calls
  `DatagramPool::take` first.
- `src/runtime.rs`, `Runtime::come_back`: how a driver with more to do
  lets others go first. With tokio it is `yield_now`: a task that wakes
  itself is polled again up to 61 times before the thread's main future.
- Gone with the task of each connection: its tracing span, `drive`, and
  upstream's `src/work_limiter.rs`.
- `src/connection.rs`: `send_datagram_until`, `set_probe_every`, `ping` and
  `awaits_answer` pass on what our `quinn-proto` offers.
- `src/runtime.rs`, `AsyncUdpSocket::try_send_many`: many datagrams, to
  any addresses, in one call. By itself it is a loop over `try_send`; on
  Linux `src/runtime/tokio.rs` hands the kernel up to 64 at once
  (`sendmmsg`, for which `libc` is a dependency there), with all that
  quinn-udp's own send says of each. What the kernel refuses goes to
  quinn-udp's send, whose handling of errors stays the only one: when
  quinn-udp is updated, compare what its `prepare_msg` writes. Its tests are
  in `crates/moqt-quic/tests/send_many.rs`.

When quinn is updated, carry these changes over or drop them, and measure
`crates/moqt-quic/tests/footprint.rs` before and after.

## rustls 0.23.49

Licence: Apache-2.0 OR ISC OR MIT (unchanged).

Our own changes, not proposed upstream: what rustls keeps of a QUIC
handshake once it is done. Find them with `grep -rn "daphnis:"
vendor/rustls`. The copy leaves out the crate's example, benches and
readme, and its manifest no longer names the example and benches as
targets. Its unit tests need test data the published crate does not
carry; they are not built with the workspace.

- `src/quic.rs`, `read_hs`: once the handshake is done and nothing
  waits in them, the input buffer and the handshake deframer's list of
  message spans are let go. The buffer grew to the handshake's largest
  flight, about 2,200 bytes with a post-quantum key share; the list is
  made with room for 16 spans, 640 bytes. A ticket that comes after the
  handshake takes a little room of its own, let go in turn.
- `src/quic.rs`, `write_hs`: the queue of handshake messages to send,
  emptied after the handshake, lets go of its room (128 bytes).
- `src/msgs/deframer/handshake.rs`: `HandshakeDeframer::let_go`, used
  above.
- `src/crypto/mod.rs`: a compiler warning allowed that comes only where
  TLS 1.2 is not built in.

When rustls is updated, carry these changes over or drop them, and
measure `crates/moqt-quic/tests/footprint.rs` before and after.
