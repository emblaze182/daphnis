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

The fourth is for a connection between two relays, which carries calls and
must be found again at once when its line is back; nothing changes for a
connection that does not ask for it (`Connection::set_probe_every`):

- a peer that does not answer is probed at least that often, or every two
  round trips if that is longer. RFC 9002, 6.2.1, has the wait doubled each
  time without a limit, so after a break of 10 s the path is found up to
  10 s late. **This departs from a MUST of the RFC**, for the sake of two
  small packets each half second on a line between two servers;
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

Our own changes, not proposed upstream: they shrink what quinn keeps for
each connection, which a relay with many idle connections pays once per
connection. Find them with `grep -rn "daphnis:" vendor/quinn`. The copy
leaves out the crate's examples, benches and integration tests (its
`examples/`, `benches/` and `tests/` folders), and its manifest no longer
names them as targets. Its unit tests, `src/tests.rs`, are kept, with the
dev-dependencies they need; they are not built with the workspace.

- `src/connection.rs`: one send buffer per thread, shared by the
  connections driven on it, in place of one per connection. A transmit is
  built in it and sent at once; one that must wait for the socket is
  copied into its connection until it went. A buffer per connection kept
  the size of its largest burst, the handshake's, for the connection's
  whole life.
- `src/events.rs`, used in `src/endpoint.rs` and `src/connection.rs`: the
  events the endpoint passes to a connection go through a queue of our
  own, in place of an unbounded tokio channel, which took a block of 32
  events, 6,688 bytes, at once for the connection's whole life. The queue
  takes room as events come, and an emptied one keeps room for four. It
  needs only `std`, so its tests run with the workspace, from
  `crates/moqt-quic/tests/quinn_events.rs`. A connection's driver takes
  at most 160 events at a time and then yields, as tokio's channel made
  it do through the task's budget.
- `src/connection.rs`: `send_datagram_until`, `set_probe_every`, `ping` and
  `awaits_answer` pass on what our `quinn-proto` offers.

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
