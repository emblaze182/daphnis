# Patched dependencies

Copies of published crates with a change that is not in a release yet,
used through `[patch.crates-io]` in the workspace `Cargo.toml`. Each
keeps its own licence files. A copy is dropped as soon as a release of
its crate has the change.

## quinn-proto 0.11.19

Licence: MIT OR Apache-2.0 (unchanged).

One change, in `src/frame.rs`, `Iter::try_next`: a run of PADDING bytes
is read as one frame instead of one frame per zero byte. It is the
change of upstream commit `0f9432f` ("quinn-proto: Decode a run of
PADDING bytes as one frame"), which is merged in quinn's main branch
and in no release yet.

QUIC pads a client's first packets to 1,200 bytes (RFC 9000 14.1).
Reading every zero byte as a frame, with a variable-length integer
decode each, was about a fifth of the relay's CPU per connect. PADDING
frames carry nothing and are not ack-eliciting, so reading a run as one
changes nothing else.

Find the change with `grep -n "upstream 0f9432f" -r vendor/`. Once a
`quinn-proto` release contains it, update `quinn` and delete this copy
and the `[patch.crates-io]` entry.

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

When quinn is updated, carry these changes over or drop them, and measure
`crates/moqt-quic/tests/footprint.rs` before and after.
