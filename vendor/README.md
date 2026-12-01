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
