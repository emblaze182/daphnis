#!/bin/sh
# Where one MoQT relay core spends its time under voice load. Runs inside
# the build container with the PERFMON capability, through
# ./run moqt-profile. The load tool is built with line tables and frame
# pointers into its own target folder, and only the relay's thread
# (relay-0) is reported. User space only: time inside the kernel shows as
# the system call that entered it. Sampling starts after DELAY_MS, so the
# handshakes at the start and the warm-up are left out.
set -eu

DEVICES=${DEVICES:-4000}
DEVICE_THREADS=${DEVICE_THREADS:-4}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-10}
DELAY_MS=${DELAY_MS:-5000}
OUT=/target/profile

CARGO_TARGET_DIR=$OUT CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  RUSTFLAGS="-C force-frame-pointers=yes" \
  cargo build --release -q -p moqt-relay-load

perf record -q -F 1999 -g -D "$DELAY_MS" -o "$OUT/perf.data" -- \
  "$OUT/release/moqt-relay-load" --devices "$DEVICES" --device-threads "$DEVICE_THREADS" \
  --subscribers 1 --seconds "$SECONDS_PER_RUN" | grep '^RESULT'

echo
R="perf report -q -i $OUT/perf.data --comms relay-0 --no-children --percentage relative -g none --stdio"
echo "Relay thread, by component (share of the relay thread's samples):"
$R --sort symbol 2>/dev/null | grep "%" | awk '{
  p = $1; sub(/%/, "", p); $1 = ""; s = $0; c = "other"
  if (s ~ /\[k\]/) c = "kernel"
  else if (s ~ /quinn_proto/) c = "quinn-proto (QUIC)"
  else if (s ~ /quinn::/) c = "quinn (async glue)"
  else if (s ~ /ring_core|ring::|rustls/) c = "crypto (ring, rustls)"
  else if (s ~ /tokio/) c = "tokio"
  else if (s ~ /moqt/) c = "ours (moqt crates)"
  else if (s ~ /malloc|free|memcpy|memmove|memset|_int_|__aarch64|realloc/) c = "libc: memory, copies, atomics"
  else if (s ~ /sendmsg|recvmsg|recvmmsg|syscall/) c = "system call stubs"
  t[c] += p
} END { for (c in t) printf "%6.2f%%  %s\n", t[c], c }' | sort -rn
echo
echo "Relay thread, top functions:"
$R --sort symbol 2>/dev/null | grep "%" | head -30 | cut -c1-150
