#!/bin/sh
# Measures how QUIC handshakes scale. Runs inside the build container, through
# ./run buffer-test.
#   buffers: varies UDP buffer size and handshakes in flight.
#   scale:   varies server cores and sockets, with clients on the other cores.
set -eu

MODE="${1:-all}"
CONNECTIONS="${2:-20000}"

cargo build --release -q -p quic-idle
BIN=/target/release/quic-idle
LAST_CORE=$(($(nproc) - 1))
echo "connections=$CONNECTIONS cores=$(nproc)"

if [ "$MODE" = buffers ] || [ "$MODE" = all ]; then
  for buffer in 0 1048576 4194304 16777216 67108864; do
    for in_flight in 4 16 64 256 1024 4096; do
      $BIN --count "$CONNECTIONS" --window 0 --concurrency "$in_flight" --buffer "$buffer"
    done
  done
fi

if [ "$MODE" = scale ] || [ "$MODE" = all ]; then
  BUFFER=16777216
  # One server socket, with one and then many client sockets, shows which side
  # holds the limit.
  for clients in 1 8; do
    taskset -c "8-$LAST_CORE" $BIN --count "$CONNECTIONS" --window 0 --concurrency 256 \
      --buffer "$BUFFER" --server-cores 8 --server-sockets 1 --client-sockets "$clients"
  done
  # One server socket per core. Clients keep at least 8 cores of their own, and
  # use many sockets, as the kernel spreads clients among server sockets by address.
  for cores in 1 2 4 8; do
    in_flight=$((cores * 256))
    taskset -c "8-$LAST_CORE" $BIN --count "$CONNECTIONS" --window 0 --concurrency "$in_flight" \
      --buffer "$BUFFER" --server-cores "$cores" --server-sockets "$cores" --client-sockets 256
  done
fi
