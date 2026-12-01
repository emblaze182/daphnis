#!/bin/sh
# Devices finding a local relay over IPv6. The build container's
# loopback carries IPv4 multicast but not IPv6, so this makes a dummy
# interface that carries both, and runs the tests and measurements marked
# ignored. Runs inside the build container (NET_ADMIN), through
# ./run discovery-test.
set -eu

ip link add rsd0 type dummy 2>/dev/null || true
ip link set rsd0 multicast on up
ip addr add 10.99.0.1/24 dev rsd0 2>/dev/null || true
# The interface's IPv6 link-local address must pass duplicate detection.
tries=0
until ip -6 addr show dev rsd0 scope link | grep -q inet6 &&
  ! ip -6 addr show dev rsd0 | grep -q tentative; do
  tries=$((tries + 1))
  [ "$tries" -lt 100 ] || { echo "no IPv6 link-local address on rsd0" >&2; exit 1; }
  sleep 0.1
done
DISCOVERY_V6_INDEX=$(cat /sys/class/net/rsd0/ifindex)
export DISCOVERY_V6_INDEX
cargo test --offline --locked --release -p moqt-relay --test discovery -- --ignored --nocapture --test-threads 1
cargo test --offline --locked --release -p moqt-relay --lib discovery -- --ignored --nocapture
