#!/bin/sh
# Where a relay core spends the extra time of a full connect with a device
# certificate. Runs inside the build container with the PERFMON
# capability, through ./run device-cert-profile. The relay and the load
# tool are built with line tables and frame pointers into their own target
# folder. 10,000 devices connect, once without device checks and once with
# certificates; only the relay process is reported, as samples per
# connect, so the two can be compared function by function.
set -eu

DEVICES=${DEVICES:-10000}
OUT=/target/profile-cert

CARGO_TARGET_DIR=$OUT CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  RUSTFLAGS="-C force-frame-pointers=yes" \
  cargo build --release -q -p moqt-idle-load -p moqt-relay

for auth in 0 1; do
  perf record -q -F 4999 -g -o "$OUT/perf-$auth.data" -- \
    "$OUT/release/moqt-idle-load" --devices "$DEVICES" --auth "$auth" --located 1 \
    --window 1 --keepalive 10 --reach 1 2>/dev/null | grep '^RESULT' | cut -c1-160
done

for auth in 0 1; do
  echo
  echo "== certificates: $auth. Relay process, samples by function (self), top 40"
  perf report -q -i "$OUT/perf-$auth.data" --comms moqt-relay --no-children -n -g none \
    --sort symbol --stdio 2>/dev/null | grep "%" | head -40 | cut -c1-160
  echo "total relay samples: $(perf report -q -i "$OUT/perf-$auth.data" --comms moqt-relay --no-children -n -g none --sort comm --stdio 2>/dev/null | grep "%" | awk '{print $2}')"
done
