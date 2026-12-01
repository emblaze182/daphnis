#!/bin/sh
# Where one MoQT relay core saturates on voice (crates/moqt-relay): devices
# send one datagram every 20 ms, smooth, and one subscriber takes every
# device, as a telesto core would. Runs inside the build container,
# through ./run moqt-saturation. Every case runs REPEATS times, interleaved.
#
# The devices are spread over DEVICE_THREADS threads, so the load side is
# not the limit; its CPU is reported next to the relay's. A case is past
# saturation when the relay uses its whole core and less than all the
# voice arrives.
#
# RELAYS runs that many relays, each on its own thread, core and address
# (127.0.0.1, 127.0.0.2, ...) on the same port, sharing nothing; devices
# take them in turn and the subscriber holds a session to each.
#
# SHARED_PORT=1 puts them on one address and port instead, packets
# delivered by connection ID; SHARED_PORT="0 1" runs both in each
# pass, one after the other, and the summary shows them apart.
set -eu

REPEATS=${REPEATS:-3}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-5}
DEVICE_THREADS=${DEVICE_THREADS:-4}
RELAYS=${RELAYS:-1}
SHARED_PORT=${SHARED_PORT:-0}
RAW=/target/moqt-saturation-raw.txt

cargo build --release -q -p moqt-relay-load
BIN=/target/release/moqt-relay-load

: > "$RAW"
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  for devices in ${DEVICES:-3000 4000 4500 5000 5500 6000 8000}; do
    for shared in $SHARED_PORT; do
      echo "pass $pass/$REPEATS: $devices devices, $RELAYS relays, shared port $shared" >&2
      timeout $((SECONDS_PER_RUN + 300)) $BIN --devices "$devices" --subscribers 1 --relays "$RELAYS" \
        --shared-port "$shared" --device-threads "$DEVICE_THREADS" --seconds "$SECONDS_PER_RUN" |
        grep '^RESULT' >> "$RAW" || echo "FAILED or timed out: $devices devices, shared port $shared" >&2
    done
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
echo "devices shared_port runs | datagrams in per s | relay CPU (cores, all relays) | us per datagram in | delivered (worst) | latency p50 ms | p99 ms | device threads CPU | subscriber CPU"
awk '
function field(name,   i, pair) {
  for (i = 2; i <= NF; i++) { split($i, pair, "="); if (pair[1] == name) return pair[2] }
  return ""
}
function median(values, count,   i, j, t, sorted) {
  for (i = 1; i <= count; i++) sorted[i] = values[i]
  for (i = 2; i <= count; i++) { t = sorted[i]; for (j = i - 1; j >= 1 && sorted[j] > t; j--) sorted[j + 1] = sorted[j]; sorted[j + 1] = t }
  low = sorted[1]; high = sorted[count]
  return (count % 2) ? sorted[(count + 1) / 2] : (sorted[count / 2] + sorted[count / 2 + 1]) / 2
}
/^RESULT/ {
  key = field("devices") " " field("shared_port")
  if (!(key in runs)) order[++keys] = key
  n = ++runs[key]
  split("in_per_s relay_cpu us_per_in delivered p50_ms p99_ms devices_cpu subscribers_cpu", names, " ")
  for (i in names) data[names[i], key, n] = field(names[i])
}
function column(name, key,   i, values) {
  for (i = 1; i <= runs[key]; i++) values[i] = data[name, key, i]
  return median(values, runs[key])
}
END {
  for (k = 1; k <= keys; k++) {
    key = order[k]
    in_s = column("in_per_s", key)
    cpu = column("relay_cpu", key)
    us = column("us_per_in", key)
    delivered = column("delivered", key); worst = low
    printf "%s %d | %.0f | %.3f | %.2f | %.4f (%.4f) | %.2f | %.2f | %.3f | %.3f\n", key, runs[key], in_s, cpu, us, delivered, worst, column("p50_ms", key), column("p99_ms", key), column("devices_cpu", key), column("subscribers_cpu", key)
  }
}' "$RAW"
