#!/bin/sh
# Load test of the MoQT relay (crates/moqt-relay) on one core: devices send
# voice as datagrams, 50 per second each, smooth; subscribers each receive
# every device. Runs inside the build container, through
# ./run moqt-relay-test. Every case runs REPEATS times, interleaved, and the
# summary gives the median and the spread.
#
# The relay has one thread; the devices and the subscribers have one each.
# Runs the tool marks valid=false were limited by the devices, and stay out
# of the medians.
set -eu

REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-3}
RAW=/target/moqt-relay-raw.txt

cargo build --release -q -p moqt-relay-load
BIN=/target/release/moqt-relay-load

cases() {
  for devices in ${DEVICES:-100 500 1000 2000 3000 4000}; do
    echo "--devices $devices --subscribers 1 --ack-every 0"
  done
  # More subscribers per track, and fewer acknowledgements asked.
  echo "--devices 500 --subscribers 4 --ack-every 0"
  echo "--devices 1000 --subscribers 4 --ack-every 0"
  echo "--devices 1000 --subscribers 1 --ack-every 10"
  echo "--devices 3000 --subscribers 1 --ack-every 10"
}

: > "$RAW"
total=$(cases | wc -l)
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  number=1
  cases | while read -r arguments; do
    echo "pass $pass/$REPEATS, case $number/$total: $arguments" >&2
    # A run that hangs or fails is reported, and the sweep goes on.
    # shellcheck disable=SC2086
    timeout $((SECONDS_PER_RUN + 120)) $BIN $arguments --seconds "$SECONDS_PER_RUN" | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $arguments" >&2
    number=$((number + 1))
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
echo "devices subscribers ack_every runs | relay CPU (cores) | us per datagram in: median (min-max) | us per datagram out | delivered (min) | latency p50 ms | p99 ms"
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
/^RESULT/ && field("valid") == "true" {
  key = field("devices") " " field("subscribers") " " field("ack_every")
  if (!(key in runs)) order[++keys] = key
  n = ++runs[key]
  cpu[key, n] = field("relay_cpu"); cost_in[key, n] = field("us_per_in"); cost_out[key, n] = field("us_per_out")
  p50[key, n] = field("p50_ms"); p99[key, n] = field("p99_ms")
  d = field("delivered"); if (!(key in worst) || d < worst[key]) worst[key] = d
}
function column(source, key,   i, values) {
  for (i = 1; i <= runs[key]; i++) values[i] = source[key, i]
  return median(values, runs[key])
}
END {
  for (k = 1; k <= keys; k++) {
    key = order[k]
    in_median = column(cost_in, key); in_low = low; in_high = high
    printf "%s %d | %.2f | %.2f (%.2f-%.2f) | %.2f | %.4f | %.2f | %.2f\n", key, runs[key], column(cpu, key), in_median, in_low, in_high, column(cost_out, key), worst[key], column(p50, key), column(p99, key)
  }
}' "$RAW"
