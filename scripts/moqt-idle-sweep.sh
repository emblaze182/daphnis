#!/bin/sh
# What idle MoQT devices cost the relay (crates/moqt-relay), and how long it
# takes to reach one. Runs inside the build container, through
# ./run moqt-idle-test. Every case runs REPEATS times, interleaved, and the
# summary gives the median and the spread.
#
# Each device holds one QUIC connection, sends a keep-alive every KEEPALIVE
# seconds, and with "subscribe 1" holds one SUBSCRIBE that waits at the
# relay. "subscribe 0" is the session alone, to see what the waiting
# subscription adds. The relay is a process of its own, on one thread.
# RELAY_BUFFER sets the relay's receive buffer (0 keeps the kernel's);
# unset, the relay asks for its own.
set -eu

REPEATS=${REPEATS:-5}
KEEPALIVE=${KEEPALIVE:-10}
WINDOW=${WINDOW:-30}
RAW=/target/moqt-idle-raw.txt

cargo build --release -q -p moqt-idle-load -p moqt-relay
BIN=/target/release/moqt-idle-load

cases() {
  for devices in ${DEVICES:-1000 10000 30000}; do
    echo "--devices $devices --subscribe 0"
    echo "--devices $devices --subscribe 1"
  done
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
    timeout $((WINDOW + 300)) $BIN $arguments --keepalive "$KEEPALIVE" --window "$WINDOW" \
      ${RELAY_BUFFER:+--relay-buffer "$RELAY_BUFFER"} | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $arguments" >&2
    number=$((number + 1))
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
echo "devices subscribe runs | relay KB per device: median (min-max) | after reaching | idle CPU (cores) | us per keep-alive | connects per s | relay CPU us per connect | to device p50 ms | p99 | CPU us | to server p50 ms | p99 | CPU us | relay drops"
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
/^RESULT/ && field("open") == field("devices") {
  key = field("devices") " " field("subscribe")
  if (!(key in runs)) order[++keys] = key
  n = ++runs[key]
  split("relay_kb_per_device relay_kb_per_device_after idle_cpu connect_per_s connect_cpu_us down_p50_ms down_p99_ms down_cpu_us up_p50_ms up_p99_ms up_cpu_us relay_drops", names, " ")
  for (i in names) data[names[i], key, n] = field(names[i])
  # Each keep-alive is two packets: the PING and its acknowledgement.
  rounds = field("idle_packets_per_s") / 2
  data["us_per_keepalive", key, n] = rounds > 0 ? field("idle_cpu") / rounds * 1e6 : 0
}
function column(name, key,   i, values) {
  for (i = 1; i <= runs[key]; i++) values[i] = data[name, key, i]
  return median(values, runs[key])
}
END {
  for (k = 1; k <= keys; k++) {
    key = order[k]
    kb = column("relay_kb_per_device", key); kb_low = low; kb_high = high
    printf "%s %d | %.1f (%.1f-%.1f) | %.1f | %.4f | %.1f | %.0f | %.0f | %.2f | %.2f | %.0f | %.2f | %.2f | %.0f | %.0f\n", key, runs[key], kb, kb_low, kb_high, column("relay_kb_per_device_after", key), column("idle_cpu", key), column("us_per_keepalive", key), column("connect_per_s", key), column("connect_cpu_us", key), column("down_p50_ms", key), column("down_p99_ms", key), column("down_cpu_us", key), column("up_p50_ms", key), column("up_p99_ms", key), column("up_cpu_us", key), column("relay_drops", key)
  }
}' "$RAW"
