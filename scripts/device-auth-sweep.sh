#!/bin/sh
# What device certificates cost. Runs inside the build container,
# through ./run device-auth-test. Every case runs REPEATS times,
# interleaved, and the summary gives the median and the spread.
#
# 1. Handshakes alone: the relay side's CPU per QUIC handshake without a
#    device certificate, with ECDSA P-256 and with Ed25519, full and
#    resumed with a ticket (device-handshake-bench).
# 2. Connecting devices through the real relay with its location-update
#    track: devices naming themselves in SETUP, unchecked, against devices
#    with certificates the relay checks.
set -eu

REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-10}
DEVICES=${DEVICES:-10000}
RAW=/target/device-auth-raw.txt

cargo build --release -q -p device-handshake-bench -p moqt-idle-load -p moqt-relay

connect_cases() {
  echo "--devices $DEVICES --auth 0 --located 1"
  echo "--devices $DEVICES --auth 1 --located 1"
}

: > "$RAW"
echo "handshakes, $REPEATS runs" >&2
timeout 1800 /target/release/device-handshake-bench --devices 5000 --runs "$REPEATS" | grep '^RESULT' >> "$RAW" ||
  echo "FAILED or timed out: handshakes" >&2
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  connect_cases | while read -r arguments; do
    echo "pass $pass/$REPEATS, connect: $arguments" >&2
    # shellcheck disable=SC2086
    timeout 600 /target/release/moqt-idle-load $arguments --window "$SECONDS_PER_RUN" --keepalive 10 --reach 200 | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $arguments" >&2
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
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
/^RESULT case=/ {
  key = field("case") " " field("round")
  if (!(key in hruns)) horder[++hkeys] = key
  n = ++hruns[key]
  hdata["us", key, n] = field("relay_us_per_handshake")
  tickets[key] += field("tickets_used"); shakes[key] += field("handshakes")
}
/^RESULT devices=/ && field("open") == field("devices") {
  key = field("devices") " " field("auth")
  if (!(key in cruns)) corder[++ckeys] = key
  n = ++cruns[key]
  split("connect_per_s connect_cpu_us up_cpu_us relay_kb_per_device", cnames, " ")
  for (i in cnames) cdata[cnames[i], key, n] = field(cnames[i])
}
function hcol(name, key,   i, values) {
  for (i = 1; i <= hruns[key]; i++) values[i] = hdata[name, key, i]
  return median(values, hruns[key])
}
function ccol(name, key,   i, values) {
  for (i = 1; i <= cruns[key]; i++) values[i] = cdata[name, key, i]
  return median(values, cruns[key])
}
END {
  print ""
  print "Handshakes, relay side"
  print "case round runs | relay CPU us per handshake: median (min-max) | tickets used"
  for (k = 1; k <= hkeys; k++) {
    key = horder[k]
    us = hcol("us", key); ulow = low; uhigh = high
    printf "%s %d | %.1f (%.1f-%.1f) | %d of %d\n", key, hruns[key], us, ulow, uhigh, tickets[key], shakes[key]
  }
  print ""
  print "Connecting devices, relay with location-update track"
  print "devices certificates runs | relay CPU us per connect: median (min-max) | device PUBLISH us | connects per s | relay KB per device"
  for (k = 1; k <= ckeys; k++) {
    key = corder[k]
    cpu = ccol("connect_cpu_us", key); clow = low; chigh = high
    printf "%s %d | %.0f (%.0f-%.0f) | %.0f | %.0f | %.1f\n", key, cruns[key], cpu, clow, chigh, ccol("up_cpu_us", key), ccol("connect_per_s", key), ccol("relay_kb_per_device", key)
  }
}' "$RAW"
