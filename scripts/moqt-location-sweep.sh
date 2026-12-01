#!/bin/sh
# The location service at device scale: one relay's
# location-update track with DEVICES synthetic devices, followed by two
# location servers, each on its own thread. Runs inside the build
# container, through ./run moqt-location-test. Every run is repeated
# REPEATS times.
set -eu

REPEATS=${REPEATS:-3}
DEVICES=${DEVICES:-1000000}
RATES=${RATES:-1000,5000,20000,50000,100000}
SECONDS_PER_RATE=${SECONDS_PER_RATE:-10}
RAW=/target/moqt-location-raw.txt

cargo build --release -q -p moqt-location-load
BIN=/target/release/moqt-location-load

: > "$RAW"
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  echo "pass $pass/$REPEATS: $DEVICES devices, moves per second $RATES" >&2
  echo "PASS $pass" >> "$RAW"
  timeout 1800 $BIN --devices "$DEVICES" --rates "$RATES" --seconds "$SECONDS_PER_RATE" | grep '^RESULT' >> "$RAW" ||
    echo "FAILED or timed out" >&2
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
cat "$RAW"
