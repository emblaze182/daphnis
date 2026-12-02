#!/bin/sh
# What the relays' state reports cost the director (crates/director), and
# what an answer costs it with that many relays known. Runs inside the build
# container, through ./run director-test. Every case runs REPEATS times,
# interleaved, and the summary gives the median and the spread.
#
# EVERY is how often each relay core reports, in milliseconds (1000, five
# times the default, to load the director). PROGRAM runs another director
# program, and MODE=plan puts the relays in its plan file instead: the
# before of the answers, for a director before relays reported.
set -eu

REPEATS=${REPEATS:-3}
EVERY=${EVERY:-1000}
RAW=/target/director-raw.txt

cargo build --release -q -p director-load -p director
BIN=/target/release/director-load

: > "$RAW"
pass=1
while [ "$pass" -le "$REPEATS" ]; do
  for relays in ${RELAYS:-100 1000 3000}; do
    echo "pass $pass/$REPEATS: $relays relays" >&2
    # shellcheck disable=SC2086
    timeout 900 $BIN --relays "$relays" --every "$EVERY" \
      ${PROGRAM:+--program "$PROGRAM"} ${MODE:+--mode "$MODE"} | grep '^RESULT' >> "$RAW" ||
      echo "FAILED or timed out: $relays relays" >&2
  done
  pass=$((pass + 1))
done

echo
echo "Raw results: $RAW"
echo
echo "relays runs | director us a report: median (min-max) | relay side us a report | director KB a relay core | failed asks | director us an answer: median (min-max) | answer p50 ms | p99"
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
  key = field("relays")
  if (!(key in runs)) order[++keys] = key
  n = ++runs[key]
  split("director_us_per_report relay_side_us_per_report director_kb_per_relay failed director_us_per_answer answer_p50_ms answer_p99_ms", names, " ")
  for (i in names) data[names[i], key, n] = field(names[i])
}
function column(name, key,   i, values) {
  for (i = 1; i <= runs[key]; i++) values[i] = data[name, key, i]
  return median(values, runs[key])
}
END {
  for (k = 1; k <= keys; k++) {
    key = order[k]
    report = column("director_us_per_report", key); report_low = low; report_high = high
    side = column("relay_side_us_per_report", key)
    kb = column("director_kb_per_relay", key)
    failed = column("failed", key)
    answer = column("director_us_per_answer", key); answer_low = low; answer_high = high
    printf "%s %d | %.1f (%.1f-%.1f) | %.1f | %.2f | %d | %.1f (%.1f-%.1f) | %.3f | %.3f\n", key, runs[key], report, report_low, report_high, side, kb, failed, answer, answer_low, answer_high, column("answer_p50_ms", key), column("answer_p99_ms", key)
  }
}' "$RAW"
