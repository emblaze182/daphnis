#!/bin/sh
# Three regions with the distances of real ones between them, and one of
# them lost in each of four ways: see tools/moqt-idle-load/src/regions.rs.
# Runs inside the build container with CAP_SYS_ADMIN, through
# ./run moqt-regions-test. The four run side by side, each in a network
# and under a /run of its own, with few devices and short idle times, in
# about a minute and a half. FAULTS picks some of them, not --fault, which
# would make all four the same; two more, site and near, break the line of
# a site. Options given here come after the script's own and win, for
# instance
#   ./run moqt-regions-test --keepalive 25 --idle 75 --down 150
set -eu

FAULTS=${FAULTS:-dark power island stop}
LIMIT=${LIMIT:-900} # seconds a fault may take
OUT=/target/moqt-regions

cargo build --release --locked -q -p moqt-idle-load -p moqt-relay -p moqt-location -p director
export BIN=/target/release
rm -rf "$OUT"
mkdir -p "$OUT"

for fault in $FAULTS; do
  # shellcheck disable=SC2016
  unshare --net --mount sh -euc '
    mount -t tmpfs none /run
    ip link set lo up
    fault=$1 limit=$2 out=$3; shift 3
    timeout "$limit" "$BIN/moqt-idle-load" --part regions --fault "$fault" --files "/tmp/$fault" \
      --devices 40 --below 10 --sample 8 --calls 5 --pools 4 --keepalive 4 --idle 12 \
      --settle 8 --steady 4 --down 42 --after 12 "$@" >"$out.txt" 2>"$out.log" ||
      echo "FAILED or timed out: $(tail -n 1 "$out.log")" >>"$out.txt"
  ' trial "$fault" "$LIMIT" "$OUT/$fault" "$@" &
done
wait

echo "Raw results: $OUT"
for fault in $FAULTS; do
  echo
  grep -v '^T ' "$OUT/$fault.txt"
done
! grep -q '^FAILED' "$OUT"/*.txt
