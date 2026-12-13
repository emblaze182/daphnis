#!/bin/sh
# A drain from one core relay to another, with calls that move, small and
# on loopback: what scripts/aws-drain-bench.sh runs on servers of their own, here
# in one container, through ./run moqt-drain-test. Two relay hosts (c1,
# c2), the location server's host, one load of devices only and the
# conductor, each a process of its own (moqt-idle-load, see its `drain`
# module).
#
# Settings, as environment variables:
#   DEVICES  devices on the two loads together (default: 2000)
#   CALLS    steps of calls (default: 5,20)
#   CORES    each relay's --cores (default: 2)
#   STEADY, AFTER  seconds of calls before the drain and after it (5, 5)
#   PACE, WITHIN   the relays' drain pace and --drain-within (1000, 3)
#   RELAY_HANDSHAKES_PER_SECOND  the relays' new connections a second on
#                  each core (default: the relay's own)
#   NETEM    impairments on loopback for the whole run, as tc netem takes
#            them, such as "delay 40ms 20ms loss 1%": every packet
#            between the programs, each way (default: none)
#   MEAN, MEAN_AT, MEAN_DOWN, MEAN_RATE  what goes wrong in each step
#                  beyond the drain, its time from the drain, how long a
#                  host stays down or a flood lasts, and the flood's
#                  handshakes a second (drain, 5, 30, 400; see the drain
#                  module)
set -eu
DEVICES=${DEVICES:-2000}
CALLS=${CALLS:-5,20}
CORES=${CORES:-2}
STEADY=${STEADY:-5}
AFTER=${AFTER:-5}
PACE=${PACE:-1000}
WITHIN=${WITHIN:-3}
RELAY_HANDSHAKES_PER_SECOND=${RELAY_HANDSHAKES_PER_SECOND:-0}
NETEM=${NETEM:-}
MEAN=${MEAN:-drain}
MEAN_AT=${MEAN_AT:-5}
MEAN_DOWN=${MEAN_DOWN:-30}
MEAN_RATE=${MEAN_RATE:-400}

cargo build --release -q --locked -p moqt-idle-load -p moqt-relay -p moqt-location
BIN=${CARGO_TARGET_DIR:-target}/release/moqt-idle-load
IP=127.0.0.1
pids=""
cleanup() {
  for pid in $pids; do kill "$pid" 2>/dev/null || true; done
  if [ -n "$NETEM" ]; then tc qdisc del dev lo root 2>/dev/null || true; fi
}
trap cleanup EXIT INT TERM
# shellcheck disable=SC2086 # the impairments are tc's own words
if [ -n "$NETEM" ]; then tc qdisc add dev lo root netem $NETEM; fi

$BIN --part relay-host --control $IP:18001 --listen $IP:17451 & pids="$pids $!"
$BIN --part relay-host --control $IP:18002 --listen $IP:17452 & pids="$pids $!"
$BIN --part relay-host --control $IP:18003 --listen $IP:17453 & pids="$pids $!"
$BIN --part fleet --control $IP:18004 --threads 2 & pids="$pids $!"
sleep 1

$BIN --part drain --hosts $IP:18001,$IP:18002,$IP:18003 \
  --relays $IP:17451,$IP:17452 --location $IP:17453 --lookup $IP:17454 \
  --fleets $IP:18004 --devices "$DEVICES" --calls "$CALLS" --cores "$CORES" \
  --steady "$STEADY" --after "$AFTER" --pace "$PACE" --within "$WITHIN" \
  --rate 1000 --concurrency 200 --sockets 16 --servers 2 --threads 2 \
  --home-pace 1000 --keepalive 25 --idle 75 \
  --relay-handshakes-per-second "$RELAY_HANDSHAKES_PER_SECOND" \
  --mean "$MEAN" --mean-at "$MEAN_AT" --mean-down "$MEAN_DOWN" --mean-rate "$MEAN_RATE"
