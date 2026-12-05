#!/usr/bin/env bash
# Many connected devices on one relay server, and calls among them, on
# AWS over a real network card: the relay program on its server with
# --cores, the devices, a server session per core (standing in for the
# call server) and the calls on a load server (moqt-idle-load --part
# relay-host and --part load). Run it on your own machine, from the
# project directory, after `aws login --profile PROFILE`:
#
#   PROFILE=myprofile scripts/aws-idle-bench.sh
#
# The devices connect at RATE a second, each with its own certificate,
# and hold their waiting SUBSCRIBE; then the relay's memory a device, its
# CPU over a quiet WINDOW, the time to reach REACH devices each way, and
# CALLS calls (two voice legs each, a datagram every 20 ms each way) for
# CALL_SECONDS; both may be lists, steps of calls one after another, the
# last time kept for the steps after it. RESTART then stops the relay and
# starts it again (kill, term or both in turn), and measures how the
# devices come back by their reconnect rule, then runs the first
# step's calls again. The infrastructure, its cleanup and the reading of
# the servers' consoles are in aws-bench-common.sh.
#
# One relay core on a small server, pinned to its second CPU, the first
# left to the kernel:
#
#   RELAY_TYPE=r8g.large LOAD_TYPE=r8g.4xlarge CORES=1 RELAY_CPUS=1 KERNEL_CPUS=0 \
#   DEVICES=100000 RATE=1000 CALLS=200,400,600 CALL_SECONDS=600,60 \
#   RESTART=kill,term MAX_MINUTES=120 PROFILE=myprofile scripts/aws-idle-bench.sh
#
# Cost: two r8g.4xlarge for about 20 minutes, about 1 USD. They count 32
# vCPUs against the quota for standard instances.
#
# Settings, as environment variables, besides those of aws-bench-common.sh:
#   DEVICES       connected devices (default: 100000)
#   CORES         the relay's --cores (default: 15, all but one of 16 vCPUs)
#   RATE          devices connected a second (default: 10000)
#   CONCURRENCY   connects in flight at most (default: 2000)
#   SOCKETS       the load's sockets (default: 256)
#   KEEPALIVE     seconds between a device's keep-alives (default: 25)
#   WINDOW        the quiet window, in seconds (default: 60)
#   REACH         devices reached each way (default: 1000)
#   CALLS         calls, two voice legs each, or steps of them (default: 100)
#   CALL_SECONDS  how long the calls are measured, each step (default: 30)
#   AUTH          devices with certificates, 1 or 0 (default: 1)
#   RELAY_CPUS    the CPUs the relay runs on, for taskset (default: all)
#   KERNEL_CPUS   the CPUs the network card's interrupts go to on the relay
#                 server, irqbalance stopped (default: as the system has them)
#   RESTART       kill, term or both, comma separated (default: none)
#   RECONNECT_START_MS, RECONNECT_MAX_MS  the devices' reconnect window,
#                 first and widest (default: 5000 and 60000)
#   WINDOW_RESET_AFTER  seconds a session must last for the window to
#                 start again (default: 60)
#   HANDSHAKE_LIMIT_MS  a try with no session after this has failed
#                 (default: 10000)
#   IDLE          the idle time of both ends, seconds (default: three
#                 keep-alives)
#   RELAY_HANDSHAKES  the relay's handshakes in progress at once (default:
#                 the relay's own)
#   BACK_WITHIN   seconds the devices may take to come back (default: 900)
#   AFTER_SECONDS how long the calls run after a restart (default: 60)
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=relay-idle-bench
PACKAGES="moqt-idle-load moqt-relay"
RELAY_TYPE=${RELAY_TYPE:-r8g.4xlarge}
MAX_MINUTES=${MAX_MINUTES:-60}
DEVICES=${DEVICES:-100000}
CORES=${CORES:-15}
RATE=${RATE:-10000}
CONCURRENCY=${CONCURRENCY:-2000}
SOCKETS=${SOCKETS:-256}
KEEPALIVE=${KEEPALIVE:-25}
WINDOW=${WINDOW:-60}
REACH=${REACH:-1000}
CALLS=${CALLS:-100}
CALL_SECONDS=${CALL_SECONDS:-30}
AUTH=${AUTH:-1}
RELAY_CPUS=${RELAY_CPUS:-}
KERNEL_CPUS=${KERNEL_CPUS:-}
RESTART=${RESTART:-}
RECONNECT_START_MS=${RECONNECT_START_MS:-5000}
RECONNECT_MAX_MS=${RECONNECT_MAX_MS:-60000}
BACK_WITHIN=${BACK_WITHIN:-900}
AFTER_SECONDS=${AFTER_SECONDS:-60}
WINDOW_RESET_AFTER=${WINDOW_RESET_AFTER:-60}
HANDSHAKE_LIMIT_MS=${HANDSHAKE_LIMIT_MS:-10000}
IDLE=${IDLE:-0}
RELAY_HANDSHAKES=${RELAY_HANDSHAKES:-0}
pin=""
[ -n "$RELAY_CPUS" ] && pin="taskset -c $RELAY_CPUS"
restart=""
[ -n "$RESTART" ] && restart="--restart $RESTART"
# shellcheck source=scripts/aws-bench-common.sh
. scripts/aws-bench-common.sh

{ prologue; cat <<EOF
if [ -n "$KERNEL_CPUS" ]; then
  systemctl stop irqbalance 2>/dev/null
  for irq in \$(grep -E 'Tx-Rx' /proc/interrupts | cut -d: -f1); do
    echo $KERNEL_CPUS > /proc/irq/\$irq/smp_affinity_list || fail "interrupt \$irq to CPUs $KERNEL_CPUS"
  done
  step "network interrupts on CPUs $KERNEL_CPUS"
fi
relay_counters
BIN=/bench/target/release/moqt-idle-load
$pin \$BIN --part relay-host --control $RELAY_IP:$CONTROL_PORT --listen $RELAY_IP:17443 &
host=\$!
sleep 2
kill -0 \$host && step "relay-host listening"
wait \$host
fail "relay-host ended with status \$?"
EOF
} > "$work/relay.sh"

{ prologue; cat <<EOF
set +x
BIN=/bench/target/release/moqt-idle-load
# A small relay server builds for longer than this one.
for attempt in \$(seq 480); do
  timeout 1 bash -c '</dev/tcp/$RELAY_IP/$CONTROL_PORT' 2>/dev/null && break
  [ \$attempt = 480 ] && fail "no relay-host on $RELAY_IP:$CONTROL_PORT within 40 minutes"
  sleep 5
done
step "relay-host reached"
{
  echo "RELAY TYPE: $RELAY_TYPE, relay on CPUs: ${RELAY_CPUS:-all}, network interrupts on: ${KERNEL_CPUS:-as the system has them}"
  echo "LOAD TYPE: $LOAD_TYPE"
  echo "KERNEL: \$(uname -r)"
  lscpu | grep -E 'Model name|^CPU\\(s\\)|Thread\\(s\\) per core'
  grep MemTotal /proc/meminfo
  echo "LOAD COUNTERS BEFORE:"; counters
} > /bench/result.txt 2>&1
# The load's progress lines become steps on the console.
# The load ends in time for its result to reach the console before the
# hard stop.
timeout $(( (MAX_MINUTES - 10) * 60 )) \$BIN --part load --control $RELAY_IP:$CONTROL_PORT --relay-ip $RELAY_IP \\
  --devices $DEVICES --cores $CORES --rate $RATE --concurrency $CONCURRENCY \\
  --sockets $SOCKETS --keepalive $KEEPALIVE --window $WINDOW --reach $REACH \\
  --calls $CALLS --call-seconds $CALL_SECONDS --auth $AUTH $restart \\
  --reconnect-start-ms $RECONNECT_START_MS --reconnect-max-ms $RECONNECT_MAX_MS \\
  --back-within $BACK_WITHIN --after-seconds $AFTER_SECONDS \\
  --window-reset-after $WINDOW_RESET_AFTER --handshake-limit-ms $HANDSHAKE_LIMIT_MS --idle $IDLE \\
  --relay-handshakes $RELAY_HANDSHAKES \\
  >> /bench/result.txt 2> >(while read -r line; do step "\$line"; echo "\$line" >> /bench/result.txt; done)
status=\$?
sleep 1
{ echo "LOAD STATUS: \$status"; echo "LOAD COUNTERS AFTER:"; counters; } >> /bench/result.txt 2>&1
print_result /bench/result.txt
EOF
} > "$work/load.sh"

bench_start "$work/relay.sh" "$work/load.sh"
file="$OUT/$(date +%Y-%m-%d)-idle-$RELAY_TYPE.txt"
bench_wait "$file"

echo
grep -E '^(RELAY TYPE|LOAD TYPE|Model name|MemTotal|LOAD STATUS|Error)' "$file" || true
grep '^RESULT' "$file" | tr ' ' '\n' | grep '=' | paste - - - - | column -t || true
