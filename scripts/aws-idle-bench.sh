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
# CALL_SECONDS. The infrastructure, its cleanup and the reading of the
# servers' consoles are in aws-bench-common.sh.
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
#   KEEPALIVE     seconds between a device's keep-alives (default: 10)
#   WINDOW        the quiet window, in seconds (default: 60)
#   REACH         devices reached each way (default: 1000)
#   CALLS         calls, two voice legs each (default: 100)
#   CALL_SECONDS  how long the calls are measured (default: 30)
#   AUTH          devices with certificates, 1 or 0 (default: 1)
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
KEEPALIVE=${KEEPALIVE:-10}
WINDOW=${WINDOW:-60}
REACH=${REACH:-1000}
CALLS=${CALLS:-100}
CALL_SECONDS=${CALL_SECONDS:-30}
AUTH=${AUTH:-1}
# shellcheck source=scripts/aws-bench-common.sh
. scripts/aws-bench-common.sh

{ prologue; cat <<EOF
relay_counters
BIN=/bench/target/release/moqt-idle-load
\$BIN --part relay-host --control $RELAY_IP:$CONTROL_PORT --listen $RELAY_IP:17443 &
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
for attempt in \$(seq 240); do
  timeout 1 bash -c '</dev/tcp/$RELAY_IP/$CONTROL_PORT' 2>/dev/null && break
  [ \$attempt = 240 ] && fail "no relay-host on $RELAY_IP:$CONTROL_PORT within 20 minutes"
  sleep 5
done
step "relay-host reached"
{
  echo "RELAY TYPE: $RELAY_TYPE"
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
  --calls $CALLS --call-seconds $CALL_SECONDS --auth $AUTH \\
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
