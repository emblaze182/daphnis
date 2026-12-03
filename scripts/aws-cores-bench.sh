#!/usr/bin/env bash
# Measures the relay on several cores, as `moqt-relay --cores N` places
# them, on AWS, over a real network card: N relays on one address and
# port, packets delivered by connection ID (moqt_quic::shared_port), each
# relay pinned to its own CPU, the first CPU left free when there are more
# CPUs than relays. Run it on your own machine, from the project
# directory, after `aws login --profile PROFILE`:
#
#   PROFILE=myprofile scripts/aws-cores-bench.sh
#
# Two servers in one cluster placement group: the relay server runs
# `moqt-relay-load --part relay-host`; the load server runs the devices and
# the subscriber (`--part load`) and drives every run over the relay
# server's TCP control port. The load server runs every case REPEATS
# times, prints each run as a step and the RESULT lines at the end, with
# the network card's drop counters; the script prints the median per
# case. The infrastructure, its cleanup and the reading of the servers'
# consoles are in aws-bench-common.sh.
#
# Cost: two .4xlarge servers for about 15 minutes, under 1 USD per relay
# type. Both count against the vCPU quota for standard instances: a pair
# of .4xlarge needs 32. Run one relay type per call:
#   RELAY_TYPE=c8g.4xlarge scripts/aws-cores-bench.sh
#   RELAY_TYPE=c7i.4xlarge scripts/aws-cores-bench.sh
#
# Settings, as environment variables, besides those of aws-bench-common.sh:
#   RELAY_TYPE   the relay server's instance type (default: c8g.4xlarge)
#   CASES        relays:voice-streams pairs (default below, for 16 vCPUs)
#   REPEATS      runs per case (default: 5)
#   SECONDS_PER_RUN  measured seconds per run (default: 5)
#   DEVICE_THREADS   device threads on the load server (default: 13)
#   MAX_MINUTES  hard stop per server (default: 75)
#   RUN_TIMEOUT  seconds after which one run counts as failed (default: 60)
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=relay-cores-bench
PACKAGES=moqt-relay-load
RELAY_TYPE=${RELAY_TYPE:-c8g.4xlarge}
# The cost per datagram is the measure, so the relays need not be
# saturated: about 750 voice streams a relay, which one load server of the
# same size can drive for every case. 7 and 8 are all the physical cores
# of a 16-vCPU Intel server, without and with its first.
CASES=${CASES:-1:750 4:3000 7:5250 8:6000 15:11250 16:12000}
REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-5}
# Device thread t takes devices t, t+T, ... and device n goes to relay
# n mod N, so a relay hears T / gcd(T, N) of the load's sockets, and the
# cost a datagram grows with that. 13 shares no factor with the cases, so
# every relay hears all 13 in every case.
DEVICE_THREADS=${DEVICE_THREADS:-13}
MAX_MINUTES=${MAX_MINUTES:-75}
RUN_TIMEOUT=${RUN_TIMEOUT:-60}
# shellcheck source=scripts/aws-bench-common.sh
. scripts/aws-bench-common.sh

{ prologue; cat <<EOF
relay_counters
BIN=/bench/target/release/moqt-relay-load
\$BIN --part relay-host --control $RELAY_IP:$CONTROL_PORT --relay-ips $RELAY_IP &
host=\$!
sleep 2
kill -0 \$host && step "relay-host listening"
wait \$host
fail "relay-host ended with status \$?"
EOF
} > "$work/relay.sh"

total_runs=$((REPEATS * $(wc -w <<<"$CASES")))
{ prologue; cat <<EOF
set +x
BIN=/bench/target/release/moqt-relay-load
for attempt in \$(seq 240); do
  timeout 1 bash -c '</dev/tcp/$RELAY_IP/$CONTROL_PORT' 2>/dev/null && break
  [ \$attempt = 240 ] && fail "no relay-host on $RELAY_IP:$CONTROL_PORT within 20 minutes"
  sleep 5
done
step "relay-host reached"
threads=$DEVICE_THREADS
{
  echo "RELAY TYPE: $RELAY_TYPE"
  echo "LOAD TYPE: $LOAD_TYPE"
  echo "KERNEL: \$(uname -r)"
  lscpu | grep -E 'Model name|^CPU\\(s\\)|Thread\\(s\\) per core'
  echo "DEVICE THREADS: \$threads"
  echo "LOAD COUNTERS BEFORE:"; counters
} > /bench/result.txt 2>&1
run=0
for repeat in \$(seq $REPEATS); do
  for case in $CASES; do
    relays=\${case%%:*} devices=\${case##*:}
    run=\$((run + 1))
    output=\$(timeout $RUN_TIMEOUT \$BIN --part load --control $RELAY_IP:$CONTROL_PORT --relays \$relays \\
      --shared-port 1 --pin 1 --devices \$devices --device-threads \$threads \\
      --seconds $SECONDS_PER_RUN 2>&1)
    status=\$?
    echo "\$output" >> /bench/result.txt
    if [ \$status = 0 ]; then
      step "run \$run/$total_runs: \$relays relays \$devices devices" \\
        \$(echo "\$output" | grep -oE '(us_per_in|delivered|valid)=[^ ]+')
    else
      echo "FAILED relays=\$relays devices=\$devices status=\$status" >> /bench/result.txt
      step "run \$run/$total_runs: \$relays relays \$devices devices FAILED, status \$status:" \\
        \$(echo "\$output" | tail -n 3)
    fi
  done
done
{ echo "LOAD COUNTERS AFTER:"; counters; } >> /bench/result.txt 2>&1
print_result /bench/result.txt
EOF
} > "$work/load.sh"

bench_start "$work/relay.sh" "$work/load.sh"
file="$OUT/$(date +%Y-%m-%d)-cores-$RELAY_TYPE.txt"
bench_wait "$file"

echo
grep -E '^(RELAY TYPE|LOAD TYPE|Model name|Thread|DEVICE THREADS)' "$file" || true
echo "failed runs: $(grep -c '^FAILED' "$file" || true)"
echo "relays streams runs | us per datagram in (median, min) | relay CPU | delivered (worst) | p99 ms | runs the load side limited"
grep '^RESULT' "$file" | awk '
function field(name,   i, pair) {
  for (i = 2; i <= NF; i++) { split($i, pair, "="); if (pair[1] == name) return pair[2] }
  return ""
}
function median(name, key,   i, j, t, n, v) {
  n = runs[key]
  for (i = 1; i <= n; i++) v[i] = data[name, key, i]
  for (i = 2; i <= n; i++) { t = v[i]; for (j = i - 1; j >= 1 && v[j] > t; j--) v[j + 1] = v[j]; v[j + 1] = t }
  low = v[1]
  return (n % 2) ? v[(n + 1) / 2] : (v[n / 2] + v[n / 2 + 1]) / 2
}
{
  key = field("relays") " " field("devices")
  if (!(key in runs)) order[++keys] = key
  n = ++runs[key]
  split("us_per_in relay_cpu delivered p99_ms", names, " ")
  for (i in names) data[names[i], key, n] = field(names[i])
  if (field("valid") != "true") limited[key]++
}
END {
  for (k = 1; k <= keys; k++) {
    key = order[k]
    us = median("us_per_in", key); us_low = low; cpu = median("relay_cpu", key)
    delivered = median("delivered", key); worst = low
    printf "%s %d | %.2f (%.2f) | %.3f | %.4f (%.4f) | %.2f | %d\n", key, runs[key], us, us_low, cpu, delivered, worst, median("p99_ms", key), limited[key] + 0
  }
}'
