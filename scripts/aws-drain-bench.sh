#!/usr/bin/env bash
# A drain from one core relay server to another, with calls that move, on
# AWS over a real network: what ./run moqt-drain-test does on loopback, on
# servers of their own. Run it on your own machine, from the project
# directory, after `aws login --profile PROFILE`:
#
#   PROFILE=myprofile scripts/aws-drain-bench.sh
#
# The servers, in one cluster placement group:
#   a, b       the core relays c1 and c2, on RELAY_TYPE with all but
#              RELAY_CPUS of their CPUs taken offline after the build, so
#              each is a server of RELAY_CPUS CPUs with the type's memory
#   location   the location server, on LOCATION_TYPE
#   conductor  devices, the call server and the calls; drives the others
#              (moqt-idle-load --part drain), on LOAD_TYPE
#   fleet1...  devices only (--part fleet), FLEETS of them, on FLEET_TYPE
#
# The devices, DEVICES of them split evenly among the loads, connect RATE
# a second on each, half with c1 first and half with c2, and behave as
# the fielded devices do (the reconnect rule, GOAWAY followed and tried
# every 2 s, KEEPALIVE and IDLE). Each step of CALLS: its calls start at
# c1, run STEADY seconds, c1 drains into c2 (PACE devices a second,
# WITHIN seconds before the calls are sent too), and the calls run on at
# c2 for AFTER seconds; before every step but the first, c1 starts again
# and the devices whose first relay it is go back, HOME_PACE a second on
# each load. The result: per step a STEP line (voice lost each way, the
# moves' times, what c1 said), a LOST line, a LEG line per leg that lost
# anything, and a TIMELINE line a second around the drain (devices at
# each relay, tries, GOAWAYs, moves, cuts, legs at each relay, voice lost,
# each relay's CPU, memory and drops). The infrastructure, its cleanup
# and the reading of the servers' consoles are in aws-bench-common.sh.
#
# Cost: with the defaults two r8g.xlarge, a c8g.large, an r8g.4xlarge and
# an r8g.xlarge for about 75 minutes, about 4 USD. They count 30 vCPUs
# against the quota for standard instances.
#
# Settings, as environment variables, besides those of aws-bench-common.sh:
#   RELAY_TYPE     the core relays' servers (default: r8g.xlarge)
#   RELAY_CPUS     CPUs left online on them (default: 2)
#   CORES          each relay's --cores (default: RELAY_CPUS)
#   LOCATION_TYPE  the location server's server (default: c8g.large)
#   LOAD_TYPE      the conductor's server (default: r8g.4xlarge)
#   FLEET_TYPE     each fleet's server (default: r8g.xlarge)
#   FLEETS         loads of devices only (default: 1)
#   DEVICES        devices on all loads together (default: 100000)
#   CALLS          steps of calls (default: 100,200,...,1000)
#   STEADY, AFTER  seconds of calls before the drain and after c1 ended
#                  (default: 30 and 90)
#   PACE, WITHIN   the relays' --drain-pace and --drain-within (default:
#                  the relay's own, 1000 and 25)
#   HOME_PACE      devices sent home a second on each load (default: 1000)
#   SERVERS        the call server's sessions at c2 (default: 8)
#   SIGNAL         devices publish their signal track on each session, 1
#                  or 0 (default: 1)
#   RATE, CONCURRENCY, SOCKETS  each load's connects a second, handshakes
#                  at once and sockets (default: 2000, 2000, 256)
#   KEEPALIVE, IDLE  the devices' keep-alive and idle time, seconds
#                  (default: 25 and 75)
#   RECONNECT_START_MS, RECONNECT_MAX_MS, WINDOW_RESET_AFTER,
#   HANDSHAKE_LIMIT_MS  the devices' reconnect rule (default: 5000, 60000,
#                  60 and 10000)
#   RELAY_HANDSHAKES  the relays' handshakes in progress at once (default:
#                  the relay's own)
#   RELAY_HANDSHAKES_PER_SECOND  the relays' new connections a second on
#                  each core (default: the relay's own)
#   MEANS          what goes wrong, case after case on the same servers,
#                  each a run of the conductor of its own: the drain tool's
#                  --mean, with :SECONDS for its own --mean-down, such as
#                  "kill-a kill-b cut-cores:45" (default: drain, the plain
#                  run). cut-cores routes each relay's address nowhere on
#                  the other's server for --mean-down seconds.
#   MEAN_AT, MEAN_DOWN, MEAN_RATE  the cases' --mean-at, --mean-down and
#                  --mean-rate (default: the tool's own, 5, 30 and 400)
set -euo pipefail
cd "$(dirname "$0")/.."

NAME=relay-drain-bench
PACKAGES="moqt-idle-load moqt-relay moqt-location"
RELAY_TYPE=${RELAY_TYPE:-r8g.xlarge}
RELAY_CPUS=${RELAY_CPUS:-2}
CORES=${CORES:-$RELAY_CPUS}
LOCATION_TYPE=${LOCATION_TYPE:-c8g.large}
LOAD_TYPE=${LOAD_TYPE:-r8g.4xlarge}
FLEET_TYPE=${FLEET_TYPE:-r8g.xlarge}
FLEETS=${FLEETS:-1}
MAX_MINUTES=${MAX_MINUTES:-150}
DEVICES=${DEVICES:-100000}
CALLS=${CALLS:-100,200,300,400,500,600,700,800,900,1000}
STEADY=${STEADY:-30}
AFTER=${AFTER:-90}
PACE=${PACE:-1000}
WITHIN=${WITHIN:-25}
HOME_PACE=${HOME_PACE:-1000}
SERVERS=${SERVERS:-8}
SIGNAL=${SIGNAL:-1}
RATE=${RATE:-2000}
CONCURRENCY=${CONCURRENCY:-2000}
SOCKETS=${SOCKETS:-256}
KEEPALIVE=${KEEPALIVE:-25}
IDLE=${IDLE:-75}
RECONNECT_START_MS=${RECONNECT_START_MS:-5000}
RECONNECT_MAX_MS=${RECONNECT_MAX_MS:-60000}
WINDOW_RESET_AFTER=${WINDOW_RESET_AFTER:-60}
HANDSHAKE_LIMIT_MS=${HANDSHAKE_LIMIT_MS:-10000}
RELAY_HANDSHAKES=${RELAY_HANDSHAKES:-0}
RELAY_HANDSHAKES_PER_SECOND=${RELAY_HANDSHAKES_PER_SECOND:-0}
MEANS=${MEANS:-drain}
MEAN_AT=${MEAN_AT:-5}
MEAN_DOWN=${MEAN_DOWN:-30}
MEAN_RATE=${MEAN_RATE:-400}

A_IP=10.77.0.11
B_IP=10.77.0.12
L_IP=10.77.0.13
C_IP=10.77.0.21
fleet_ips=()
for n in $(seq "$FLEETS"); do fleet_ips+=("10.77.0.$((21 + n))"); done

# vCPUs of an instance type, by its size.
vcpus() {
  local size=${1#*.}
  case $size in
    medium) echo 1 ;;
    large) echo 2 ;;
    xlarge) echo 4 ;;
    *xlarge) echo $((4 * ${size%xlarge})) ;;
    *) echo 0 ;;
  esac
}
needed=$(($(vcpus "$RELAY_TYPE") * 2 + $(vcpus "$LOCATION_TYPE") + $(vcpus "$LOAD_TYPE") + $(vcpus "$FLEET_TYPE") * FLEETS))

. scripts/aws-bench-common.sh

say "These servers need $needed vCPUs of the standard instance quota ($quota)"
if [ "$quota" != unknown ] && [ "$needed" -gt "${quota%.*}" ]; then
  say "More than the quota: fewer or smaller servers, or a higher quota"
  exit 1
fi

# A core relay's server: CPUs offline after the build, then the host.
relay_script() { # ip
  prologue
  cat <<EOF
online=\$(nproc --all)
for cpu in \$(seq $RELAY_CPUS \$((online - 1))); do
  echo 0 > /sys/devices/system/cpu/cpu\$cpu/online || fail "CPU \$cpu offline"
done
step "CPUs online: \$(nproc) of \$online"
relay_counters
BIN=/bench/target/release/moqt-idle-load
\$BIN --part relay-host --control $1:$CONTROL_PORT --listen $1:17443 &
host=\$!
sleep 2
kill -0 \$host && step "relay-host listening"
wait \$host
fail "relay-host ended with status \$?"
EOF
}

location_script() {
  prologue
  cat <<EOF
BIN=/bench/target/release/moqt-idle-load
\$BIN --part relay-host --control $L_IP:$CONTROL_PORT --listen $L_IP:17443 &
host=\$!
sleep 2
kill -0 \$host && step "location host listening"
wait \$host
fail "location host ended with status \$?"
EOF
}

fleet_script() { # ip
  prologue
  cat <<EOF
BIN=/bench/target/release/moqt-idle-load
# Started again after each run of the conductor, which ends it.
while :; do
  step "fleet starting"
  \$BIN --part fleet --control $1:$CONTROL_PORT 2> >(while read -r line; do step "\$line"; done)
  step "fleet ended with status \$?"
  sleep 1
done
EOF
}

conductor_script() {
  local fleets="" ip
  for ip in "${fleet_ips[@]}"; do fleets="$fleets,$ip:$CONTROL_PORT"; done
  fleets=${fleets#,}
  prologue
  cat <<EOF
set +x
BIN=/bench/target/release/moqt-idle-load
wait_hosts() {
  for target in $A_IP $B_IP $L_IP ${fleet_ips[*]}; do
    for attempt in \$(seq 480); do
      timeout 1 bash -c "</dev/tcp/\$target/$CONTROL_PORT" 2>/dev/null && break
      [ \$attempt = 480 ] && fail "no host on \$target:$CONTROL_PORT within 40 minutes"
      sleep 5
    done
  done
}
wait_hosts
step "all hosts reached"
{
  echo "RELAY TYPE: $RELAY_TYPE, $RELAY_CPUS CPUs online, --cores $CORES"
  echo "LOCATION TYPE: $LOCATION_TYPE; LOAD TYPE: $LOAD_TYPE; FLEETS: $FLEETS of $FLEET_TYPE"
  echo "DEVICES: $DEVICES; CALLS: $CALLS; STEADY: $STEADY; AFTER: $AFTER; PACE: $PACE; WITHIN: $WITHIN"
  echo "KEEPALIVE: $KEEPALIVE; IDLE: $IDLE; SIGNAL: $SIGNAL; SERVERS: $SERVERS; RATE: $RATE"
  echo "MEANS: $MEANS; MEAN_AT: $MEAN_AT; MEAN_DOWN: $MEAN_DOWN; MEAN_RATE: $MEAN_RATE"
  echo "KERNEL: \$(uname -r)"
  lscpu | grep -E 'Model name|^CPU\\(s\\)'
  grep MemTotal /proc/meminfo
  echo "LOAD COUNTERS BEFORE:"; counters
} > /bench/result.txt 2>&1
# Each step's lines to the console once it has ended (STEP-END), so a
# long result is read in parts.
printed=0 part=0
print_part() {
  local last
  last=\$(grep -n '^STEP-END' /bench/result.txt | tail -n 1 | cut -d: -f1)
  [ -n "\$last" ] && [ "\$last" -gt "\$printed" ] || return 0
  part=\$((part + 1))
  {
    echo "BENCH-PART-BEGIN \$part"
    sed -n "\$((printed + 1)),\${last}p" /bench/result.txt | gzip -9 | base64 -w 76
    echo "BENCH-PART-END \$part"
  } > /dev/console
  printed=\$last
}
end=\$((\$(date +%s) + $(((MAX_MINUTES - 15) * 60))))
status=0
for spec in $MEANS; do
  mean=\${spec%%:*}
  down=$MEAN_DOWN
  [ "\$spec" = "\$mean" ] || down=\${spec#*:}
  left=\$((end - \$(date +%s)))
  [ \$left -gt 60 ] || { step "no time left for \$mean"; status=1; break; }
  # The fleets start again when a run ends.
  sleep 5
  wait_hosts
  echo "CASE \$mean down \$down" >> /bench/result.txt
  step "case \$mean, --mean-down \$down"
  timeout \$left \$BIN --part drain \\
  --hosts $A_IP:$CONTROL_PORT,$B_IP:$CONTROL_PORT,$L_IP:$CONTROL_PORT \\
  --relays $A_IP:17443,$B_IP:17443 --location $L_IP:17443 --lookup $L_IP:4461 \\
  --fleets "$fleets" --devices $DEVICES --calls $CALLS --steady $STEADY --after $AFTER \\
  --pace $PACE --within $WITHIN --home-pace $HOME_PACE --servers $SERVERS --signal $SIGNAL \\
  --cores $CORES --rate $RATE --concurrency $CONCURRENCY --sockets $SOCKETS \\
  --keepalive $KEEPALIVE --idle $IDLE --reconnect-start-ms $RECONNECT_START_MS \\
  --reconnect-max-ms $RECONNECT_MAX_MS --window-reset-after $WINDOW_RESET_AFTER \\
  --handshake-limit-ms $HANDSHAKE_LIMIT_MS --relay-handshakes $RELAY_HANDSHAKES \\
  --relay-handshakes-per-second $RELAY_HANDSHAKES_PER_SECOND \\
  --mean \$mean --mean-at $MEAN_AT --mean-down \$down --mean-rate $MEAN_RATE \\
  >> /bench/result.txt 2> >(while read -r line; do step "\$line"; echo "\$line" >> /bench/progress.txt; done) &
  drain=\$!
  while kill -0 \$drain 2>/dev/null; do sleep 20; print_part; done
  wait \$drain
  case_status=\$?
  echo "CASE-END \$mean status \$case_status" >> /bench/result.txt
  [ \$case_status = 0 ] || status=\$case_status
done
sleep 2
print_part
{
  echo "LOAD STATUS: \$status"
  echo "PROGRESS (last 40 lines):"; tail -n 40 /bench/progress.txt
  echo "LOAD COUNTERS AFTER:"; counters
} >> /bench/result.txt 2>&1
grep -v -E '^(TIMELINE|LEG) ' /bench/result.txt > /bench/summary.txt
print_result /bench/summary.txt
EOF
}

relay_script $A_IP > "$work/a.sh"
relay_script $B_IP > "$work/b.sh"
location_script > "$work/location.sh"
conductor_script > "$work/conductor.sh"
roles="a b location conductor"
bench_launch a "$RELAY_TYPE" $A_IP "$work/a.sh"
bench_launch b "$RELAY_TYPE" $B_IP "$work/b.sh"
bench_launch location "$LOCATION_TYPE" $L_IP "$work/location.sh"
for n in $(seq "$FLEETS"); do
  fleet_script "${fleet_ips[$((n - 1))]}" > "$work/fleet$n.sh"
  bench_launch "fleet$n" "$FLEET_TYPE" "${fleet_ips[$((n - 1))]}" "$work/fleet$n.sh"
  roles="$roles fleet$n"
done
bench_launch conductor "$LOAD_TYPE" $C_IP "$work/conductor.sh"

# Every minute: each server's steps, the conductor's parts as they come
# (also kept in RESULT.steps until the whole result is in), and its
# summary at the end.
file="$OUT/$(date +%Y-%m-%d)-drain-$RELAY_TYPE.txt"
mkdir -p "$OUT"
decode() { grep -E '^[A-Za-z0-9+/=]{1,76}$' | base64 --decode 2>/dev/null | gunzip 2>/dev/null; }
deadline=$(($(date +%s) + MAX_MINUTES * 60))
done=no
while [ "$done" = no ] && [ "$(date +%s)" -lt "$deadline" ]; do
  sleep 60
  for role in $roles; do
    id_var="launched_$role"
    console "${!id_var}" "$work/console-$role.txt"
    steps "$role" "$work/console-$role.txt" || { say "The $role server failed"; exit 1; }
  done
  for n in $(grep -oE 'BENCH-PART-END [0-9]+' "$work/console-conductor.txt" | awk '{ print $2 }'); do
    [ -s "$work/part-$n.txt" ] && continue
    if sed -n "/^BENCH-PART-BEGIN $n\$/,/^BENCH-PART-END $n\$/p" "$work/console-conductor.txt" |
      decode > "$work/part-$n.txt" && [ -s "$work/part-$n.txt" ]; then
      say "Step $n's result read"
      # Kept as it comes, so a run that fails or is stopped keeps its steps.
      cat "$work/part-$n.txt" >> "$file.steps"
    else
      rm -f "$work/part-$n.txt"
    fi
  done
  if grep -q BENCH-RESULT-END "$work/console-conductor.txt" &&
    sed -n '/BENCH-RESULT-BEGIN/,/BENCH-RESULT-END/p' "$work/console-conductor.txt" |
    decode > "$work/summary.txt" && [ -s "$work/summary.txt" ]; then
    done=yes
  fi
done
[ "$done" = yes ] || { say "No result within $MAX_MINUTES minutes"; exit 1; }
{
  cat "$work/summary.txt"
  n=1
  while [ -s "$work/part-$n.txt" ]; do cat "$work/part-$n.txt"; n=$((n + 1)); done
  for role in a b; do
    awk -v role="$role" '/RELAY-COUNTERS-BEGIN/ { block = ""; on = 1; next }
         /RELAY-COUNTERS-END/ { last = block; on = 0; next }
         on { block = block $0 "\n" }
         END { printf "RELAY %s COUNTERS (last report):\n%s", role, last }' "$work/console-$role.txt"
  done
} > "$file"
rm -f "$file.steps"
say "Result: $file"
echo
grep -E '^(RELAY TYPE|LOAD STATUS|CONNECTED|STEP |DEVICES |Error)' "$file" || true
