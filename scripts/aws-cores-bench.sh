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
# server's TCP control port.
#
# What it does, with no SSH, no inbound access from the internet and no IAM
# roles:
#
# 1. Creates a temporary VPC, one subnet, an internet gateway (for
#    downloads) and a cluster placement group. The network ACL lets in only
#    traffic from inside the VPC and TCP replies for the downloads, and
#    never the control port from outside; the security group is open, so
#    AWS does not track the test's flows, which would exceed a server's
#    tracking limit.
# 2. Packs the committed source (`git archive HEAD`) into a new, private S3
#    bucket. Each server downloads it through a time-limited link, installs
#    Rust (pinned by version and checksum) and builds `moqt-relay-load`.
# 3. The load server runs every case REPEATS times and prints the RESULT
#    lines, compressed, to its serial console, with the network card's drop
#    counters. Both servers print each step to the console as it is done,
#    and the end of their log if one fails.
# 4. Reads the consoles every minute with `get-console-output`, shows the
#    steps, stops at the first failure, saves the results in OUT, and prints
#    the median per case.
# 5. Terminates the servers and deletes everything it created. This cleanup
#    also runs if the script fails or is interrupted with Ctrl-C. Each
#    server also has a hard stop after MAX_MINUTES, and shutting down
#    terminates it.
#
# Cost: two .4xlarge servers for about 40 minutes, about 1 to 2 USD per
# relay type. Both servers count against the vCPU quota for standard
# instances: a pair of .4xlarge needs 32. Run one relay type per call:
#   RELAY_TYPE=c8g.4xlarge scripts/aws-cores-bench.sh
#   RELAY_TYPE=c7i.4xlarge CASES="..." scripts/aws-cores-bench.sh
# Traffic stays in one Availability Zone inside one VPC.
#
# Settings, as environment variables:
#   PROFILE      AWS CLI profile (required)
#   REGION       AWS Region (default: the profile's)
#   ZONE         Availability Zone (default: REGION + a)
#   RELAY_TYPE   the relay server's instance type (default: c8g.4xlarge)
#   LOAD_TYPE    the load server's instance type (default: RELAY_TYPE)
#   CASES        relays:voice-streams pairs (default below, for 16 vCPUs)
#   REPEATS      runs per case (default: 5)
#   SECONDS_PER_RUN  measured seconds per run (default: 5)
#   DEVICE_THREADS   device threads on the load server (default: vCPUs - 1)
#   MAX_MINUTES  hard stop per server (default: 75)
#   RUN_TIMEOUT  seconds after which one run counts as failed (default: 60)
#   OUT          where the results go (default: bench-raw/aws)
set -euo pipefail
cd "$(dirname "$0")/.."

PROFILE=${PROFILE:?set PROFILE to your AWS CLI profile}
REGION=${REGION:-$(aws configure get region --profile "$PROFILE")}
ZONE=${ZONE:-${REGION}a}
RELAY_TYPE=${RELAY_TYPE:-c8g.4xlarge}
LOAD_TYPE=${LOAD_TYPE:-$RELAY_TYPE}
# The cost per datagram is the measure, so the relays need not be
# saturated: about 750 voice streams a relay, which one load server of the
# same size can drive for every case.
CASES=${CASES:-1:750 4:3000 8:6000 15:11250 16:12000}
REPEATS=${REPEATS:-5}
SECONDS_PER_RUN=${SECONDS_PER_RUN:-5}
DEVICE_THREADS=${DEVICE_THREADS:-}
MAX_MINUTES=${MAX_MINUTES:-75}
RUN_TIMEOUT=${RUN_TIMEOUT:-60}
OUT=${OUT:-bench-raw/aws}
RUST_VERSION=1.91.1
RUSTUP_VERSION=1.28.2
NAME=relay-cores-bench
CONTROL_PORT=18000
RELAY_IP=10.77.0.11
LOAD_IP=10.77.0.21
PATH="$HOME/.local/bin:$PATH"

aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }
say() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
tags() { echo "ResourceType=$1,Tags=[{Key=Name,Value=$NAME},{Key=Project,Value=relay-bench}]"; }

if ! git diff --quiet HEAD -- tools/moqt-relay-load crates Cargo.toml Cargo.lock; then
  say "Note: uncommitted changes are not included; the servers get HEAD."
fi
account=$(aws_ sts get-caller-identity --query Account --output text) ||
  { say "Not logged in. Run: aws login --profile $PROFILE"; exit 1; }
quota=$(aws_ service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A \
  --query Quota.Value --output text 2>/dev/null || echo unknown)
say "Region $REGION, zone $ZONE, standard instance quota: $quota vCPUs"

work=$(mktemp -d)
stamp=$(date +%Y%m%d%H%M%S)
bucket="relay-bench-$account-$stamp"
group="$NAME-$stamp"
vpc="" subnet="" gateway="" table="" security="" acl=""
instances=()

cleanup() {
  set +e
  if [ ${#instances[@]} -gt 0 ]; then
    say "Terminating servers: ${instances[*]}"
    aws_ ec2 terminate-instances --instance-ids "${instances[@]}" >/dev/null
    aws_ ec2 wait instance-terminated --instance-ids "${instances[@]}"
  fi
  aws_ ec2 delete-placement-group --group-name "$group" 2>/dev/null
  # Everything in the VPC is found by looking it up, not from variables, so
  # an interrupt in the middle of creating something leaves nothing behind.
  if [ -n "$vpc" ]; then
    in_vpc="Name=vpc-id,Values=$vpc"
    for id in $(aws_ ec2 describe-security-groups --filters "$in_vpc" --output text \
      --query 'SecurityGroups[?GroupName!=`default`].GroupId'); do
      aws_ ec2 delete-security-group --group-id "$id" >/dev/null
    done
    for id in $(aws_ ec2 describe-subnets --filters "$in_vpc" --output text --query 'Subnets[].SubnetId'); do
      aws_ ec2 delete-subnet --subnet-id "$id"
    done
    for id in $(aws_ ec2 describe-network-acls --filters "$in_vpc" Name=default,Values=false \
      --output text --query 'NetworkAcls[].NetworkAclId'); do
      aws_ ec2 delete-network-acl --network-acl-id "$id"
    done
    for id in $(aws_ ec2 describe-route-tables --filters "$in_vpc" --output text \
      --query 'RouteTables[?!(Associations[?Main])].RouteTableId'); do
      aws_ ec2 delete-route-table --route-table-id "$id"
    done
    for id in $(aws_ ec2 describe-internet-gateways --filters "Name=attachment.vpc-id,Values=$vpc" \
      --output text --query 'InternetGateways[].InternetGatewayId'); do
      aws_ ec2 detach-internet-gateway --internet-gateway-id "$id" --vpc-id "$vpc"
      aws_ ec2 delete-internet-gateway --internet-gateway-id "$id"
    done
    aws_ ec2 delete-vpc --vpc-id "$vpc" && say "Deleted VPC $vpc"
  fi
  # A gateway created but not yet attached is found by its tag.
  for id in $(aws_ ec2 describe-internet-gateways --output text \
    --filters Name=tag:Project,Values=relay-bench "Name=tag:Name,Values=$NAME" \
    --query 'InternetGateways[?length(Attachments)==`0`].InternetGatewayId'); do
    aws_ ec2 delete-internet-gateway --internet-gateway-id "$id"
  done
  if aws_ s3api head-bucket --bucket "$bucket" >/dev/null 2>&1; then
    say "Deleting bucket $bucket"
    aws_ s3 rb "s3://$bucket" --force >/dev/null
  fi
  rm -rf "$work"
}
trap cleanup EXIT

say "Creating VPC"
vpc=$(aws_ ec2 create-vpc --cidr-block 10.77.0.0/16 \
  --tag-specifications "$(tags vpc)" --query Vpc.VpcId --output text)
aws_ ec2 wait vpc-available --vpc-ids "$vpc"
subnet=$(aws_ ec2 create-subnet --vpc-id "$vpc" --availability-zone "$ZONE" \
  --cidr-block 10.77.0.0/24 --tag-specifications "$(tags subnet)" --query Subnet.SubnetId --output text)
gateway=$(aws_ ec2 create-internet-gateway --tag-specifications "$(tags internet-gateway)" \
  --query InternetGateway.InternetGatewayId --output text)
aws_ ec2 attach-internet-gateway --internet-gateway-id "$gateway" --vpc-id "$vpc"
table=$(aws_ ec2 create-route-table --vpc-id "$vpc" --tag-specifications "$(tags route-table)" \
  --query RouteTable.RouteTableId --output text)
aws_ ec2 create-route --route-table-id "$table" --destination-cidr-block 0.0.0.0/0 --gateway-id "$gateway" >/dev/null
aws_ ec2 associate-route-table --route-table-id "$table" --subnet-id "$subnet" >/dev/null

# An open security group, so no flow is tracked; the network ACL filters.
security=$(aws_ ec2 create-security-group --vpc-id "$vpc" --group-name "$group" \
  --description "relay bench, untracked; the network ACL filters" \
  --tag-specifications "$(tags security-group)" --query GroupId --output text)
aws_ ec2 authorize-security-group-ingress --group-id "$security" --ip-permissions \
  "IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]" >/dev/null
acl=$(aws_ ec2 create-network-acl --vpc-id "$vpc" --tag-specifications "$(tags network-acl)" \
  --query NetworkAcl.NetworkAclId --output text)
entry() { aws_ ec2 create-network-acl-entry --network-acl-id "$acl" "$@"; }
entry --ingress --rule-number 100 --protocol -1 --rule-action allow --cidr-block 10.77.0.0/16
entry --ingress --rule-number 105 --protocol tcp --port-range From=$CONTROL_PORT,To=$CONTROL_PORT --rule-action deny --cidr-block 0.0.0.0/0
entry --ingress --rule-number 110 --protocol tcp --port-range From=1024,To=65535 --rule-action allow --cidr-block 0.0.0.0/0
entry --egress --rule-number 100 --protocol -1 --rule-action allow --cidr-block 0.0.0.0/0
association=$(aws_ ec2 describe-network-acls --filters "Name=association.subnet-id,Values=$subnet" --output text \
  --query "NetworkAcls[0].Associations[?SubnetId=='$subnet'].NetworkAclAssociationId | [0]")
aws_ ec2 replace-network-acl-association --association-id "$association" --network-acl-id "$acl" >/dev/null
aws_ ec2 create-placement-group --group-name "$group" --strategy cluster \
  --tag-specifications "$(tags placement-group)" >/dev/null

say "Creating private bucket $bucket"
aws_ s3api create-bucket --bucket "$bucket" \
  --create-bucket-configuration "LocationConstraint=$REGION" >/dev/null
aws_ s3api put-public-access-block --bucket "$bucket" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
git archive --format=tar.gz -o "$work/source.tar.gz" HEAD
aws_ s3 cp --quiet "$work/source.tar.gz" "s3://$bucket/source.tar.gz"
source_url=$(aws_ s3 presign "s3://$bucket/source.tar.gz" --expires-in 7200)

# Shared start of both servers' user data: hard stop, source, Rust, build.
# Each step done is printed to the serial console (BENCH-STEP), and a step
# that fails prints BENCH-FAILED with the end of the server's log there, so
# the script sees it within a minute.
prologue() {
  cat <<EOF
#!/bin/bash
shutdown -h +$MAX_MINUTES
export HOME=/root
exec > /var/log/relay-cores-bench.log 2>&1
set -x
step() { echo "BENCH-STEP \$*" > /dev/console; }
fail() {
  { echo "BENCH-FAILED \$*"; tail -n 30 /var/log/relay-cores-bench.log; } > /dev/console
  exit 1
}
mkdir -p /bench && cd /bench
curl -sSf '$source_url' | tar xz || fail "source download"
dnf install -y -q gcc ethtool || fail "dnf install"
# The Rust installer, pinned by version and SHA-256, not piped from the
# network into a shell.
case \$(uname -m) in
  aarch64) target=aarch64-unknown-linux-gnu; sum=e3853c5a252fca15252d07cb23a1bdd9377a8c6f3efa01531109281ae47f841c ;;
  x86_64) target=x86_64-unknown-linux-gnu; sum=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c ;;
esac
curl -sSf -o /tmp/rustup-init https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/\$target/rustup-init ||
  fail "rustup download"
echo "\$sum  /tmp/rustup-init" | sha256sum -c - || fail "rustup checksum"
chmod +x /tmp/rustup-init && /tmp/rustup-init -y -q --profile minimal --default-toolchain $RUST_VERSION ||
  fail "rust install"
. /root/.cargo/env
cargo build --release -q --locked -p moqt-relay-load || fail "build"
step "built after \$SECONDS s"
BIN=/bench/target/release/moqt-relay-load
ulimit -n 200000
DEV=\$(ip route show default | awk '{print \$5; exit}')
# The network card's drop counters: allowances exceeded and queue drops.
counters() { ethtool -S "\$DEV" | grep -E 'allowance_exceeded|queue_[0-9]+_rx_drops' | grep -v ': 0\$'; }
EOF
}

image() { # instance type
  local arch=x86_64
  case $1 in *g.* | *gd.* | *gn.*) arch=arm64 ;; esac
  aws_ ssm get-parameter --query Parameter.Value --output text \
    --name "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-$arch"
}

{ prologue; cat <<EOF
( while sleep 120; do { echo RELAY-COUNTERS-BEGIN; counters; echo RELAY-COUNTERS-END; } > /dev/console; done ) &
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
for attempt in \$(seq 240); do
  timeout 1 bash -c '</dev/tcp/$RELAY_IP/$CONTROL_PORT' 2>/dev/null && break
  [ \$attempt = 240 ] && fail "no relay-host on $RELAY_IP:$CONTROL_PORT within 20 minutes"
  sleep 5
done
step "relay-host reached"
threads=${DEVICE_THREADS:-\$((\$(nproc) - 1))}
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
{
  echo BENCH-RESULT-BEGIN
  gzip -9 -c /bench/result.txt | base64 -w 76
  echo BENCH-RESULT-END
} > /dev/console
EOF
} > "$work/load.sh"

launch() { # role type interface-json user-data
  aws_ ec2 run-instances --image-id "$(image "$2")" --instance-type "$2" \
    --placement "AvailabilityZone=$ZONE,GroupName=$group" \
    --network-interfaces "file://$3" \
    --instance-initiated-shutdown-behavior terminate \
    --metadata-options HttpTokens=required \
    --user-data "file://$4" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME-$1},{Key=Project,Value=relay-bench}]" \
    --query 'Instances[0].InstanceId' --output text
}
echo "[{\"DeviceIndex\":0,\"SubnetId\":\"$subnet\",\"Groups\":[\"$security\"],\"AssociatePublicIpAddress\":true,\"PrivateIpAddress\":\"$RELAY_IP\"}]" \
  > "$work/interface-relay.json"
echo "[{\"DeviceIndex\":0,\"SubnetId\":\"$subnet\",\"Groups\":[\"$security\"],\"AssociatePublicIpAddress\":true,\"PrivateIpAddress\":\"$LOAD_IP\"}]" \
  > "$work/interface-load.json"
relay_id=$(launch relay "$RELAY_TYPE" "$work/interface-relay.json" "$work/relay.sh")
instances+=("$relay_id")
load_id=$(launch load "$LOAD_TYPE" "$work/interface-load.json" "$work/load.sh")
instances+=("$load_id")
say "Started relay $relay_id ($RELAY_TYPE), load $load_id ($LOAD_TYPE)"

mkdir -p "$OUT"
file="$OUT/$(date +%Y-%m-%d)-cores-$RELAY_TYPE.txt"
deadline=$(($(date +%s) + MAX_MINUTES * 60))
console() { # instance-id file
  aws_ ec2 get-console-output --instance-id "$1" --latest --output text \
    --query Output 2>/dev/null | tr -d '\r' > "$2" || true
}
# Shows a server's steps not shown yet; returns 1 if one failed.
steps() { # role console-file
  local lines count
  lines=$(grep -oE 'BENCH-(STEP|FAILED) .*' "$2" || true)
  count=$(cat "$work/shown-$1" 2>/dev/null || echo 0)
  if [ -n "$lines" ]; then
    tail -n +$((count + 1)) <<<"$lines" | while read -r line; do say "$1: ${line#BENCH-STEP }"; done
    wc -l <<<"$lines" > "$work/shown-$1"
  fi
  if grep -q BENCH-FAILED "$2"; then
    sed -n '/BENCH-FAILED/,$p' "$2" | head -n 40 >&2
    return 1
  fi
}
done=no
while [ "$done" = no ] && [ "$(date +%s)" -lt "$deadline" ]; do
  sleep 60
  console "$relay_id" "$work/relay-console.txt"
  console "$load_id" "$work/console.txt"
  steps relay "$work/relay-console.txt" || { say "The relay server failed"; exit 1; }
  steps load "$work/console.txt" || { say "The load server failed"; exit 1; }
  if grep -q BENCH-RESULT-END "$work/console.txt" &&
    sed -n '/BENCH-RESULT-BEGIN/,/BENCH-RESULT-END/p' "$work/console.txt" |
    tr -d '\r' | grep -E '^[A-Za-z0-9+/=]{1,76}$' | base64 --decode 2>/dev/null |
      gunzip > "$file" 2>/dev/null; then
    awk '/RELAY-COUNTERS-BEGIN/ { block = ""; on = 1; next }
         /RELAY-COUNTERS-END/ { last = block; on = 0; next }
         on { block = block $0 "\n" }
         END { printf "RELAY COUNTERS (last report):\n%s", last }' \
      "$work/relay-console.txt" >> "$file"
    say "Result: $file"
    done=yes
  fi
done
[ "$done" = yes ] || { say "No result within $MAX_MINUTES minutes"; exit 1; }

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
