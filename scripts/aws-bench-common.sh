# What the AWS scripts share, sourced by them: the settings, a temporary
# VPC and private bucket, two servers in one cluster placement group, the
# servers' progress read from their serial consoles, and the cleanup. Not
# run by itself.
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
#    Rust (pinned by version and checksum) and builds PACKAGES.
# 3. Both servers print each step to their serial console as it is done
#    (BENCH-STEP), and the end of their log when one fails (BENCH-FAILED).
#    The load server prints its result there, compressed, between
#    BENCH-RESULT-BEGIN and BENCH-RESULT-END.
# 4. Reads the consoles every minute with `get-console-output`, shows the
#    steps, stops at the first failure, and saves the result.
# 5. Terminates the servers and deletes everything it created. This cleanup
#    also runs if the script fails or is interrupted with Ctrl-C. Each
#    server also has a hard stop after MAX_MINUTES, and shutting down
#    terminates it.
#
# The calling script sets NAME, PACKAGES and its own defaults first, then
# sources this file, calls bench_start with the two servers' scripts (each
# begun with `prologue`), and bench_wait with the file for the result. A
# bench of more servers calls bench_launch for each and waits itself.
#
# Settings, as environment variables:
#   PROFILE      AWS CLI profile (required)
#   REGION       AWS Region (default: the profile's)
#   ZONE         Availability Zone (default: REGION + a)
#   RELAY_TYPE   the relay server's instance type
#   LOAD_TYPE    the load server's instance type (default: RELAY_TYPE)
#   MAX_MINUTES  hard stop per server
#   OUT          where the results go (default: bench-raw/aws)

PROFILE=${PROFILE:?set PROFILE to your AWS CLI profile}
REGION=${REGION:-$(aws configure get region --profile "$PROFILE")}
ZONE=${ZONE:-${REGION}a}
LOAD_TYPE=${LOAD_TYPE:-$RELAY_TYPE}
OUT=${OUT:-bench-raw/aws}
RUST_VERSION=1.91.1
RUSTUP_VERSION=1.28.2
CONTROL_PORT=18000
RELAY_IP=10.77.0.11
LOAD_IP=10.77.0.21
PATH="$HOME/.local/bin:$PATH"

aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }
say() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
tags() { echo "ResourceType=$1,Tags=[{Key=Name,Value=$NAME},{Key=Project,Value=relay-bench}]"; }

if ! git diff --quiet HEAD -- tools crates Cargo.toml Cargo.lock; then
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
  local packages="" package
  for package in $PACKAGES; do packages="$packages -p $package"; done
  cat <<EOF
#!/bin/bash
shutdown -h +$MAX_MINUTES
export HOME=/root
exec > /var/log/relay-bench.log 2>&1
set -x
step() { echo "BENCH-STEP \$*" > /dev/console; }
fail() {
  { echo "BENCH-FAILED \$*"; tail -n 30 /var/log/relay-bench.log; } > /dev/console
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
cargo build --release -q --locked$packages || fail "build"
step "built after \$SECONDS s"
ulimit -n 200000
DEV=\$(ip route show default | awk '{print \$5; exit}')
# The network card's drop counters: allowances exceeded and queue drops.
counters() { ethtool -S "\$DEV" | grep -E 'allowance_exceeded|queue_[0-9]+_rx_drops' | grep -v ': 0\$'; }
# The relay server's counters, every two minutes, for the result, with
# where the network card's interrupts land, CPU by CPU.
relay_counters() {
  ( while sleep 120; do
      { echo RELAY-COUNTERS-BEGIN; counters; grep -E 'CPU|Tx-Rx' /proc/interrupts; echo RELAY-COUNTERS-END; } > /dev/console
    done ) &
}
# The load server's result, compressed, to the console.
print_result() {
  {
    echo BENCH-RESULT-BEGIN
    gzip -9 -c "\$1" | base64 -w 76
    echo BENCH-RESULT-END
  } > /dev/console
}
EOF
}

image() { # instance type
  local arch=x86_64
  case $1 in *g.* | *gd.* | *gn.*) arch=arm64 ;; esac
  aws_ ssm get-parameter --query Parameter.Value --output text \
    --name "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-$arch"
}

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

# Starts the relay server and the load server with their user data.
bench_start() { # relay-script load-script
  echo "[{\"DeviceIndex\":0,\"SubnetId\":\"$subnet\",\"Groups\":[\"$security\"],\"AssociatePublicIpAddress\":true,\"PrivateIpAddress\":\"$RELAY_IP\"}]" \
    > "$work/interface-relay.json"
  echo "[{\"DeviceIndex\":0,\"SubnetId\":\"$subnet\",\"Groups\":[\"$security\"],\"AssociatePublicIpAddress\":true,\"PrivateIpAddress\":\"$LOAD_IP\"}]" \
    > "$work/interface-load.json"
  relay_id=$(launch relay "$RELAY_TYPE" "$work/interface-relay.json" "$1")
  instances+=("$relay_id")
  load_id=$(launch load "$LOAD_TYPE" "$work/interface-load.json" "$2")
  instances+=("$load_id")
  say "Started relay $relay_id ($RELAY_TYPE), load $load_id ($LOAD_TYPE)"
}

# Starts one server of a bench with more than two: its role (letters
# only), instance type, private address and user data; its instance ID is
# then in launched_<role>.
bench_launch() { # role type ip user-data
  echo "[{\"DeviceIndex\":0,\"SubnetId\":\"$subnet\",\"Groups\":[\"$security\"],\"AssociatePublicIpAddress\":true,\"PrivateIpAddress\":\"$3\"}]" \
    > "$work/interface-$1.json"
  local id
  id=$(launch "$1" "$2" "$work/interface-$1.json" "$4")
  instances+=("$id")
  printf -v "launched_$1" '%s' "$id"
  say "Started $1 $id ($2, $3)"
}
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

# Waits for the load server's result and saves it in `file`, with the
# relay server's last network-card counters; exits at the first failure
# or after MAX_MINUTES.
bench_wait() { # file
  local file=$1 deadline done=no
  mkdir -p "$(dirname "$file")"
  deadline=$(($(date +%s) + MAX_MINUTES * 60))
  while [ "$done" = no ] && [ "$(date +%s)" -lt "$deadline" ]; do
    sleep 60
    console "$relay_id" "$work/relay-console.txt"
    console "$load_id" "$work/console.txt"
    steps relay "$work/relay-console.txt" || { say "The relay server failed"; exit 1; }
    steps load "$work/console.txt" || { say "The load server failed"; exit 1; }
    if grep -q BENCH-RESULT-END "$work/console.txt" &&
      sed -n '/BENCH-RESULT-BEGIN/,/BENCH-RESULT-END/p' "$work/console.txt" |
      grep -E '^[A-Za-z0-9+/=]{1,76}$' | base64 --decode 2>/dev/null |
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
}
