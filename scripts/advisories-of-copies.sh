#!/bin/sh
# The advisories that cover our copies of published crates in vendor/.
# cargo-deny checks only what comes from a registry: a crate used from a
# folder is passed over without a word, whatever its version. So this makes
# the workspace again in a folder of its own, without the copies and with
# the published crate of the same version in each one's place, and checks
# that.
#
#   advisories-of-copies.sh fetch   download the published crates (./run fetch)
#   advisories-of-copies.sh check   check them, with no network (./run lint)
#
# The new folder has no vendor/, so whatever else still points into it stops
# this with an error.
#
# PROJECT is the folder to check, this one by default.
set -eu

case "${1:-}" in
  fetch) offline= ;;
  check) offline=--offline ;;
  *) echo "usage: $0 fetch|check" >&2; exit 2 ;;
esac
project=${PROJECT:-$(cd "$(dirname "$0")/.." && pwd)}
tree=$(mktemp -d)
trap 'rm -rf "$tree"' EXIT
tar -C "$project" -cf - Cargo.toml Cargo.lock deny.toml crates tools | tar -C "$tree" -xf -
cd "$tree"
awk '/^\[/ { patch = /^\[patch[].]/ } !patch' "$project/Cargo.toml" > Cargo.toml

# The crates a lock file names without a registry, one "name version" a
# line. With the copies those are our own crates and the copies; without,
# our own alone.
local_crates() {
  awk '/^\[/ { if (crate) print crate; crate = ""; name = "" }
       /^name = /  { gsub(/"/, ""); name = $3 }
       /^version = / && name { gsub(/"/, ""); crate = name " " $3 }
       /^source = /  { crate = "" }
       END { if (crate) print crate }' "$1"
}
local_crates Cargo.lock > with-copies
# This looks only the copies up again, and leaves every other crate at its
# version.
cargo update --quiet $offline --workspace
local_crates Cargo.lock > without-copies
grep -vxF -f without-copies with-copies > copies ||
  { echo "no copies in $project/Cargo.lock" >&2; exit 1; }
while read -r crate version; do
  cargo update --quiet $offline --package "$crate" --precise "$version" < /dev/null
done < copies
# Each copy must now be a published crate of its own version, or the check
# below would pass over it again.
while read -r crate version; do
  grep -A2 "^name = \"$crate\"\$" Cargo.lock | tr '\n' ' ' |
    grep -q "version = \"$version\" source = \"registry+" ||
    { echo "$crate $version is not checked" >&2; exit 1; }
  echo "$crate $version: checked as published"
done < copies

if [ "$1" = fetch ]; then
  cargo fetch --quiet --locked
else
  cargo deny --log-level error --offline check advisories
fi
