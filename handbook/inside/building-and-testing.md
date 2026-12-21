# Building and testing

Everything builds and runs inside Docker through one script, `./run`, so Rust
need not be installed. `./run` alone lists every command with what it does.

## The containers

| Service | Network | Project folder | Used for |
|---|---|---|---|
| `dev` | none | read-only | build, test, lint, load tests, `./run shell` |
| `net` | yes | read-only | `./run fetch`: crates, the published ones the copies in `vendor/` stand for, and the advisory database |
| `edit` | none | writable | `./run fmt`, the one command that changes the project |
| `fuzz` | none | read-only | fuzzing, with its own image and nightly compiler |
| `fuzz-net` | yes | read-only | the fuzz crate's dependencies |

- Builds and tests never reach the network. `./run fetch` runs by itself
  when a lock file has changed.
- The build image's base is pinned by digest (Rust 1.91) and cargo-deny by
  checksum; perf comes from Debian's packages as they are when the image is
  built. The fuzz image uses a dated nightly.
- The `dev` container has `NET_ADMIN`, for the tests of local discovery
  and for a large UDP receive buffer, and a seccomp profile that allows
  io_uring.
- Build output stays in Docker volumes (`cargo-target` and others), not in
  the project folder.
- Environment variables of the host are not passed in. To give a script its
  settings (`REPEATS`, `DEVICES`, `CHAOS_SEED`, …), run it inside
  `./run shell`.

## Checking a change

```
./run fmt     format the code
./run lint    formatting, clippy with every warning an error, on 64 bits
              and for a 32-bit build (armv7), the dependency checks, the
              copies in vendor/ included, and that the fuzz targets build
./run test    every saved test
./run check   lint, then test
```

The tests are in each crate's `tests/` folder, most of them over real QUIC on
loopback, and in `src` for small units. Tests that measure rather than check
are marked `#[ignore]` and named `measure_…`. Run one by its name in
`./run shell`, with `--release -- --ignored --nocapture`; `./run discovery-test`
runs those of local discovery.

## The chaos test

`crates/moqt-relay/tests/chaos.rs` builds a whole network and does random
harm to it ([Quality](../overview/quality.md#chaos-over-the-whole-network)).
`the_network_settles_after_random_faults` (40 faults) runs in every
`./run test`; `the_network_settles_after_many_random_faults` (400) is
ignored by default. In `./run shell`:

| Setting | Meaning |
|---|---|
| `CHAOS_SEED` | Replays a run's faults in the same order, though not its timing; a failing run prints its seed |
| `CHAOS_STEPS` | Faults in a run |
| `CHAOS_RELAY_CORES` | Cores per core relay; by default 1 to 3 from the seed |
| `CHAOS_TRACE` | Adds to each step, which is always printed, which local relays have a relay above, and labels each failed fetch with its relay and step |

## Fuzzing

```
./run fuzz wire 600         the MoQT wire format, ten minutes
./run fuzz certificate 600  certificate readers
./run fuzz director 600     the director's tracks and answers
```

A `seeds` program writes the starting inputs. The corpus each run grows, and
any findings, stay in the `fuzz-out` Docker volume and are the start of the
next run.

## Load tests

The first six repeat each case (3 or 5 times), print a table of medians and
ranges or the lines of every pass, and keep the raw lines in
`/target/*-raw.txt` inside the container. The others run each case once and
print what it gave; repeat them yourself before comparing.

| Command | Measures |
|---|---|
| `moqt-relay-test` | Voice through one relay core: CPU a datagram, delivery, latency |
| `moqt-saturation` | Where one relay core saturates on voice |
| `moqt-idle-test` | What idle devices cost; reaching a device; connects a second |
| `moqt-location-test` | The location service at a million devices |
| `director-test` | What relays' reports and answers cost a director |
| `device-auth-test` | Relay CPU per handshake with and without device certificates |
| `moqt-drain-test` | A drain between two core relays with calls that move |
| `moqt-regions-test` | Three regions with real distances between them, one of them lost in four ways, or a line that fails again and again |
| `discovery-test` | Local discovery over IPv6, on a dummy interface; IPv4 is in `./run test` |
| `buffer-test`, `idle-cost` | Bare QUIC: UDP buffers, cores and sockets, idle cost |
| `moqt-profile`, `device-cert-profile` | Where the relay spends its time, with perf |

**Before and after.** Copy each build's binaries out of the target volume
before building the other, run them in turn on the same machine, and compare
medians from the same session. A fresh build replaces the binary in place.

## On AWS

`scripts/aws-idle-bench.sh`, `aws-cores-bench.sh` and `aws-drain-bench.sh`
run on the host with an AWS profile (`PROFILE=…`). They build a temporary
VPC and servers in one placement group, upload the source from
`git archive`, run the load tools there, collect the results, and delete
everything they made. `aws-bench-common.sh` holds what they share.

## Benchmarks

`./run bench` runs the micro-benchmarks: the MoQT wire format
(`crates/moqt/benches`), and the relay's rules and signature checks
(`crates/moqt-relay/benches`).
