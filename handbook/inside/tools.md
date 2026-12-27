# The load tools

Programs in `tools/` that drive the real relay, director and location server
with simulated devices and print their figures. The `./run` load commands
call them through `scripts/` ([Building and testing](building-and-testing.md#load-tests));
they can also be run by hand in `./run shell`. Options are `--name value`
pairs; none reads a file. Most print one `RESULT` line a run, of
`key=value` pairs, which the scripts collect.

## moqt-relay-load

Voice through one or more relay cores: devices send a datagram every 20 ms,
subscribers take them. Measures relay CPU a datagram in and out, delivery
and latency.

| Option | Default | |
|---|---|---|
| `--devices` | 100 | Devices sending |
| `--subscribers` | 1 | Subscribers taking every device |
| `--seconds` | 5 | Length of the run |
| `--payload` | 120 | Bytes a datagram |
| `--relays` | 1 | Relay cores, 1 to 200 |
| `--below` | 0 | 1: the devices send at a relay below, linked to a relay above |
| `--shared-port` | 0 | 1: all relay cores on one port |
| `--device-threads` | 1 | Threads for the devices |
| `--key-exchange` | `p256` | What the devices offer |
| `--part` | `whole` | `relay-host`, `relay-run` or `load`, for two servers |

`RESULT`: devices, subscribers, sent, delivered, `relay_cpu`, `us_per_in`,
`us_per_out`, `p50_ms`, `p99_ms`, `max_ms`, the load side's own CPU, and
`valid`: whether the load side kept up, without which the run does not
count.

## moqt-idle-load

What idle devices cost: each holds a connection, keeps alive, and with
`--subscribe 1` a waiting subscription. Measures memory a device, idle CPU,
connects a second and their CPU, and how long it takes to reach a device each
way; with `--drain` a drain instead.

| Option | Default | |
|---|---|---|
| `--devices` | 1000 | |
| `--subscribe` | 1 | A waiting subscription per device |
| `--keepalive` | 25 | Seconds between keep-alives |
| `--concurrency` | 8 | Connects at once |
| `--sockets` | 64 | Sockets the devices share; with a few the load is slower than the relay |
| `--reach` | 1000 | Devices reached each way |
| `--auth` | 0 | 1: every device with its own certificate |
| `--drain` | 0 | Drain at this many devices a second and measure the relay's CPU, instead of reaching devices; 0: no drain |
| `--key-exchange` | `p256` | |

`RESULT`: `connect_per_s`, `connect_cpu_us`, `relay_kb_per_device`,
`idle_cpu`, `down_p50_ms`, `down_p99_ms`, `up_p50_ms`, `up_p99_ms`, and more.

Two more parts, for real servers:

- `--part relay-host` and `--part load`: the relay on one server, a million
  devices and calls from another, steered over a TCP control port. Prints
  `RESULT network`, `RESULT calls` and `RESULT restart` lines.
- `--part drain` and `--part fleet`: two core relays, a location server and
  device fleets, then a drain or a fault (`--mean`: `drain`, `kill-a`,
  `kill-b`, `kill-location`, `both-down`, `nat-reboot`, `silent-b`,
  `cut-cores`), with calls that must move. Prints a timeline of voice lost a
  second, and the gap of each call leg that lost voice or did not move.

And one for a whole network in one container, `--part regions`, which
`./run moqt-regions-test` runs: the real programs of three regions, each
region in a Linux network of its own, with `netem` delaying what passes
between them by real distances (`--ways`, round trips in ms: 90, 160 and 220
unless given). Devices, calls and a ring a second go between all of them;
then the first region is struck (`--fault`; the script runs the first four
side by side, or those `FAULTS` names):

- `dark`: cut off from everything, its own devices too;
- `power`: all its programs killed, and started again later;
- `island`: cut off from the other regions only;
- `stop`: one of its core relays told to stop;
- `site`: its devices' network, with its local relay, cut off from
  everything, as when the line of a site is down;
- `near`: that network cut off from its own region's servers only.

It prints when the devices were back and where, how long each kind of call
was silent each way, how long each kind of ring did not arrive and why, when
the directors stopped naming the lost relays, and what every location server
knows at the end. How long the fault lasts is `--down`, so
`FAULTS=island ./run moqt-regions-test --down 10` is a line broken for 10 s.
`--times` cuts the line again and again, `--up` seconds after each cut, and
`--loss` is the share of packets lost meanwhile and between two cuts. So

    FAULTS="island site near" ./run moqt-regions-test \
      --times 4 --down 3 --up 7 --loss 100,5 --keepalive 25 --idle 75

is a bad line at each of the three places, with devices as patient as real
ones. `lost_s_each` is the voice each call lost: over the first two lines
at least what the line itself took, at `near` there is another way around
it. `LINKS` says how often relays connected to the core relays
meanwhile and how often a local relay moved, which a bad line alone should
not cause.
`--silence` tries devices that leave a relay once their call
has been silent that long.
`--pools` lets that many devices a region, and as many at its local relay, put
one call after another into a pool that every server session watches, across
the regions. `POOL` gives, by the region of the device and the one that
watches, how long after a call began it was seen (`ms`), how many were not
(`unseen`), and how long after the fault the first and the last of those began
(`first_ms`, `last_ms`).
`--hold` holds every call that long before the fault: its server pauses
its subscription to the device's voice, and then resumes it. In about half
the calls of each pair of regions a second session of the server at the same
core relay listens meanwhile without pausing (`warm`), so the relays keep
the voice coming to that relay; in the others (`cold`) they pause the device.
`HOLD` gives, by kind and regions, how long after the resume the first frame
came (`back_ms`), how long the resume took to be answered, and how many
frames the device sent while held, of `frames_held`.

## moqt-location-load

The location service at a million simulated devices, in phases: a relay's
feed, a location server catching up, devices moving at rising rates
(`--rates`) with the servers' lag, lookups in memory, lookups over the
network with 1 and 64 in flight (`--lookup-windows`), a core relay that takes
the feed as a relay below's, over two links that then close, and a relay below
with 10,000 and 50,000 waiting subscriptions (`--waiting`) whose link closes,
a new location server filled from another, and one of another region that
follows it, each while nothing changes and while 20,000 devices a second move
(`--told-moves`, for `--told-seconds`), and devices moving while 0, 1 and 5
servers of other regions follow. The follower connects from 127.0.0.2, so that
`tc` can give that connection alone a long way.
Where a relay's thread also carries voice, the longest it was away from a 1 ms
timer.
One `RESULT phase=…` line per phase or step.

## director-load

Starts the `director` program and plays many relays against it: what a
relay's state report costs the director, its memory a relay, and what an
answer costs and how long it takes. `--relays` (1,000), `--every` (1,000 ms),
`--networks` (round-trip figures per relay), `--asks` (2,000).

## device-handshake-bench

Relay CPU per QUIC handshake, with no client certificate, P-256 or Ed25519,
full and resumed with a ticket, and the bytes and datagrams of a connect.
`--devices`, `--concurrency`, `--key-exchange`, `--cases`.

## moqt-fetch-load

Devices fetching one software image through a relay while calls carry voice:
relay CPU a megabyte, update time per device, voice latency before and during.
`--devices` (1,000), `--image` (3 MiB), `--chunk`, `--calls` (50),
`--fetch-streams` (64), `--cache` (1), `--stalled` (devices that read
nothing).

## quic-idle

Bare QUIC with no MoQT: what idle connections and handshakes cost, over UDP
buffer sizes, cores and sockets. `./run idle-cost` and `./run buffer-test`.
One thread at a time serves a socket, so a side with one socket uses about one
core for QUIC.
