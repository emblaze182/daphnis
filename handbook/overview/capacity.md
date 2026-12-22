# Capacity and cost

[Back to the handbook](../README.md)

What one server carries, and what each device, call and connect costs it.
Every figure was measured with the project's own load tools, whose commands
are named; only the last section calculates from them.

Two kinds of measurement:

- **On loopback** (`./run …`): an Apple M4 Max, arm64, Linux in Docker, the
  load and the relay on one machine. Loopback is not a network: these figures
  show what the code costs, and how a change moves it. They were measured
  again for this handbook in December 2026, but for the table on the
  post-quantum key exchange, whose page gives each date. Voice, idle devices
  and lookups were measured last, on 22 December, after one task had taken
  over all connections of a core; the other figures are from before that.
- **On AWS** (`scripts/aws-*.sh`): two or more servers, often of different
  sizes, in one cluster placement group, Amazon Linux 2023, kernel 6.18, over a
  real network. Each says when it ran. The code has changed since, mostly to the
  better: where it matters, the text says how.

## What decides a server's size

| What | Cost | Where it shows |
|---|---|---|
| Memory | 23.5 KB a device, 31 KB with a waiting subscription, 34 KB with a certificate too (loopback) | Idle devices; it runs out first |
| CPU while idle | one keep-alive, 8 to 26 µs on loopback: about 1 µs a device a second or less at a 25 s keep-alive (0.41 µs on Graviton4) | Idle devices |
| CPU for voice | 3 to 5 µs a datagram on loopback from 2,000 devices up; 7.5 to 13 µs on Graviton4 on AWS, on older code | Calls |
| CPU a connect | 120 to 142 µs on loopback without certificates, about 217 µs with; 430 to 520 µs on Graviton4 with the device's certificate checked | Reconnect storms |
| The host's packet allowance | AWS caps the packets a second an instance sends and receives | Voice and storms |

So a relay server's memory sets how many devices it holds, its cores how many
calls it carries and how fast it takes devices back after an outage, and on
AWS the instance's packet allowance can stop both before either.

## Voice through one relay core

`./run moqt-saturation`: every device sends a 120-byte datagram every 20 ms,
one subscriber takes every device, on one relay core. Median of 3 runs.

| Devices talking | Datagrams a second | Relay core | Delivered | p50 | p99 |
|---|---|---|---|---|---|
| 3,000 | 150,000 | 57 % | 100 % | 0.43 ms | 1.0 ms |
| 5,000 | 250,000 | 80 % | 100 % | 0.50 ms | 1.3 ms |
| 6,000 | 300,000 | 96 % | 100 % | 0.90 ms | 1.7 ms |
| 6,500 | 286,000 | 100 % | 88 % | 49 ms | 60 ms |
| 7,000 | 272,000 | 100 % | 78 % | 53 ms | 63 ms |

One core carries about 6,000 devices talking at once, at 3.2 µs a datagram.
At 6,500 it is full: voice waits and is lost. A call is two such devices.

`./run moqt-relay-test`, below saturation, median of 3 runs, the relay's CPU
for a datagram in; "Delivered" is the worst run:

| Devices | Subscribers | µs a datagram in | µs a datagram out | Delivered | p99 |
|---|---|---|---|---|---|
| 1,000 | 1 | 7.2 | 7.2 | 99.94 % | 2.5 ms |
| 2,000 | 1 | 4.8 | 4.8 | 99.98 % | 1.3 ms |
| 3,000 | 1 | 3.5 | 3.5 | 99.95 % | 1.3 ms |
| 4,000 | 1 | 2.9 | 2.9 | 99.92 % | 1.5 ms |
| 1,000 | 4 | 8.5 | 2.1 | 99.93 % | 2.4 ms |

The cost a datagram falls as load rises: a busy core takes many datagrams at
each wake-up. A datagram copied to four subscribers costs 2 µs a copy.

## Idle devices

`./run moqt-idle-test`: one relay on one thread; each device holds one
connection and sends a keep-alive every 10 s, and with a waiting subscription
also holds a SUBSCRIBE for its incoming track. Median of 3 runs.

| Devices | Waiting subscription | Memory a device | Relay CPU idle | CPU a keep-alive | Connects a second | CPU a connect |
|---|---|---|---|---|---|---|
| 1,000 | no | 26.1 KB | 0.3 % of a core | 25 µs | 8,300 | 120 µs |
| 10,000 | no | 23.4 KB | 3.0 % | 26 µs | 8,300 | 120 µs |
| 30,000 | no | 23.5 KB | 9.1 % | 26 µs | 8,300 | 121 µs |
| 1,000 | yes | 32.1 KB | 0.3 % | 10 µs | 900 | 142 µs |
| 10,000 | yes | 31.1 KB | 1.0 % | 10 µs | 4,900 | 136 µs |
| 30,000 | yes | 31.4 KB | 2.3 % | 8 µs | 6,000 | 137 µs |

- **Memory** is how much the relay's resident memory grew, divided by the
  devices: the session and its QUIC connection, and with the waiting
  subscription its track too.
- **Idle CPU** is the keep-alives: 8 to 26 µs each, so a device costs 1 to
  3 µs a second at a 10 s keep-alive and about 1 µs or less at 25 s. The fewer
  arrive together, the more each costs. On AWS's
  Graviton4, 0.41 µs a second at 25 s.
- **Connects a second** at 1,000 devices with a subscription are the run's
  own pace, too short to show the relay's.
- **Reaching a waiting device** from a server takes 0.18 to 0.19 ms at the
  median and 0.23 to 0.25 ms at p99, and a device reaching a server 0.22 ms
  and 0.33 to 0.37 ms: one hop through the relay, 72 to 110 µs of its CPU
  each.
- **30,000 devices subscribing at once** were all subscribed in each of three
  runs. For such bursts the relay asks the kernel for an 8 MB UDP receive
  buffer (`--receive-buffer`); with it the burst, from 64 sockets, lost about
  147,000 datagrams at the relay's socket (median), which QUIC sent again.
  With the kernel's default of about 200 KB, an earlier build lost 280,000,
  against 192,000 with 8 MB, and in some runs a few devices lost every try and
  were closed.

## The location service

`./run moqt-location-test`: two location servers, a relay pushing a million
devices to both, lookups over the network, a new location server filled
from another one, and one of another region that follows it, all on loopback.
2 to 3 runs each, all alike.

| | Measured |
|---|---|
| Memory | 119 to 121 bytes a device: about 120 MB for a million |
| A location server started empty catches up with a million devices from a relay | in 0.11 to 0.14 s, for 0.11 s of its CPU |
| The same from another location server | in 0.10 to 0.14 s; the other one spends 0.03 to 0.04 s of CPU, and is away from a 1 ms timer for 3.3 ms at most |
| With five million | 0.54 to 0.58 s from a relay, 0.52 to 0.61 s from another location server |
| Meanwhile a relay's thread, which also carries voice, is away from a 1 ms timer | for 2.8 to 3.1 ms; 3.0 to 3.1 ms when idle |
| 100,000 devices changing relay every second | 8 to 9 % of a core at each location server, about 0.4 µs a change; 0.2 ms behind at p99 and at most; none needed a new snapshot |
| The same at the relay that pushes | 10 % of a core, 1.0 µs a move |
| Finding a device in memory | 92 to 101 ns |
| Lookups over the network, one at a time | 21,600 to 21,700 a second, answered in 45 to 46 µs at the median and 62 to 68 µs at p99, 19 µs of the server's CPU each |
| A location server of another region is told a million devices | in 0.20 to 0.22 s, 0.1 s of it waiting for more to send along; five million in 0.60 s |
| The same with 200 ms there and back, simulated | a million in 5.4 s; five million in 19 s, also while 3,300 changes a second come; the one that tells is away from a 1 ms timer for 7.4 ms at most (30 ms once, with a build running beside it) |
| Each server of another region that follows, at 4,000 changes a second | 17 to 24 bytes a change on the way to it, and 0.6 to 1.9 µs of CPU at the one that tells, with five following |
| Lookups over the network, 64 waiting at once | 573,000 to 577,000 a second at 67 to 68 % of a core, 1.2 µs each; answered in 110 µs at the median and 197 to 200 µs at p99 |

The same test lets a core relay take that list as the list of a relay below,
over a first link and then a second, as while the relay below changes links,
and then closes both. The longest the core relay's thread was away from the
1 ms timer, 5 runs, median:

| | 250,000 devices | A million |
|---|---|---|
| The list comes over the first link | 2.9 ms | 2.7 ms |
| It comes over a second link too | 2.8 ms | 2.8 ms |
| The first link closes, the second takes over | 2.7 ms | 3.1 ms |
| The last link closes, every device goes | 2.9 ms | 3.7 ms |

A relay below also passes on the waiting subscription of every device it has.
When its link closes they all end. The same timer in the same test, with
`--waiting 10000,50000,100000`, 5 runs, median:

| Waiting subscriptions over one link | The thread is away for | Its CPU |
|---|---|---|
| 10,000 | 3.1 ms | 0.04 s |
| 50,000 | 9.3 ms | 0.21 s |
| 100,000 | 20 ms | 0.47 s |

What is left grows with their number: a QUIC connection that ends wakes all its
open streams in one go.

A million devices fit in the memory of any server. Lookups are asked when a
subscription or a track wants a device the relay does not have, so their rate
follows calls and watches, not devices.

## The director

`./run director-test`: relays that each report every second, five times the
default rate, and askers asking one director. On loopback, median of 3 runs.

| Relays | Director's CPU a report | Director's CPU an answer | Answer p50 | p99 |
|---|---|---|---|---|
| 100 | 46 µs | 131 µs | 1.1 ms | 2.1 ms |
| 1,000 | 56 µs | 143 µs | 1.1 ms | 2.7 ms |
| 3,000 | 45 µs | 139 µs | 1.1 ms | 2.4 ms |

No ask failed. An answer includes the asker's whole connection, and costs
about the same however many relays the director knows.

## On AWS

### A million devices and a thousand calls on one server

`scripts/aws-idle-bench.sh`, 2026-12-04, one run: an `r8g.4xlarge` (AWS
Graviton4, 16 vCPUs, 128 GiB), the relay on 15 of its cores. Each device has
its own certificate, which the relay checks, holds a waiting subscription and
sends a keep-alive every 10 s. A call server connected to every core reaches
devices and is reached by them.

| | Measured |
|---|---|
| Devices connected and subscribed | 1,000,000 in 107 s (9,400 a second), all still connected after a quiet minute |
| Relay CPU for a new connection, certificate checked | 487 µs |
| Memory a device | 65 KB, 62 GiB for the million |
| Relay CPU with all of them idle | 0.99 of the 15 cores: 1 µs a device a second |
| The call server reaches a waiting device (1,000 of them) | 0.27 ms at the median, 0.65 ms at p99 |
| A device reaches the call server (1,000 of them) | 0.41 ms at the median, 0.88 ms at p99 |
| 1,000 calls set up (2,000 voice legs) | in 0.5 s |
| Voice for 30 s, a datagram every 20 ms each way | 176,600 datagrams a second, 100.00 % delivered, 0.55 ms at the median, 62 ms at p99 |
| Relay CPU for the voice | 2.9 cores: 10.8 µs a datagram |

A million idle devices and a thousand calls kept about four of the 15 relay
cores busy and filled half the memory: memory runs out first. The voice's p99
is not the relay's alone: the load server went past its instance's packet
allowance (74,000 packets held back) and sent 176,600 of the 200,000
datagrams a second it meant to.

Since that run, a device's memory at the relay has halved on loopback (from 61
KB to 31 KB with a waiting subscription; see [Why it is built this
way](design.md#own-copies-of-the-quic-and-tls-libraries)), and the default
keep-alive went from 10 s to 25 s, which cuts the idle CPU by more than half:
0.41 µs a device a second on AWS, measured on one core
([below](#150000-devices-on-one-core-and-storms)). The smaller memory has not
been measured on AWS yet.

### Voice as cores are added

`scripts/aws-cores-bench.sh`, 2026-12-03, median of 5 runs: 750 voice
streams a relay core, a datagram every 20 ms each, the relay's CPU for a
datagram in.

| Relay cores | Voice streams | Graviton4 `c8g.4xlarge` | Intel `c7i.4xlarge` |
|---|---|---|---|
| 1 | 750 | 9.3 µs | 10.1 µs |
| 4 | 3,000 | 9.8 µs | 13.2 µs |
| 8 | 6,000 | 11.2 µs | 16.7 µs |
| 15 | 11,250 | 12.8 µs | 20.2 µs |
| 16 | 12,000 | 12.6 µs | 20.3 µs |

On Graviton4 every case delivered 99.98 % or more with a p99 under 1.2 ms:
sixteen cores carry sixteen times the voice of one, for a third more CPU a
datagram. On Intel the cost rises from 4 relays on, and most once they share
physical cores (8 of them, 16 hyperthreads); with all 16 taken, 99.91 % was
delivered at the median and 98.42 % in the worst run, and p99 was 40 ms. On such
a server, give the relay at most one core per physical core.

### 150,000 devices on one core, and storms

`scripts/aws-idle-bench.sh` on an `r8g.large` (2 Graviton4 CPUs), the relay
pinned to one, 2026-12-05. Each device with its own checked certificate.

| | Measured |
|---|---|
| Connect 150,000 at 1,000 a second | 166 s; 433 µs of relay CPU a connect; none lost |
| Memory | 65 KB a device (the code of then) |
| Idle at a 25 s keep-alive | 6 % of the core: 0.41 µs a device a second (24 % at a 5 s keep-alive) |
| 300 calls for 10 minutes, 60,000 datagrams a second | 58 % of the core, 7.5 µs a datagram, 99.94 % or more delivered, p99 12 to 14 ms; one stall of about 2 s in which the relay read nothing and 50,353 datagrams were dropped |
| 450 calls | past the edge: 1 % lost, p99 150 ms |
| Killed and started again | all 150,000 back 320 s after the kill without a limit on handshakes in progress; 155 s with it (5 s keep-alive); 190 s with it and a 25 s keep-alive, of which the devices took 76 s to notice |
| Stopped by SIGTERM and started again | all back in 259 s without the limit; 97 to 122 s with it |

The simulated devices came back by the reconnect rule a device is expected
to use: a random wait over a window that widens. The limit on handshakes in
progress (`--handshakes`, 1,024) halved the time: the core finishes what it
starts instead of starting everything and finishing little, and the datagrams
it dropped fell from 7.3 million to half a million.

### Draining with calls

`scripts/aws-drain-bench.sh`, 2026-12-06: 300,000 devices on two core relays
of two cores each, a location server and a call server. One relay is drained
while calls run.

- The draining relay sent all its 150,000 devices away in about 260 s at 300
  a second a core, cut none, and every call moved.
- No voice was lost up to 600 calls; at 700, 535 packets in two seconds
  (99.998 % delivered). At 1,000 calls 92.6 % of the voice toward the devices
  arrived: the other relay then had every call and 300,000 devices on its two
  cores, and they were full.
- Before the paced drain, when the relay cut its devices after 25 s, 3 % of
  the voice was lost at 100 calls and 47 % at 1,000: the storm of devices
  coming back at the other relay took the voice's packets.

### Faults during a drain

The same script, 2026-12-14: 100,000 devices and 100 calls, the devices' end
of each call at the relay being drained (A), the call server at the other
(B), and one fault 2 s into the drain. Three rows had no drain: both killed,
the NAT restarted, and the link cut. One run of each, but for the link: its
first run found a fault (the device's voice did not come back), and the row is
the run after the fix.

| Fault | Devices | Calls |
|---|---|---|
| None | all at B after 87 s, none cut | all moved, 99.998 % delivered |
| A killed | all back from 118 s | voice back both ways after 85 s |
| B killed, back after 20 s | all back from 116 s | **lost** |
| Both killed, back after 20 s | all back from 104 s | **lost** |
| Location server killed, back after 20 s | none cut | all moved, nothing lost |
| Every device's NAT restarted | none cut | 99.4 % up and 99.8 % down; a gap of 0.46 s at the median, 1.64 s at most |
| 2,000 handshakes a second that go silent, at B for 30 s | 30,549 cut, all back from 85 s | all moved, 99.8 % or more delivered |
| The link between A and B cut for 45 s | none cut | voice back both ways 0.9 s after the link (1.9 s at most) |

The calls were lost where the call server's own relay died: the load tool's
call server does not connect again. A server built for this network has to.

## The post-quantum key exchange

What the hybrid key exchange (ML-KEM-768 with P-256) costs against P-256
alone, in brief; every figure and how it was measured is in
[The post-quantum key exchange](../running/relay/post-quantum.md#what-it-costs).

| | Cost |
|---|---|
| Bytes a connect | +1.2 KB and one datagram more each way (+52 %) |
| Connect time on a working link | none measurable; on a lossy link the same median and a slightly longer tail |
| Relay CPU a connect | +29 µs on Graviton4 (+7.5 %); by calculation one core takes about 2,390 connects a second instead of 2,570 |
| Memory a connected device | +0.09 KB |
| A reconnect storm of 30,000 | the bulk back about a second later; the last device not later |
| Running calls | +0.4 % a datagram with 2,000 calls; about 5 % in the voice test of one core with 4,000 devices |

## Sizing from these figures

For a million devices and a thousand calls, from the figures above, not a
plan:

- **Memory:** about 34 KB a device with a certificate on the current code,
  measured on loopback, so about 34 GB, with the kernel's and the program's
  own beside it; measured on AWS on older code, 65 KB and 62 GiB.
- **Idle CPU:** at a 25 s keep-alive, about 0.4 cores.
- **Voice:** 2,000 legs, a datagram every 20 ms each way, about 200,000
  datagrams a second into the relay: 2 to 3 Graviton4 cores at 10 to 13 µs.
- **Coming back after an outage:** at 430 to 520 µs a connect, a million
  devices are 430 to 520 seconds of one core: half a minute to a minute on
  15 cores, if the network and the devices' own waits allow.
- **Packets:** the instance's packet allowance, which AWS does not publish
  and which was exceeded in the storms and at the busiest voice, must be
  measured for the instance chosen.
- **A spare:** draining a server moves its devices to the others, so the
  others need room for them.

What has not been measured is in [Where it stands](status.md#not-measured).
