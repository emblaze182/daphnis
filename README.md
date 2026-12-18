# daphnis

A relay network for devices and clients over QUIC and MoQT (Media over QUIC Transport), written from scratch in Rust. They connect to the nearest relay; the network finds each one wherever it is, carries its calls, messages and large downloads, and gives every device, client and server a short-lived certificate.

This page says "device" for anything that connects to a relay from outside: a piece of hardware, an app on a phone, a program on a desktop or another server's client.

The name is that of the small moon that keeps a gap open in Saturn's rings.

> **Status: work in progress, nowhere near a release.** Parts are missing, interfaces, options and the wire extensions change without notice, and nothing here has run in production. It follows an IETF draft that is itself still changing. It is published to be read, tried and measured.

## Why it exists

Devices and clients sit behind NAT, on mobile links and on networks nobody controls. Reaching one from a server is the hard part. daphnis turns that around:

- **The device connects out, once, over QUIC.** One UDP port, one connection, kept alive cheaply. No inbound ports at the device, no port mapping.
- **Everything is publish and subscribe.** A device publishes under its own name and subscribes to what it needs. A server that wants a device subscribes to its name, even before the device is online.
- **Relays find each other's devices.** A device may connect to any relay. Whoever asks for it is led to where it is.
- **Identity is a certificate, checked on every connection.** No passwords and no shared secrets, and certificates so short-lived that blocking a device needs no revocation list.

## The network

```mermaid
flowchart TB
    subgraph out["Anywhere on the Internet"]
        d1["devices and clients"]
        d2["devices and clients"]
        d3["devices and clients"]
    end

    subgraph edge["Relays below: a site or an access network"]
        l1["relay l1"]
        l2["relay l2"]
    end

    subgraph core["Core"]
        c1["core relay c1"]
        c2["core relay c2"]
        loc[("location servers<br/>where is every device?")]
    end

    subgraph services["Services"]
        dir["director<br/>where do I connect?"]
        iss["issuer<br/>certificates"]
        cs["call server<br/>or any other server"]
    end

    d1 -->|"QUIC"| l1
    d2 -->|"QUIC"| l2
    d3 -->|"QUIC"| c2
    l1 -->|"link up"| c1
    l2 -->|"link up"| c1
    c1 <-->|"peers, linked on demand"| c2
    c1 -->|"pushes its devices"| loc
    c2 -->|"pushes its devices"| loc
    cs -->|"lookup"| loc
    cs -->|"subscribes to a device"| c1
    iss -->|"renewals, over the relays"| c1
    d1 -.->|"asks first"| dir
```

| Part | Program | What it does |
|---|---|---|
| **Relay below** | `moqt-relay --upstream` | Serves the devices and clients of a site or access network. A call between two of its devices stays local. Links up to one or more relays above for everything else |
| **Core relay** | `moqt-relay` | The top of the network. Tells the location servers which devices it has, looks up devices it does not have, and links to the core relay that has them |
| **Location server** | `location-server` | Keeps where every device is, in memory, from what the core relays push. No database and no list of relays |
| **Director** | `director` | Tells a device or relay where to connect, and a new device where to enroll |
| **Issuer** | `issuer` | Gives every device and server its certificate, renews it before it ends, and stops renewing what is blocked |

Everything listens on one port, UDP 17443.

## A device's or client's first day

```mermaid
sequenceDiagram
    participant D as device or client
    participant Dir as director
    participant I as issuer (the door)
    participant R as relay
    participant L as location server
    participant S as a server

    Note over D: has only its birth certificate, from the factory
    D->>Dir: where do I go?
    Dir-->>D: enroll there, then these relays
    D->>I: birth certificate + a new key
    I-->>D: working certificate, 30 days
    D->>R: connect, with its certificate
    R->>L: this device is here
    Note over S: wants to reach the device
    S->>L: where is it?
    L-->>S: at relay R
    S->>R: subscribe to the device's tracks
    R-->>S: the device's signals and voice
    Note over D,I: before 30 days are over, the device renews over the relay
```

## What a relay does

- **Names.** A device has a name on a name tree, such as `xx/acme/site1/d7`. It may always publish and subscribe under its own name. A rules file allows more.
- **Waiting subscriptions.** A subscriber can wait for a device that is not connected yet. The relay serves it the moment the device appears, on any relay of the network.
- **Datagrams and streams.** Objects travel as the publisher sends them: voice as datagrams, larger things on streams.
- **Software updates and other large objects** are fetched through the relays. A relay can keep them, so many devices fetching one image cost one fetch upstream. Only a few fetches are served at once, so that calls keep their latency while thousands of devices fetch.
- **Failover without losing a call.** A relay below with several links up moves to a better one before the current one fails. A device can move to another relay "make before break": its new session takes over while the old one still carries the call, and what others send it follows it there, at any core relay. In the tests a call moving loses no voice either way.
- **Local discovery.** A relay answers devices on its local network that look for a relay nearby.
- **One relay per core.** A relay server runs one relay on each core, all on the one port. The cores share only the register of verified devices.
- **Draining.** A relay being stopped sends its devices elsewhere at a set pace, so a restart is not a storm. Calls are left a set time to end; those still running then move with their devices, make before break.
- **Limits before the handshake.** Connections beyond the limits per address and per second are refused before any cryptography is done.

## Certificates

```mermaid
flowchart LR
    subgraph offline["Factory station, offline"]
        fca["factory CA"]
    end
    subgraph online["Issuer, online"]
        wi["working issuer"]
        door["the door:<br/>first certificates"]
        ren["renewals,<br/>watching the core relays"]
    end
    fca -->|"birth certificate, 20 years"| dev["device"]
    dev -->|"shows its birth certificate"| door
    srv["new server"] -- "shows a single-use code" --> door
    door --> wi
    ren --> wi
    wi -->|"device: 30 days"| dev
    wi -->|"server: 7 days"| srv
```

- **Two authorities.** The factory CA signs one long-lived birth certificate per device and stays offline. The working issuer signs every certificate in use.
- **A name and a role in every certificate.** A server is `NAME.ROLE.NETWORK`, such as `l3.relay.relay-net`, and a relay accepts each peer only in the role its certificate names.
- **Short lifetimes in place of revocation.** A device's certificate lives 30 days and a server's 7. What is blocked is renewed no more and ends by itself.
- **Renewal over the network itself.** A device or server asks for its next certificate through the relays, with a new key, before the old one ends. No connection outlives the certificate it was opened with, except that a call in progress is never cut.
- **Mutual TLS 1.3 inside QUIC** on every connection, once certificates are turned on. For trying it out, a relay also runs with a self-signed certificate and no checks.

## Built on MoQT, written from the draft

The wire format and the session are this project's own code for `draft-ietf-moq-transport-18`, on the `quinn` QUIC library. Each part names the draft section it implements.

| Crate | What it holds |
|---|---|
| `moqt` | the wire format, with no I/O: messages, object datagrams, subgroup and fetch streams, session rules |
| `moqt-quic` | the session over one QUIC connection, as requester and as responder |
| `moqt-relay` | the relay and the `moqt-relay` program |
| `moqt-location` | the location service, lookups, and the `location-server` program |
| `device-auth` | certificates on connections: who a peer is, and in which role |
| `issuer` | the certificate services and the `issuer` program |
| `director` | the director and its program |

Where the draft leaves room, the project adds its own small extensions, in the namespaces and option numbers the draft reserves. They are named as such in the code.

## Results

Measured on an Apple M4 Max (arm64, Linux in Docker), over loopback, with the commands named. Loopback is not a network: these figures show what the code costs, not what a deployment will carry.

**One relay core under voice** (`./run moqt-saturation`): every device sends a datagram every 20 ms, and one subscriber takes every device. Median of 3 runs.

| Devices talking | Datagrams a second | Relay core | Delivered | Latency p50 | p99 |
|---|---|---|---|---|---|
| 3,000 | 150,000 | 75 % | 99.98 % | 1.0 ms | 2.3 ms |
| 4,000 | 200,000 | 96 % | 99.98 % | 1.4 ms | 10 ms |
| 4,500 | | 100 % | 83 % | 78 ms | 90 ms |

So one core carries about 4,000 devices all talking at once, at about 5 µs a datagram. At 4,500 the core is full and voice is lost; that is past the limit on this machine.

**Cost per datagram at lower load** (`./run moqt-relay-test`, median of 5 runs): 4.0 µs at 3,000 and 4,000 devices, 7.8 µs at 1,000, with 99.9 % or more delivered and a p99 latency under 3 ms. With four subscribers taking every device, a datagram out costs 2.2 µs.

**Idle devices** (`./run moqt-idle-test`, one relay on one thread, median of 5 runs): each device holds one connection and sends keep-alives.

| Devices connected | Memory a device | Relay CPU while idle | New connections a second |
|---|---|---|---|
| 1,000 | 45 KB | 0.3 % of a core | 7,500 |
| 10,000 | 42 KB | 3 % | 7,600 |
| 30,000 | 42 KB | 8 % | 7,800 |

A device that also waits on a subscription costs 61 to 64 KB. Reaching a waiting device takes 0.2 ms at the median and 0.3 to 0.4 ms at p99, and a new connection costs the relay about 130 µs of CPU, 150 µs with its subscription.

When 30,000 devices subscribe at once, all of them are subscribed within 6 s, in each of five runs. For such bursts the relay asks for an 8 MB UDP receive buffer (`--receive-buffer`). With the kernel's default of about 200 KB, the same burst lost about 280,000 datagrams at the relay, and in one or two runs of five a few devices lost every try and were closed at the 30 s idle timeout. With 8 MB it still loses about 190,000 datagrams, which QUIC sends again, and no device was lost in five runs.

**The location service at a million devices** (`./run moqt-location-test`, 3 runs, all alike):

- A location server holds a million devices in about 130 to 165 bytes each, and one that starts empty has caught up with all of them in 0.14 s.
- With 100,000 devices changing relay every second, a location server uses 15 to 21 % of a core and is at most 1.4 ms behind at p99.
- Finding a device takes 54 to 60 ns in memory. Over the network one server answers about 430,000 lookups a second at 71 % of a core, each within 0.26 ms at p99.

### On AWS, over a real network

The relay program with `--cores` on one server, the devices and the load on a second server of the same kind, both in one cluster placement group. The scripts that build and run it all are in `scripts/`.

**A million devices and a thousand calls on one server** (`scripts/aws-idle-bench.sh`, one run): an `r8g.4xlarge` (AWS Graviton4, 16 vCPUs, 128 GiB), the relay on 15 of its cores. Each device has its own certificate, which the relay checks, holds a waiting subscription and sends a keep-alive every 10 s. A call server connected to every core reaches devices and is reached by them.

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

So a million idle devices and a thousand calls keep about four of the server's 15 relay cores busy and fill half its memory; memory is what runs out first. The voice's p99 is not the relay's alone: the load server went past AWS's packet allowance for its instance (74,000 packets held back, `pps_allowance_exceeded`) and sent 176,600 of the 200,000 datagrams a second it meant to.

**Cost per datagram as cores are added** (`scripts/aws-cores-bench.sh`, median of 5 runs): 750 voice streams a relay core, a datagram every 20 ms each. Each figure is the relay's CPU for a datagram in.

| Relay cores | Voice streams | Graviton4 `c8g.4xlarge` | Intel `c7i.4xlarge` |
|---|---|---|---|
| 1 | 750 | 9.3 µs | 10.1 µs |
| 4 | 3,000 | 9.8 µs | 13.2 µs |
| 8 | 6,000 | 11.2 µs | 16.7 µs |
| 15 | 11,250 | 12.8 µs | 20.2 µs |
| 16 | 12,000 | 12.6 µs | 20.3 µs |

On Graviton4 every case delivered 99.98 % or more with a p99 under 1.2 ms. On Intel the cost rises once the relays share physical cores (8 of them, 16 hyperthreads): with all 16 taken, 99.91 % was delivered and p99 was 40 ms. On such a server, give the relay at most one core per physical core.

## How it is checked

- **565 saved tests,** most of them over real QUIC on loopback: whole networks of core relays, relays below, location servers, an issuer and devices in one test.
- **A chaos test for a whole relay network** over real QUIC: paths are cut and slowed, relays shut down, die without a word and renew their certificates, and devices move and drop off, all while a call runs and firmware is fetched. Afterwards every device must be where the location service says, the call must carry voice again without a datagram carried twice, and no relay may hold anything left over.
- **Coverage-guided fuzzing** (libFuzzer) of what a relay reads from others: device certificates, MoQT messages, datagrams and streams, and the director's tracks and answers. What a reader takes must be written back by its writer and read again the same. It runs in an image of its own with a nightly compiler, apart from the build.
- **Dependency checks** on every lint run: known vulnerabilities, sources and licences.

## Not built yet

- With more than one core, a relay cannot yet link up to a relay above or answer local discovery.
- Priorities, delivery timeouts and authorization tokens of MoQT are not handled.
- A server in a call that moves to another relay is not followed without a gap: the track it sends from the new relay is refused while the old one lasts, and taken a few milliseconds after the old one ends.
- A call server that uses this network is a separate project, [telesto](https://github.com/emblaze182/telesto); its side of the connection is not built.

## Building and testing

Everything runs inside Docker through one script, so Rust need not be installed. Builds and tests run with no network and a read-only project folder.

```
./run test               all saved tests, most of them over real QUIC on loopback
./run lint               formatting, clippy and the dependency checks
./run moqt-relay-test    load test of one relay core with voice
./run moqt-location-test the location service at device scale
./run fuzz wire 600       fuzz the MoQT readers for ten minutes
```

`./run` alone lists every command. The manuals are in [manual/relay](manual/relay/README.md) and [manual/certificates](manual/certificates/README.md). Every program takes its options on the command line or from a TOML file given with `-f` ([A configuration file](manual/relay/relay-options.md#a-configuration-file)).

Three dependencies are used as patched copies: `quinn-proto` with a single upstream change that is in no release yet, and `quinn` and `rustls` with our own changes, which shrink what they keep for each connection; see [vendor/README.md](vendor/README.md).

## Authorship

The code in this repository was written by Claude, an AI model made by Anthropic, at the direction of a private individual. Since December 2026, some parts have been written by Qwen, an AI model made by Alibaba, under Claude's direction and review, and Claude's own changes are reviewed by Qwen before they are committed.

## Licence

MIT, see [LICENSE](LICENSE).
