<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/daphnis-logo-dark.svg">
    <img src="assets/daphnis-logo-light.svg" alt="Daphnis" width="720">
  </picture>
</p>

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

A device needs one port, UDP 17443, for the directors, the issuer and the relays. Location servers listen on 4460 and 4461, for the relays and servers only.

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
- **Software updates and other large objects** are fetched through the relays. A relay can keep them, so many devices fetching one image cost one fetch upstream, and only a few fetches are served at once, so that calls keep their latency.
- **Failover without losing a call.** A relay below with several links up moves to a better one before the current one fails. A device can move to another relay make before break, and what others send it follows it there.
- **Draining.** A relay being stopped sends its devices elsewhere at a set pace, so a restart is not a storm. Calls still running then move with their devices.
- **Local discovery.** A relay answers devices on its local network that look for a relay nearby.
- **One relay per core,** all on one port; the cores share only the register of verified devices.
- **Limits before the handshake.** Connections beyond what a relay can finish are refused before the costly part of a handshake, the key exchange and the certificates.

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

- **Two authorities.** An offline factory CA signs one long-lived birth certificate per device. The working issuer signs every certificate in use.
- **A name and a role in every certificate.** A server is `NAME.ROLE.NETWORK`, such as `l3.relay.relay-net`, and is accepted only in that role.
- **Short lifetimes in place of revocation.** A device's certificate lives 30 days, a site relay's 30 and every other server's 7. What is blocked is renewed no more and ends by itself.
- **Renewal over the network itself,** with a new key each time, signed with the current one. No connection outlives the certificate it was opened with, except that a call in progress is let finish, for up to 4 hours.
- **Mutual TLS 1.3 inside QUIC** on every connection once checks are on, with the post-quantum hybrid key exchange (ML-KEM-768 with P-256) first.

## Built on MoQT, written from the draft

The wire format and the session are this project's own code for `draft-ietf-moq-transport-23`, on the `quinn` QUIC library, in crates that keep the wire format apart from everything else ([How the code is built](handbook/inside/architecture.md)). Where the draft leaves room, the project adds a few extensions in the ranges the draft keeps free; [What daphnis adds to MoQT](handbook/building/extensions.md) lists every one.

## The handbook

The [handbook](handbook/README.md) has everything else:

1. **[What it is and why](handbook/README.md#part-1-what-it-is-and-why):** the problem, every use case with the test and measurement behind it, the reasons for each design decision, the security concept, operations, capacity, how it is checked, and what is not done.
2. **[Running it](handbook/README.md#part-2-running-it):** starting relays, location servers, directors and the issuer; every option and file; draining, renewal and problems.
3. **[Building on it](handbook/README.md#part-3-building-on-it):** writing a device or a server for it; every extension to MoQT and every protocol beside it, byte by byte.
4. **[Inside](handbook/README.md#part-4-inside):** the code's layout, building and testing, the load tools, every counter.

## In figures

Measured with the project's own tools; the commands, the machines and every figure are in [Capacity and cost](handbook/overview/capacity.md).

- **Voice:** one relay core forwards voice for about 6,000 devices talking at once, at 3.2 µs a datagram, on loopback. On AWS's Graviton4, on older code, a datagram cost 9.3 µs on one core, and a third more, 12.6 µs, with all sixteen busy.
- **Idle devices:** a device costs the relay 23.5 KB, 31 KB with a waiting subscription, and one keep-alive of 8 to 26 µs of CPU.
- **A million devices on one server:** a 16-vCPU server on AWS held a million devices, each with its own checked certificate, and a thousand calls, on about four of its fifteen relay cores and half its memory (on older code, at 65 KB a device).
- **Storms:** 150,000 devices came back to one relay core in 97 to 122 s after a restart, and in 155 to 190 s after it was killed, which the devices first have to notice.
- **Maintenance:** a relay of 150,000 devices drained with calls running cut no device and lost no voice up to 600 calls.
- **Finding devices:** a location server holds a million devices in about 120 MB, is filled by its neighbour in under 0.2 s after a restart, tells five million to another region over a simulated 200 ms round trip in 19 s, and answers about 570,000 lookups a second on one core.
- **Post-quantum:** the hybrid key exchange costs 1.2 KB more each way and 7.5 % more relay CPU a connect, and next to nothing once connected.

## How it is checked

794 saved tests on every change, most over real QUIC on loopback, including a randomised chaos test of a whole network while a call runs and firmware is fetched; coverage-guided fuzzing of the certificates, MoQT messages, streams and datagrams a relay reads; dependency checks on every lint; and figures before and after for every change to a hot path. See [How it is checked](handbook/overview/quality.md).

## Not built yet

Among others: what is watched by prefix is heard from every core relay of the region, not from other regions; a relay of several cores cannot link up to a relay above; a server in a call is not moved when its relay drains; MoQT's priorities, delivery timeouts of streams and authorization tokens are not handled. A call server that uses this network is a separate project, [telesto](https://github.com/emblaze182/telesto); its side is not built. The whole list: [Where it stands](handbook/overview/status.md).

## Building and testing

Everything runs inside Docker through one script, so Rust need not be installed. Builds and tests run with no network and a read-only project folder.

```
./run test               all saved tests
./run lint               formatting, clippy (64 and 32 bits) and the dependency checks
./run moqt-relay-test    load test of one relay core with voice
./run moqt-location-test the location service at a million devices
./run fuzz wire 600      fuzz the MoQT readers for ten minutes
```

`./run` alone lists every command; [Building and testing](handbook/inside/building-and-testing.md) says more. The relay, the location server, the director and `issuer serve` take their options on the command line or from a TOML file given with `-f` ([A configuration file](handbook/running/relay/relay-options.md#a-configuration-file)).

Three dependencies are used as patched copies: `quinn-proto` with an upstream change that is in no release yet and three of our own; `quinn` with our own changes, by which one task drives all connections of an endpoint and hands the kernel many packets at a time; and `rustls` with our own changes, which shrink what it keeps for each connection; see [vendor/README.md](vendor/README.md).

## Authorship

The code in this repository was written by Claude, an AI model made by Anthropic, at the direction of a private individual. Since December 2026, some parts have been written by Qwen, an AI model made by Alibaba, under Claude's direction and review. Since 17 December 2026 Claude's own changes to the code are reviewed by Qwen before they are committed.

## Licence

MIT, see [LICENSE](LICENSE).
