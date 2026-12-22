# What daphnis is for

daphnis is a network of relays that keeps devices reachable. A device connects
out to the nearest relay, once, and from then on any server can reach it, it can
reach any server, its calls carry voice in real time, and its software is
updated, all over that one connection. With certificate checks turned on, every
device and server proves who it is on every connection. It is written from
scratch in Rust on QUIC and MoQT (Media over QUIC Transport), and measured at a
million devices on one server.

## The problem

A network that serves devices in the field has to do all of this at once:

- **Reach devices it cannot connect to.** Devices sit behind NAT, on mobile
  lines and on networks nobody controls. Nothing can connect to them; they
  can only connect out.
- **Reach them at any second.** A server must reach a device the moment it has
  something for it, and the device the server, with no delay to set up a
  path first.
- **Carry calls that must not break.** Voice must arrive in real time, and a
  running call must survive maintenance, a failing link, a device that
  changes network and a certificate that ends.
- **Know every device for sure.** A device must be the device it claims to be;
  a stolen or cloned one must be shut out, without a central service that
  every connection waits for.
- **Update software** on thousands of devices at once without disturbing the
  calls.
- **Survive storms.** After an outage every device comes back at the same
  moment; the network must take them back without falling over again.
- **Grow** to millions of devices without a central database that becomes the
  bottleneck, or the one thing that must never fail.

## The answer, in brief

- **One connection, out.** A device opens one QUIC connection to a relay and
  keeps it alive cheaply. QUIC carries signals, voice and downloads side by
  side, and follows the device when its address changes.
- **Publish and subscribe.** A device publishes under its own name and
  subscribes to what it needs. It keeps a subscription waiting at the relay
  for whatever is sent to it: that is its registration, and it ends with the
  connection. A server publishes there to reach the device, or subscribes to
  what the device publishes, even before it is online.
- **Relays find each other's devices.** Core relays tell location servers
  which devices they have; whoever asks for a device is led to its relay.
  Location servers keep everything in memory, and one that starts is filled
  from another and from the relays: there is no database. Those of different
  regions tell each other, so a device is found from everywhere.
- **Directors send devices to the right relay,** by round trips measured from
  each network, and away from busy or draining relays.
- **Make before break.** A device's call moving to another relay, a relay
  hopping to a better uplink, a certificate being renewed, a relay being taken
  down: the new path runs before the old one closes, and no voice is lost as
  long as the relay that takes over has room. A server in a call does not move
  this way yet.
- **Certificates that live days, not years.** Every device and server renews
  its certificate over the network itself, with a new key each time. A
  blocked device is renewed no more, and its certificate ends by itself: no
  revocation lists.
- **Cheap refusals.** A relay refuses what it cannot finish before the costly
  part of a handshake, so a storm costs it little.

## What it is made of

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
| **Relay below** | `moqt-relay --upstream` | Serves the devices of a site or access network. A call between two of its devices stays local. Links up to one or more relays above for everything else |
| **Core relay** | `moqt-relay` | The top of the network. Tells the location servers which devices it has, looks up devices it does not have, and links to the core relay that has them |
| **Location server** | `location-server` | Keeps where every device is, in memory, from what the core relays push |
| **Director** | `director` | Tells a device or relay where to connect, and a new device where to enroll |
| **Issuer** | `issuer` | Gives every device and server its certificate, renews it, and stops renewing what is blocked |

## In figures

Measured with the project's own load tools ([Capacity](capacity.md)):

- **One server, a million devices:** a 16-vCPU server on AWS held a million
  devices, each with its own checked certificate, plus a thousand calls, on
  about four of its fifteen relay cores and half its memory.
- **One core, 6,000 voices:** one relay core forwards voice for about 6,000
  devices talking at once, on loopback on an Apple M4 Max. A core of the AWS
  servers measured needed two to four times the CPU, on older code.
- **A million devices in a location server:** about 120 bytes each; one is
  found in 92 to 101 ns, and one server answers about 570,000 lookups a second,
  64 of them waiting at once, on loopback.
- **Maintenance:** a relay of 150,000 devices drained with calls running cut
  no device and lost no voice up to 600 calls.

## Where it stands

Work in progress: built, tested and measured, but not released and not in
production. What is not built and what is not known is in
[Where it stands](status.md).
