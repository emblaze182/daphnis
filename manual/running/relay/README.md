# Relay manual: moqt-relay and location-server

Part 2 of the [handbook](../../README.md): running the relays, location
servers and directors.

The relay carries devices over QUIC and MoQT: their calls, their
messages and their firmware. A network of relays finds every device,
wherever it connects.

- [A relay network](#a-relay-network) (this page)
- [Starting](starting.md): a single relay, a core relay with a location
  server, a relay below, certificates
- [Relay options](relay-options.md)
- [Location server options](location-server-options.md)
- [Files](files.md): the rules file and the relay scopes file
- [Operations](operations.md): stats, renewal, devices that move,
  draining, problems
- [The director](director.md): where devices and relays connect, and
  where new devices enroll
- [The post-quantum key exchange](post-quantum.md): where it is used,
  turning the old one off, and what it costs, measured

## A relay network

```
            location server(s) ◄── each core relay pushes its devices
                  ▲   lookups: "where is this device?"
                  │
 core relay c1 ◄──────► core relay c2       (peers, linked on demand)
     ▲      ▲                ▲
     │      │                │
 relay l1  relay l2      devices
     ▲         ▲
 devices    devices, relay l3 ◄── devices
```

- **Core relay:** the top of the network. It pushes where its devices
  are to the location servers, and looks up devices it cannot serve
  itself. A device found at another core relay is reached over a link to
  that relay, its peer.
- **Relay below** (`--upstream`): a relay on a site or in an access
  network. It serves its own devices locally and links up to one or more
  relays above for everything else. A call between two of its devices
  stays local. It reports its devices through its link up, never to a
  location server directly.
- **Location server:** keeps where every device is, in memory, from what
  the core relays push. It keeps no list of relays and no database. Core
  relays and call servers ask it where a device is.
- **Devices** connect to the nearest relay. A device that moves to
  another relay, or reconnects after a failure, is found again, and
  calls that were waiting for it continue.

## What a relay does for a device

- **Its name:** a device has a name on the name tree, such as
  `xx/acme/site1/d7`. It may always publish and subscribe in its own
  name. A rules file can allow more.
- **Waiting subscriptions:** a subscriber can wait for a device that is
  not connected yet. The relay serves it the moment the device appears.
- **Firmware and other large objects** are fetched through the relays.
  A relay can keep them, so many devices fetching one image cost one
  fetch upstream.
- **Failover:** a relay below with several links up moves to a better
  link before the current one fails, without losing a call. A link that
  fails at once is replaced within about 2 seconds at most.
- **Local relays:** a relay can answer devices on its local network that
  look for a relay nearby, so they move to it.

## Certificates

A relay can run with a self-signed certificate, for trying it out, or
check certificates throughout (`--device-issuer`). Then:

- every device shows a certificate from your issuer, and its name is the
  certificate's common name;
- every server shows one naming its role and name, such as
  `l3.relay.relay-net`;
- every server is reached by its full name, never by `localhost`.

Certificates come from the [certificate services](../certificates/README.md).
