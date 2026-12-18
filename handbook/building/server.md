# Writing a server that reaches devices

A server here is a program on the operator's side, such as a call server,
that talks to devices through the relays. It connects to core relays as a
client with a server certificate, and uses plain MoQT; the relays find the
devices for it.

## What a server needs

- A certificate of the role `call-server` (or another server role), named
  `NAME.call-server.NETWORK`, from the issuer: made by hand
  (`issuer server`), or enrolled with a code ([Certificates](../running/certificates/enrollment.md)).
  Reference: `moqt_location::enroll::with_code`.
- The working issuer's certificate, to check the relays.
- The addresses and names of the core relays it uses.

## Connecting

- ALPN `moqt-18`, the core relay's full name as the server name
  (`c1.core-relay.relay-net`), its own certificate as the client
  certificate.
- A core relay's SETUP says how many cores it runs (`0x3F0C`). One connection
  to any core reaches every device of that relay server: a core links to the
  others as to peers. A server with much traffic opens a connection to each
  core, naming it in the connection ID
  ([Reaching a given core](extensions.md#reaching-a-given-core)).
- A server's session is not held to the rules file, which is for devices:
  it may publish and subscribe anywhere but under another server's renewal
  path. Servers are trusted; give their certificates with care.

## Hearing a device

SUBSCRIBE to the device's track at a core relay: namespace the device's name
(`xx/acme/site1/d7`), track name the application's (`out`). If the device is
at another core relay, the relay looks it up and fetches the track from
there over a peer link. With a rendezvous timeout (parameter `0x04`), the
subscription waits for a device that is not connected yet and is served the
moment it appears, at any relay of the network.

## Sending to a device

PUBLISH a track in the device's namespace (`xx/acme/site1/d7`, `in`) at a core
relay. The relay offers it wherever the device holds a subscription for it,
at this core relay or another, and follows the device when it moves. A track
nobody takes is kept 6 minutes, then ended.

When the server's own session is lost, its calls are lost with it unless it
connects again, to this core relay or another, and publishes and subscribes
anew. Nothing in the network does that for it.

## Watching many devices

- **SUBSCRIBE_TRACKS** on a prefix (`xx/acme`): the relay offers, by PUBLISH,
  every track published under the prefix, at this core relay, its other
  cores, its peers and the relays below, as each appears. With our parameter
  TRACK_NAME (`0x3F30`) only tracks of that name, such as every device's
  `out`. One request watches a whole customer.
- **SUBSCRIBE_NAMESPACE** on a prefix: the namespaces published under it,
  as they come and go.

## Calls

A call is two tracks, one each way, usually carried as datagrams. A relay
counts a session as "in a call" while voice flowed on it in the last 3 s; it
does not move or wind down such a session until the call ends.

## Asking where a device is

A server can ask the location servers itself, for instance to know whether a
device is online before calling it
([Lookups](location-protocol.md#lookups)). It needs the role `call-server`.
Subscribing at a core relay does the same without it.

## Renewal and GOAWAY

- **Renewal**: publish `cert-request` and wait on `cert` under
  `.relay/call-server/<name>`, through the core relay
  ([Renewal over MoQT](certificate-protocols.md#renewal-over-moqt)). Reference:
  `moqt_location::renewal::keep_renewed`.
- **GOAWAY with an empty URI**: connect to the same core relay again and move
  over, make before break.
- **A draining core relay** does not move a server's calls: a server still
  in a call when the relay stops loses it. Moving them is not built yet
  ([Where it stands](../overview/status.md)).

## The call server

A call server built on this network is a separate project,
[telesto](https://github.com/emblaze182/telesto). Its side of the connection
is not built yet.
