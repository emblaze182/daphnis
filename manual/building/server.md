# Writing a server that reaches devices

A server here is a program on the operator's side, such as a call server,
that talks to devices through the relays. It connects to core relays as a
client with a server certificate, and uses plain MoQT; the relays find the
devices for it.

## What a server needs

- A certificate of the role `call-server`, named `NAME.call-server.NETWORK` (the
  infrastructure's own roles are held to their own work), from the issuer: made
  by hand (`issuer server`), or enrolled with a code
  ([Certificates](../running/certificates/enrollment.md)). Reference:
  `moqt_location::enroll::with_code`.
- The working issuer's certificate, to check the relays.
- The addresses and names of the core relays it uses.

## Connecting

- ALPN `moqt-23`, the core relay's full name as the server name
  (`c1.core-relay.relay-net`), its own certificate as the client
  certificate.
- A core relay's SETUP says how many cores it runs (`0x3F0C`). On a relay that
  looks devices up (`--lookup`), one connection to any core reaches every device
  of that relay server: a core links to the others as to peers. Without lookups,
  connect to every core. A server with much traffic opens a connection to each
  core, naming it in the connection ID ([Reaching a given
  core](extensions.md#reaching-a-given-core)).
- A server's session is not held to the rules file, which is for devices:
  it may publish and subscribe anywhere but in namespaces that start with a
  dot, other than its own renewal path. Servers are trusted; give their
  certificates with care.

## Hearing a device

SUBSCRIBE to the device's track at a core relay: namespace the device's name
(`xx/acme/site1/d7`), track name the application's (`out`).

**Always give a rendezvous timeout** (parameter `0x04`, ms). With it, the
relay looks up a device that is not at this relay and fetches the track from
its core relay over a peer link; and the subscription waits for a device that
is not connected or not publishing yet, and is served the moment it is, at
any relay of the network. Without it, a track that is not live at this relay
is refused at once (DOES_NOT_EXIST, "no publisher for this track"), wherever
the device is.

The time counts anew when a device you hear is lost: the subscription stands
while the relay looks for the device, and goes on when it is back within that
time. After it, the subscription ends (PUBLISH_DONE GOING_AWAY, "publisher
went away"): subscribe again if you still want the device.

## Sending to a device

PUBLISH a track in the device's namespace (`xx/acme/site1/d7`, `in`) at a core
relay. The relay offers it wherever the device holds a subscription for it,
at this core relay or another, and follows the device when it moves. If
nobody takes it, the PUBLISH is refused (UNINTERESTED, "nobody listens"):
offer it again later. A device of another region that has just connected gets
the same answer until it is known here, a tenth of a second and the way between
the regions later. If others take it while the device cannot be found, it
goes to the device once it is. A track the device took and then lost, as when its
relay died, is kept for up to 6 minutes while the relay looks for the device,
then ended. What is sent meanwhile is lost; only the track is kept.

When the server's own session is lost, its calls are lost with it unless it
connects again, to this core relay or another, and publishes and subscribes
anew. Nothing in the network does that for it.

**Who speaks to a device has it.** The first to publish a track in a device's
namespace, such as its `audio-in`, has it until it ends the track or its
session is lost. Anyone else who publishes the same track meanwhile, at
whatever relay, is refused as soon as the relays that would know have answered,
usually after one round trip: NOT_SUPPORTED, "track already has a publisher",
where "nobody listens" says that the device does not wait for the track. Of two
at the same moment one has it, and the other is refused. Hearing the device is
not limited by this, only sending the same track to it.

- A server that vanishes without closing its session keeps the track until its
  relay gives the session up, after the idle time the two agreed on
  (`--idle`, or the server's own if that is shorter). Then another one may
  publish it, in any region, and the device hears that one on the subscription
  it has.
- Who it is, the certificate says. The same name at another core relay is the
  same server on the move, and is not refused: publish there, and once that is
  accepted end the track at the old relay. What the new one sends before that
  may be lost. So servers that run side by side need a name each.

## Watching many devices

- **SUBSCRIBE_TRACKS** on a prefix (`xx/acme`): the relay offers, by PUBLISH,
  every track published under the prefix, at every core relay of its region and
  the relays below them, as each appears. The relay learns of the others from
  its location servers. Tracks at relays of other regions are offered only under
  the prefixes the core relays are told to ask there
  ([Watching across
  regions](../running/relay/relay-options.md#watching-across-regions)). A
  track goes on while the device's relay changes from one core relay to another.
  With our parameter TRACK_NAME (`0x3F30`) only tracks of that name, such as
  every device's `out`. One request watches a whole customer.
- **SUBSCRIBE_NAMESPACE** on a prefix: the namespaces announced under it with
  PUBLISH_NAMESPACE, at this core or by the relays below it, as they come and
  go. A device that only publishes tracks does not appear: use
  SUBSCRIBE_TRACKS.

A prefix needs at least one field: a server cannot watch everything with one
request.

## Offering files to fetch

A FETCH goes to the session at its relay that announced the namespace with
PUBLISH_NAMESPACE, or else to the relay above. A server that offers files,
such as software images under `fw`, announces that namespace at the core
relays and answers the FETCHes.

A device asks for everything from an object on. Name the file's last object as
LARGEST_OBJECT in the answer, and send End of Track after it: only then does a
relay that keeps the file know that it has all of it. Without them the relay
asks the server again for each device.

## Calls

A call is two tracks, one each way, usually carried as datagrams. To hold
a call, pause your subscription to the device's voice (REQUEST_UPDATE with
PAUSED 1 on its request stream) and resume it with PAUSED 0: the relays pass
it on to the device, which sends nothing meanwhile, and the subscription and
its alias stay. Voice is back one round trip between you and the device after
the resume, and up to one frame: 30 ms with both in one region, 260 ms between
two regions 121 ms apart. While another subscriber at your relay listens
unpaused, nothing is paused upward, and voice is back within about a frame
(9 to 21 ms). A server that publishes takes pauses as a device does (see
[Writing a device](device.md#sending-and-receiving)).

A relay counts a session as "in a call" while voice flowed on it in the last
3 s, so a call on hold in both directions is none; it does not move or wind
down a session in a call until the call ends, with two limits. A relay that
drains sends devices still in calls away after `--drain-within` (25 s) and
once its idle devices have gone, and they move their calls. And a session in
a call ends at most `--longest-call` (4 h) after the certificate it was
opened with.

## Asking where a device is

A server can ask the location servers itself, for instance to know whether a
device is online before calling it
([Lookups](location-protocol.md#lookups)). It needs the role `call-server`.
Subscribing at a core relay does the same without it. An answer "busy" is not
"not found": the location server has just started and does not know every device
yet. Ask another one, and if all are busy, again after a moment. Reference:
`moqt_location::lookup::LookupClient`.

## Renewal and GOAWAY

- **Renewal**: publish `cert-request` and wait on `cert` under
  `.relay/call-server/<name>`, through the core relay
  ([Renewal over MoQT](certificate-protocols.md#renewal-over-moqt)). Reference:
  `moqt_location::renewal::keep_renewed`.
- **GOAWAY with an empty URI**: connect to the same core relay again and
  subscribe there before closing the old session. A track the server publishes
  cannot be on two sessions at one relay ("track already has a publisher"): end
  it on the old session, then publish it on the new one. A server in a call is
  asked only once the call is over.
- **A draining core relay** does not move a server's calls: a server still
  in a call when the relay stops loses it. Moving them is not built yet
  ([Where it stands](../overview/status.md)).

## The call server

A call server built on this network is a separate project,
[telesto](https://github.com/emblaze182/telesto). Its side of the connection
is not built yet.
