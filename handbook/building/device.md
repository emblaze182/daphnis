# Writing a device or client

What a device, an app or any client must do to live on a daphnis network.
Everything here is MoQT `draft-ietf-moq-transport-23` over QUIC, plus the few
extensions in [What daphnis adds](extensions.md). The Rust crates of this
repository are a working reference for each step; they are named as they come.

## What a device needs

- QUIC (RFC 9000) with DATAGRAM frames (RFC 9221), TLS 1.3, and a client
  certificate.
- MoQT draft 23: SETUP, SUBSCRIBE, PUBLISH, FETCH, GOAWAY, the object
  datagram and subgroup stream formats.
- The network's name (such as `relay-net`) and the working issuer's
  certificate, to check every server it meets.
- To enroll by itself: its birth certificate and key from the factory.

The key exchange is the device's to choose. Servers take the hybrid
ML-KEM-768 + P-256 first and P-256 alone where it is still allowed; offering
the hybrid first is right for a new device.

## Its first start

1. **Ask a director where to go** ([Asking the director](director-protocol.md#asking-the-director)),
   showing its birth certificate. The answer names the issuer's door, the
   relays to try in order, failover relays, the directors, and the time.
2. **Enroll at the door** ([The door](certificate-protocols.md#the-door)): make a
   new key, show the birth certificate, send a certificate request, get a
   working certificate for its name, valid 30 days.
3. **Connect to the first relay** the director named, with the working
   certificate.

Reference: `director::ask::ask` and `moqt_location::enroll::ask`.

## Connecting to a relay

- ALPN `moqt-23`, UDP port 17443 unless told otherwise.
- **The server name** is the relay's full certificate name, as the director's
  answer or a GOAWAY gives it (`c1.core-relay.relay-net`). Check that the
  certificate comes from the issuer and names it. A relay found by local
  discovery is `<name>.relay.<network>`.
- **On a relay of several cores** (a director's answer or a GOAWAY says
  `core`), put the core's number in the first byte of the first destination
  connection ID, 8 bytes long ([Reaching a given core](extensions.md#reaching-a-given-core)).
  Otherwise any core takes the device.
- **SETUP** must carry:
  - `0x3F02` connect count: the device's clock in milliseconds since 1970,
    and at least one more than the last count it sent. Without it a relay
    that checks certificates refuses the device.
  - `0x3F0A` move, set to 1, if the device moves make before break (see
    [Moving](#moving-to-another-session)).
  - `0x3F01` device name, only where the relay does not check certificates;
    where it does, the name is the certificate's.
- **From the relay's SETUP** take `0x3F0E`, the time, to set a clock the
  device does not have; it comes only from a relay whose clock is
  synchronised, over the authenticated connection.

Reference: `moqt_location::device_options`, `next_connect_count`, `time_of`.

## Keeping the connection

- The relay offers an idle time of 6 minutes; QUIC takes the shorter of both
  ends'. The device chooses its own idle time and keep-alive. A NAT forgets an
  idle mapping after a time of its own: keep alive more often than that.
  25 s is what our own mobile links use.
- To find how long its NAT keeps a mapping, a device can open a second,
  silent connection and send a probe ([NAT probes](probes-and-discovery.md#nat-probes)).
- When its line is dead for some seconds in a call, the connection goes on
  once the line is back. The relay asks at least once a second meanwhile, as
  long as something it sent, such as voice, waits for an answer. QUIC by
  itself waits twice as long each time (RFC 9002, 6.2.1), after a cut of 8 s
  up to 7 s more: a device should ask as often as the relay does while it is
  in a call. And it should acknowledge the relay's packets even when its own
  congestion window is full, which some QUIC libraries hold back with the
  rest: until then the relay sends it no voice.
- When the connection is lost, reconnect at a random moment within a window
  that widens with each failed try, and try the next relay the director
  named. Never at once and never all on one schedule: every device of a
  region loses its relay at the same moment.

## Its name, and what it may do

A device's name is a place in the name tree, such as `xx/acme/site1/d7`, and
that is its MoQT namespace (`xx`, `acme`, `site1`, `d7`): at most 32 levels,
none empty. A device may always publish and subscribe under its own name.
What more it may do is in the relay's rules file
([Files](../running/relay/files.md)); a request outside them is refused with
UNAUTHORIZED, and one the rules stop allowing is ended.

Track names are the application's own, at least one byte long. A common shape:

- the device publishes what it says on a track of its own, such as `out`;
- it holds a **waiting subscription** on a track others send it on, such as
  `in`: a SUBSCRIBE with a rendezvous timeout (parameter `0x04`, ms) so the
  relay holds it until someone publishes there. That subscription is the
  device's registration: a server that publishes on it reaches the device at
  once. A relay may cap the wait (`--wait`). **Subscribe again each time it
  ends**: when the wait is up (REQUEST_ERROR TIMEOUT), when the track it
  received ends (PUBLISH_DONE), and on every new session. While it does not
  stand, nobody reaches the device.

## Sending and receiving

- Voice and other small, urgent objects as **datagrams**: never sent again, and
  dropped, the oldest first, when too many wait to be sent. One larger than the
  path allows is not sent (the MTU starts at 1,200 bytes).
- Larger objects on **subgroup streams**, at most 1 MiB an object.
- Objects arrive on the session, not on a subscription: sort them by track
  alias, which the publisher chose in SUBSCRIBE_OK or PUBLISH.
- **Publish again when a PUBLISH ends while the session lasts.** The relay
  ends it when its only subscriber has gone, as when the link to the server's
  core relay is cut. Offer the same track a second later with a new alias, and
  each second while it is refused, until it is taken. Without this the
  device's voice does not come back after such a cut. Not on a session that was
  told GOAWAY.
- **Take a pause.** A relay pauses a track it takes from the device when
  everyone who listens has it paused, as for a call on hold: REQUEST_UPDATE
  with PAUSED 1 on the track's request stream. Answer with REQUEST_OK, send
  nothing on the track until PAUSED 0 comes, then go on where the track is
  by then. A refusal ends the track for everyone (PUBLISH_DONE
  UPDATE_FAILED). A paused track is no call: after 3 s without voice, the
  relay may move the device's session.
- A device may hold 64 requests and open 64 streams at a time; the relay
  starts lower and raises the limits as they are used.

## Software updates

Fetch the image with a FETCH, ascending, whose location filter (parameter
`0x21`) starts at the first object still missing: a broken download resumes
where it broke. The image is whole when its last object is followed by End of
Track. The relay may serve it from its cache. Check the image's signature and
hash before installing it: the relays carry it, they do not vouch for it. A
device that takes nothing for 30 s loses its fetch.

## Moving to another session

When a relay sends a GOAWAY, or the device decides to move:

- **A GOAWAY with a URI** `moqt://<address:port>?n=<name>[&c=<core>]`: connect
  there, check that the certificate names `<name>`, and name core `<core>` in
  the connection ID.
- **A GOAWAY with an empty URI** (the relay's certificate was renewed, or the
  device's ends soon): connect to the same relay again.
- **Make before break**: with `0x3F0A` in its new SETUP, the old session stays
  while the device moves. On the new session, publish every track again (any
  alias) and subscribe again: each track moves over as it is published, and
  what others send the device follows it there. Then close the old session;
  both carry the same objects for that moment, so drop what arrives twice by
  its number. At the same relay server, the relay ends the old session once
  it carries no call; without `0x3F0A` it ends it at once, as after a crash.
  An old session at another relay is the device's to close.

A device in a call is asked to move only after its call, unless its relay
must stop.

## Renewing its certificate

Before its certificate ends (two thirds of the way through is the issuer's
expectation), the device:

1. subscribes, waiting, to the track `cert` under its own name;
2. publishes the track `cert-request` under its own name, with one object: an
   envelope of its current certificate, a request for a new key, and a
   signature with its current key;
3. takes the answer on `cert`: the new certificate, or a reason;
4. checks that it names the same device and comes from the issuer, keeps the
   new key and certificate, and reconnects with them.

[Renewal over MoQT](certificate-protocols.md#renewal-over-moqt) has the bytes.
Reference: `moqt_location::renewal`.

## Finding the directors and local relays

- A relay serves the directors it knows as JSON on track `directors` under
  namespace `.relay`, to devices only. A device that can reach a relay but no
  director learns the directors there.
- A device on a site network can ask for a relay there
  ([Local discovery](probes-and-discovery.md#local-discovery)), check its
  certificate like any other, and move to it.

## REACH

A device may ask its relay to say whether it reaches the core, with SETUP
option `0x3F08`, and receives REACH messages on the control stream
([REACH](extensions.md#reach-0x3f10)). A device that hears it is cut off can
show it, or move.
