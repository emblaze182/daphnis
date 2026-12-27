# Relay operations

[Back to the relay manual](README.md)

## What it prints

- At start: `moqt-relay listening on ADDRESS` (with several cores the CPUs
  they are pinned to, then `moqt-relay on N cores listening on ADDRESS`),
  then `receive buffer: N KB`, the UDP receive buffer the kernel gave (with
  a warning when it is less than asked for), then a line for each file read
  (`rules: N rules`, counting the two rules every relay has, `relay scopes:
  N relays narrowed`, `cache: N patterns`), for renewal and for local
  discovery. With several cores the file lines are not printed at start.
- With `--stats SECONDS`: the relay's figures every period, with one
  line for each link to a relay above, connected or not. With several
  cores, one line per core, `core N: Stats{…}`, and no link lines. Every
  figure is explained in [Every counter](../../inside/statistics.md). The figures include sessions, tracks, waiting
  subscriptions, datagrams and streams in, out and dropped, sessions
  sent elsewhere, devices verified, replaced and refused, fetches, and
  tracks offered again at a device's core relay (`offered_after`).
  Datagrams or streams dropped that keep rising are worth a look; so is
  `offered_after` rising by one a second: a track sent to a device that
  does not ask for it.
- When a file changes: the new count, or why the change was not taken
  (`rules not changed: …`).
- At the end: `moqt-relay stopped`.
- If its output goes away, as when the program reading its log ends,
  the relay goes on without it.

The location server prints its table's figures every `--stats` seconds
(10).

## The relay's time

A relay tells everyone who connects its clock, in its SETUP, so devices
need no time server of their own. It does so only while the host's
clock is synchronised, as the kernel reports it: run a time service
such as chrony or systemd-timesyncd on every relay host. Only Linux
reports it, so a relay on another system never sends its time. A relay whose
clock is not synchronised leaves its time out; devices then hold
their certificate renewal until another server gives them a time.

A relay below whose own clock is not synchronised numbers its location
feed by the time the relay above gives it. Started again with its clock
behind, it is found where it is now, not where it was before.

## Certificate renewal

A relay takes a renewed certificate while it runs:

- When the `--cert` file changes, new connections get the new
  certificate at once. Write the key first, then the certificate.
- Connections opened on the old one are asked to reconnect at random
  over the time it has left, no later than `--expiry-margin` (600 s)
  before it ends, and closed `--goaway-timeout` (10 s) after being asked.
- A session in a call is asked once its call is over. The call may go on
  past the certificate's end, but no longer than `--longest-call`
  (4 hours): it is cut then.
- Relays below are asked at their time too, and link again make before
  break. One that has not by then is closed when the certificate ends.

**What counts as a call,** here, in a drain and in the sessions in calls
a relay reports to its directors: voice passing, that is object
datagrams on one of the session's tracks, either way. A call is over 3 s
after its last datagram. A session whose tracks only wait, or carry
signals or pictures on streams, is idle, also when other sessions
subscribe to them.

With `--renew SECONDS`, the relay renews its own certificate over the
relays once a third of its life has passed, and writes the new one to
`--cert` and `--key`. A relay below renews through the relay above its
active link goes to at the time, given or named by a director; a
core relay through itself, where the issuer watches. A try that fails is
retried within `SECONDS`. The issuer must be set to watch the core
relays (see the [certificate services manual](../certificates/renewal.md)).

The location server works the same way with its own `--renew`,
`--renew-at` and `--renew-name`.

## Devices that move

A device has one session at a relay server, or two while it moves make
before break; only its certificate's name counts.

- **A newer connect** (a higher connect count) ends the older session at
  once, as after a crash (`devices_replaced`). An older or equal one is
  refused (`devices_older`).
- **A device that moves make before break** says so in its SETUP. Its new
  session takes over each track it publishes again, and what others send
  it follows it; the old session is ended once it carries no call,
  at most `--longest-call` later (`devices_moved`). This is how a device
  keeps its call when it changes relay, network or certificate.
- **At another core relay**, the location service has the device at the
  newer place by its connect count, whichever report comes first, and
  what servers send it is sent after it there.

## Stopping and draining

- **SIGTERM on a relay that reports to directors, or one with
  `--drain-to URI`,** drains first:
  - a relay that reports asks a director where to send its devices. The
    director names up to three relays of the same level or higher: core
    relays for a core relay, concentrators and core relays for a
    concentrator. They come from the relay's own region, or from the
    plan's next region when its own has none to give. A relay lives long,
    so a `--drain-to` given at its start may no longer be there;
    `--drain-to` is used only when no director answers or names a relay.
    With neither, the relay stops as soon as it has asked the directors;
  - new devices and idle ones are sent there by GOAWAY, to each relay
    named in turn, `--drain-pace` a second on each core (300), every idle
    device however long that takes;
  - relays below move to another link if they have one; a link that comes up
    only now is told the same, so nothing moves to it;
  - devices in a call (voice passing) go once the call is over;
  - once every idle device has been told and `--drain-within` is up (25 s,
    the director's answer included), the devices still in calls are sent
    away too, at half the pace. A device that moves its call make before
    break loses no voice, either way, as long as the relay it goes to has
    CPU to spare;
  - the relay then stops once they have gone, at most `--goaway-timeout`
    (10 s) after the last was told, with whatever else is left: a device
    that stayed.
- **SIGTERM on a relay that does neither** stops it at once: every
  session is closed, and devices reconnect by their own rule.
- **A second SIGTERM, or SIGINT,** stops it at once.
- The program exits once its sessions are closed. It says where it sent
  devices: `sent to URI, ..., named by a director`, or `as --drain-to
  gives`.

A GOAWAY names one relay at one address, as MoQT's URIs are:
`moqt://<address:port>?n=<certificate name>[&c=<core>]`, for example
`moqt://[2001:db8::2]:17443?n=c2.core-relay.relay-net&c=3`. The device
connects to that address and port, checks the relay's certificate against
`n`, and names core `c` where given. IPv6 first: a session that came from
a global IPv6 address is sent to a relay's IPv6 address where it has one,
any other session to its IPv4 address; the relays named in turn, within
each. Never longer than 255 bytes. `--drain-to` is sent as given, so
write it in this form too: a device takes a URI it cannot read as the
same relay, and stays. A renewed certificate's GOAWAY stays
empty: the device connects to the same relay again and gets the new
certificate.

**After a fault inside the program** (a panic), on a relay with several
cores that reports to directors or has `--drain-to`, the core it
happened on stops at once and its
devices reconnect elsewhere. Its share of the port stays open and
refuses new connections at once, so a device sent to it tries again
without waiting for a timeout. The other cores drain as on SIGTERM, then
the program ends with an error, for the orchestrator to start it again.
A second fault during the drain stops it at once. With one core, or
with nowhere to drain to, it stops at once. The location server and the
issuer always stop at once on such a fault.

**A call whose device was lost without a move,** as when the device's
relay stopped at once, died or was cut off: the device finds out when its
idle time runs out and connects again by its own rule. A relay started
again with its `--reset-key` tells the peers of the connections it had
at their next packet instead, where they check QUIC's stateless resets:
each core up to one a millisecond.
The core relay where the call server sends its voice keeps that track
for the device 6 min, looks the device up again and sends the voice to
wherever it comes back, so the call goes on without the call server
sending anew.
Past 6 min with nobody taking it, the track goes and the call server is
told. The same holds when the location server was down while the device
moved.

A drain ends as soon as no device is left. It takes at most the longer of
`--drain-within` and a core's devices over `--drain-pace` (100,000 devices
on 2 cores at 300 a second each: about 170 s), then a core's devices still
in calls over half of `--drain-pace`, then `--goaway-timeout`. Under
Kubernetes, set the pod's grace period above the sum; Kubernetes' default
of 30 s is too short for a relay with many devices. Calls shorter than
`--drain-within` end on their own. Those still running then move.
`--goaway-timeout` bounds it for a device that does not move.

The pace matters: the relays that take the devices take them beside the
calls they carry. A device not told before the relay stops is cut, and
comes back with all the others cut at once; in the drain bench that cost
calls voice where they went. Telling every device at 300 a second a core
cost none up to 600 calls, on relays of two CPUs; from 700 on some voice
was lost, as the relay taking the calls ran out of CPU
([Capacity](../../overview/capacity.md)).

## Common problems

| What you see | Likely cause |
|---|---|
| `--network NAME is needed` | Every program needs `--network` |
| `warning: asked for a receive buffer of 8192 KB` | The system gave less. On Linux the process may not go above `net.core.rmem_max`: give it `CAP_NET_ADMIN` (in Kubernetes, the container's `securityContext.capabilities.add`), or raise `net.core.rmem_max` to 8388608 or more. On macOS raise `kern.ipc.maxsockbuf` (`sysctl -w kern.ipc.maxsockbuf=…`); the warning names the figure. Otherwise many devices connecting or subscribing at once lose datagrams, and some are closed at the idle timeout and connect again |
| A device or relay is closed right after connecting | With `--device-issuer`, it showed no certificate, one from another issuer, or one naming another role or name |
| `with --device-issuer, --cert must name this relay as …` | The relay's own certificate does not name it in its role. A relay with `--upstream` is `NAME.relay.NETWORK`; without, `NAME.core-relay.NETWORK` |
| `with --device-issuer, --upstream-name must be a server's name` | Where certificates are checked, servers are reached by their full name, never `localhost` |
| A device's request is refused | The rules file does not allow it, or for a relay below, its certificate or the relay scopes do not |
| `--upstream: not yet with --cores above 1` | A relay below runs on one core |
| A device below is not found from another core relay | The relay below does not serve that name in its certificate, or the core relay has no `--lookup`, or it cannot reach the relay the device is at: check that relay's `--internal` and `--announce` ([Where a core relay is reached](relay-options.md#where-a-core-relay-is-reached)) |
| A server that asks for tracks by prefix hears the devices of some core relays only | The others are of another region, which a watch reaches only under a prefix given with `--across-regions` ([Watching across regions](relay-options.md#watching-across-regions)); or they do not push to the same location servers; or its core relay cannot reach them: check their `--internal` ([Where a core relay is reached](relay-options.md#where-a-core-relay-is-reached)) |
| `location server NAME at ADDRESS: certificate refused: …` or `not reached: …` | The relay cannot push its devices there (port 4460) or look devices up (port 4461), so its devices are not found from elsewhere, or it does not find others. Check the address, `--location-trust` and `--location-server-name`, or `--lookup-trust` and `--lookup-name`. `…: reached` follows once it works |
| `location server NAME at ADDRESS: does not give its table: …`, or the same of `other region's location server`, from a location server | The other one is being filled itself (`not full itself yet`: it is asked again), or this one's certificate is not a location server's. `not reached` and `certificate refused` as above: check `--fill-from`, `--other-region` and `--location-server-name` |
| `relay NAME pushes in two regions: one is ignored`, from a location server | Two core relays of different regions have the same name, or one pushes to the location servers of two regions |
| `--rules needs --device-issuer` | Rules hold devices by the name in their certificate. Give `--device-issuer`, or leave `--rules` out |
| `location server ADDRESS: does not name the core relays: …`, from a core relay | One of the two is of an older version, so what is watched by prefix at this relay is asked of no other core relay: update both. With `only core relays`, its certificate is not a core relay's |
| No device is found elsewhere after an update | Core relays and location servers speak different versions of the lookup protocol (now `NETWORK-lookup-4`): update both |
| Firmware fetches are slow while many devices update | Add `--cache fw/**` so the relay keeps the image, and check `--fetch-streams` |
