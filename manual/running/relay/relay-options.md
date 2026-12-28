# moqt-relay options

[Back to the relay manual](README.md)

Times are in seconds unless the option says otherwise.

## A configuration file

Every option can also be given in a file, with `-f FILE`:

```sh
moqt-relay -f /etc/daphnis/c1.toml
```

The file is TOML. Each key is an option without its `--`. Text goes in
quotes, numbers stand bare, and an option given more than once is a list:

```toml
# c1, a core relay
network = "relay-net"
name    = "c1"
listen  = "[::]:17443"
cores   = 4

cert          = "/etc/daphnis/c1.der"
key           = "/etc/daphnis/c1.key.der"
device-issuer = "/etc/daphnis/issuer.der"

# Location servers: both certificates carry this name
location-server      = "203.0.113.20:4460,203.0.113.21:4460"
location-trust       = "/etc/daphnis/issuer.der"
location-server-name = "ls.location-server.relay-net"

# Limits per session
device-requests = 64
device-streams  = 64

# Firmware kept here once fetched
cache       = ["fw/**"]
cache-bytes = 67108864
```

- The file is read once, at start. The rules, the relay scopes and the
  certificate are read again from their own files, as before.
- An option on the command line wins over the file's. An option given
  more than once, in the file and on the command line, adds up; so do the
  addresses of `location-server` and `lookup`.
- An option the relay does not know, a wrong value or a section
  (`[name]`) is refused at start, with the file's name and the line.
- The location server, the director and `issuer serve` take `-f` the
  same way.

## Basics

| Option | Default | What it does |
|---|---|---|
| `--network NAME` | required | The network's name, the same for every program of one network |
| `--listen ADDRESS` | `[::]:17443` | Where QUIC connections are taken |
| `--name NAME` | none | The relay's name. It keeps its devices' arrivals and departures, for the location servers and the relay above |
| `--self-signed FILE` | | Makes a certificate for `localhost` at start and writes it to `FILE` |
| `--cert FILE`, `--key FILE` | | The relay's certificate and PKCS#8 key, DER. Give these or `--self-signed` |
| `--reset-key FILE` | none | A secret of 32 bytes the relay's stateless resets come from, made in `FILE` if there is none. A relay started again on its address with the same file ends the connections it had at their peers' next packet, each core up to one a millisecond (one in 20 ms without the file); without it, a peer finds out only at its idle time. A packet whose connection ID the relay did not give out draws no reset. One file per relay, kept as its key is: whoever has it can end the relay's connections |
| `--idle SECONDS` | `360` | The idle time the relay offers each connection. QUIC takes the shorter of the two ends' offers, so each client sets its own; a connection silent that long is closed. Long by default, and above a NAT probe's longest delay |
| `--stats SECONDS` | off | Prints the relay's figures, and each link's, this often |
| `--cores N` | `1` | Relays on this many cores, 1 to 255, on one port (Linux only) |
| `--receive-buffer BYTES` | `8388608` (8 MiB) | The UDP receive buffer asked for on each socket, so that many devices connecting or subscribing at once wait there instead of being dropped. On Linux, above `net.core.rmem_max` it needs `CAP_NET_ADMIN`; on macOS the most is `kern.ipc.maxsockbuf` (8 MiB by default). Where a system refuses the size, the relay takes the largest it gives. `0` keeps the kernel's |

## Reporting to the directors

A core relay or concentrator reports its state to every director, so the
directors can send devices to it. Every core reports on its own.

```sh
moqt-relay ... --name c1 --cert c1.der --key c1.key --device-issuer issuer.der \
  --directors directors.example.net --director-trust issuer.der \
  --region eu-central --announce 203.0.113.10:17443 --announce [2001:db8::a]:17443
```

| Option | Default | What it does |
|---|---|---|
| `--directors NAME[:PORT]` | | A DNS name whose A and AAAA records are the directors. The relay reports to every address it has, port 17443 unless given |
| `--directors-every SECONDS` | `300` | How often the DNS name is looked up again: a new address gets a report, one gone stops |
| `--director NAME=ADDRESS` | | A director to report to, by its name and address. NAME is the director's short name (`d1`) or the full name its certificate gives (`d1.director.relay-net`). Repeat for each director. For tests and hosts without DNS. A director whose certificate the relay refuses is named on stderr, with the reason, once until it connects or the reason changes |
| `--director-trust FILE` | | The issuer certificate, DER, the directors' certificates come from |
| `--region NAME` | | The relay's region, as the directors' plans name it |
| `--announce ADDRESS` | | An address askers are to connect to, IPv4 or IPv6, with the port. Repeat for both. A relay in the cloud often does not know its public address. The location servers are told them too ([Where a core relay is reached](#where-a-core-relay-is-reached)) |
| `--state-every SECONDS` | `5` | How often each core reports |
| `--forget-director-after SECONDS` | `86400` | How long a director the relay heard of is tried without a connection before it is forgotten |
| `--times-every SECONDS` | `30` | How often each core sends the round-trip times of the networks that changed |
| `--times-full-every SECONDS` | `300` | How often each core sends its whole list of round-trip times |
| `--times-networks N` | `4096` | The most networks in a list: those with the most connections |
| `--network-bits-v4 BITS` | `16` | The size of an IPv4 network the times are grouped by |
| `--network-bits-v6 BITS` | `32` | The size of an IPv6 network |

- A director given by `--director` must show a certificate naming
  `NAME.director.<network>`. At an address the DNS name gave, any
  director of the network is taken: a certificate from
  `--director-trust` whose role is `director`. DNS only finds addresses,
  so a forged answer costs a failed connection and nothing more.
- A lookup that fails keeps the directors found before.
- The director takes the relay's name from the relay's certificate, so
  the relay needs `--name`, `--cert`, `--key` and `--device-issuer`.
- Each report carries the region, the announced addresses, the core's
  sessions, those in calls, its `--max-sessions`, the share of a CPU it
  used (on Linux; 0 elsewhere) and whether the relay drains.
- A report that ends is started again, after a wait that doubles up to a
  minute.
- Each director tells the relay of the other directors it knows, and the
  relay reports to those too, so one DNS name or one `--director` is
  enough to reach them all (see [Adding a director](director.md#adding-a-director)).
  A director heard of must show a certificate naming the name it was
  given under. Each report says which directors the core holds a
  connection to.
- Each core also reports how far its connections are: it groups the
  devices and relays below connected to it by network (`/16` for IPv4,
  `/32` for IPv6), and gives for each network the connections and the
  least and the median round-trip time, QUIC's own figure for each
  connection. The whole list goes every `--times-full-every` seconds, and
  in between, every `--times-every` seconds, only the networks whose
  least or median time moved by a millisecond or more, or that came or
  went. A network missing from a whole list is forgotten. At the default
  sizes no single device's address is sent.
- A device on the relay can ask for the directors it holds: it
  subscribes to the track `directors` in the namespace `.relay`, which
  the relay serves itself, for any verified device and without a rule.
  It gets every director the core is connected to, as a director's
  answer lists them (`{"directors":[{"address":...,"address6":...,
  "name":...}]}`), at once and again whenever one comes or goes; an empty
  list when none is left. A relay that holds none when asked answers
  that it does not exist. A device that reached the relay without a
  director keeps the list for its next search.
- A director that says it leaves is dropped at once. One the relay heard
  of that cannot be reached is tried again, at each address the other
  directors give for it, after a wait that doubles up to a minute, and
  forgotten after `--forget-director-after`. One that is named again, or
  still, is followed anew.

## Limits per session

| Option | Default | What it does |
|---|---|---|
| `--requests N` | 1,048,576 | Most requests one session may hold open, which limits its subscriptions |
| `--requests-start N` | `8` | Where a session's request limit starts. It is raised as the session uses it |
| `--streams N` | 1,048,576 | Most streams one session may have open at once |
| `--streams-start N` | `8` | Where its stream limit starts, raised the same way |
| `--device-requests N` | `64` | A device's request limit is raised no further. A waiting subscription costs the relay about 7.5 KB |
| `--device-streams N` | `64` | A device's stream limit is raised no further |
| `--wait SECONDS` | no limit | Longest a subscription is held waiting for a publisher |
| `--max-sessions N` | no limit | Soft limit, for each core with `--cores`. Once this many sessions of any kind are open, a new device is sent to `--elsewhere` by GOAWAY |
| `--elsewhere URI` | | Where devices beyond `--max-sessions` are sent. Needed with it |
| `--goaway-timeout SECONDS` | `10` | A device sent away and still here after this is closed |

Sessions already connected stay above `--max-sessions`. Peer core
relays, relays below and servers with a certificate are always taken,
and counted. Without `--device-issuer`, a session that names nothing
counts as a device.

## New connections

Each on every core with `--cores`.

| Option | Default | What it does |
|---|---|---|
| `--handshakes N` | `1024` | Handshakes in progress at once. A connection beyond them is refused before any handshake work, and its device tries again by its own rule |
| `--handshakes-per-second N` | `0` (no limit) | New connections a second, taken evenly, a tenth of a second's worth at once at most. One beyond them is refused the same way |
| `--handshake-within SECONDS` | `10` | A handshake not done by then is closed and gives its place back. It covers the session's SETUP too. At least 1 |
| `--probes N` | `10000` | [NAT probes](../../building/probes-and-discovery.md#nat-probes) held at once. A probe beyond them is refused. A probe asks for a pong at most 300 s ahead, and at most 4 pongs wait |

After an outage every device comes back at once. A handshake costs about
as much CPU as a third of a second of a call, so thousands at once fill a
core, and `--handshakes-per-second` keeps a share of each core for the
calls it carries while the others come in. The refusal is known before
the handshake: the relay cannot yet tell a device from a peer core relay
or a server, so these limits count every connection.

## Checking certificates

| Option | Default | What it does |
|---|---|---|
| `--device-issuer FILE` | off | Checks every certificate against this issuer (DER). Needs `--name` |
| `--count-ahead SECONDS` | `600` | How far ahead of the relay's clock a device's connect count may be. Checked only with `--name` |

With `--device-issuer`:

- A device shows a certificate from this issuer. Its name is the
  certificate's common name.
- A server shows one whose name carries its role, such as
  `l3.relay.relay-net`. A relay below must show a relay certificate of
  the name it gives, a peer a core relay's. Call servers, directors and
  the issuer (which serves renewals) may connect, and so may relays and
  location servers that renew their certificate through this relay, each
  held to its own renewal path. Any other role, and a session without a
  certificate, is closed.
- A device must give its connect count in its SETUP, or it is closed.
- The relay's own `--cert` must name it `NAME.core-relay.NETWORK`, or
  `NAME.relay.NETWORK` with `--upstream`. It shows that certificate
  wherever it connects out.
- Every server is reached by its own full name: `--upstream-name`,
  `--location-server-name`, `--lookup-name`, and peers as
  `NAME.core-relay.NETWORK`. A connection to a server whose certificate
  names another role or name is closed.

## Key exchange

| Option | Default | What it does |
|---|---|---|
| `--key-exchange hybrid-or-p256` | `hybrid-or-p256` | Takes ML-KEM-768 with P-256, which is post-quantum, and P-256 alone |
| `--key-exchange hybrid` | | Takes only ML-KEM-768 with P-256: a device that offers P-256 alone cannot connect |
| `--key-exchange p256` | | Takes only P-256 |

Our own ends, and the relay where it connects out, offer ML-KEM-768
with P-256 first. A device takes what it offers. The statistics count
the handshakes of each since the relay started, `handshakes_hybrid` and
`handshakes_p256`, a device's NAT probes with its sessions: once
`handshakes_p256` stays at zero on every relay over a time in which
every device has connected again, every device has moved, and
`--key-exchange hybrid` turns P-256 off. What the hybrid costs a relay,
measured: [The post-quantum key exchange](post-quantum.md).

## Devices' rights

| Option | Default | What it does |
|---|---|---|
| `--rules FILE` | none | Who may publish and subscribe beyond their own name. Needs `--device-issuer`: without it no name is checked, and every session may do everything. See [Files](files.md#the-rules-file) |
| `--rules-reload SECONDS` | `10` | How often the rules file, the relay scopes file and the certificate file are checked for changes |
| `--relay-scopes FILE` | none | Narrows what relays below may serve and hear. See [Files](files.md#the-relay-scopes-file). Needs `--device-issuer` |

## Location servers (core relay)

| Option | Default | What it does |
|---|---|---|
| `--location-server ADDRESS[,ADDRESS]` | none | Location servers to push this relay's devices to, at IPv4 or IPv6 addresses. It connects out to each, and again after any break. Needs `--name` |
| `--location-trust FILE` | | Their certificate, or their issuer's, DER |
| `--location-server-name NAME` | `localhost` | The name in their certificates, one for all of them (see below) |

A relay with `--upstream` reports its devices through its link up, and
takes no `--location-server`.

**Several location servers must all show the one name** given with
`--location-server-name`, and the same holds for `--lookup-name`. Give
each server's certificate a common name as a further `host`, such as
`ls.location-server.relay-net` ([The
inventory](../certificates/enrollment.md#the-inventory)). With
`--device-issuer` it must have the form of a location server's full name.

A location server the relay cannot reach, for its pushes or its lookups, is
named on standard error with the address and the reason: at once for a wrong
certificate, after 30 s of silence for a push and 3 s for a lookup. Each reason
is said once, and `reached` when it works again.

### Where a core relay is reached

A core relay tells its location servers where others reach it, and they say so
with each of its devices, in every region. So any core relay that can ask a
location server reaches any device, and a new core relay is known everywhere as
soon as it has connected to its location servers. They also tell each core relay
which others there are: once a server watches devices by prefix at one of
them, that one holds a link to each core of every other of its region, and asks
for them there; of another region only for [what
crosses](#watching-across-regions).

| Option | Default | What it does |
|---|---|---|
| `--internal ADDRESS` | where it listens | An address the relays of its region reach it at, IPv4 or IPv6, with the port. Repeat, up to 8. Not given, and listening on all addresses, it is the one the location server sees the relay at |
| `--announce ADDRESS` | none | An address relays of other regions reach it at, IPv4 or IPv6, with the port. Repeat, up to 8 |

- The relays of its own region are told both and try the internal ones first.
  Other regions are told the public ones only, or the internal ones if there
  are no others, as where the regions share a private network.
- With several regions, give `--announce`: the address a location server sees is
  often a private one.
- The port must be open to the other core relays, and the relay shows its own
  certificate there. Where certificates are checked, an address that leads to
  another relay is left for the next one.

## Finding devices elsewhere (core relay)

| Option | Default | What it does |
|---|---|---|
| `--lookup ADDRESS[,ADDRESS]` | none | Location servers' lookup addresses, IPv4 or IPv6, tried in order. A subscription nobody here serves is looked up there, and so is the device a track is published to (into its namespace), which the track then follows. Needs `--name` |
| `--lookup-trust FILE` | | Their certificate, or issuer, DER |
| `--lookup-name NAME` | `localhost` | The name in their certificates, one for all of them |
| `--peer-trust FILE` | `--lookup-trust` | The certificate of the other core relays, or its issuer, DER. Which they are and where, the location servers say |
| `--across-regions PREFIX` | none | What is watched under this prefix, such as `pool`, is asked of the core relays of every region. Repeat for more ([below](#watching-across-regions)) |

### Watching across regions

A server that watches a prefix at a core relay hears what is published under it
in that relay's region. Under a prefix given with `--across-regions` it hears
every region:

```
--across-regions pool
```

So a call put into `pool/41` in one region is seen in each, and whoever answers
first has it, wherever they are ([Sending to a
device](../../building/server.md#sending-to-a-device)).

- Give it to every core relay where servers watch: the relay of the watcher
  asks, and one that is asked needs no option.
- Only what lies under the prefix crosses, also for a watch that is wider: of a
  watch of `pool`, `--across-regions pool/xx` asks the other regions for
  `pool/xx` alone.
- Keep it to names where little is published. For each track published under
  it, a core relay with a watcher is sent a PUBLISH by the region it is in, and
  what is sent on the track once a watcher takes it: about 320 bytes for a call
  that is offered, taken and ended, both ways together. A whole tree of devices
  brings every signal of theirs across.
- A core relay links to those of other regions once something under the prefix
  is watched there, one link to each of their cores, at their
  [`--announce`](#where-a-core-relay-is-reached) addresses. A link without a
  call costs about 40 KB an hour.
- A call is seen one way between the regions later than at home: 0.12 s for a
  round trip of 220 ms, with 10 ms from the device to its relay. When a region is
  cut off, its calls are not seen in the others, nor theirs there; about 2 s after the
  line is back they are again.

## Links up

| Option | Default | What it does |
|---|---|---|
| `--upstream ADDRESS[@LOCAL]` | none | A link to a relay above. Repeat for several, all to the relay `--upstream-name` names. `@LOCAL` sends it from that local address |
| `--upstream-trust FILE` | | The relay above's certificate, or issuer, DER. Needed with `--upstream` |
| `--upstream-name NAME` | `localhost` | The name in its certificate, one for all fixed links. Where certificates are checked it must be the relay's own full name, so fixed links cannot go to two different relays: use `--upstream directors` for that |
| `--upstream directors[@LOCAL]` | off | Takes the links up from the directors instead (see below). `@LOCAL` sends links and asks from that local address |
| `--ask-every SECONDS` | `300` | With `--upstream directors`: how often the relay asks while its path up works |
| `--better-by MS` | `20` | With `--upstream directors`: how much shorter a relay's round-trip time must be for the relay to move there, or to have it stand by instead |
| `--hop-sample MS` | `250` | How often each link's health is measured, in milliseconds |
| `--hop-after N` | `3` | Samples in a row the active link must look degraded before the relay moves to a better one |
| `--hop-hold-down SECONDS` | `30` | A link left is not taken again for this long, unless the one taken instead falls silent |
| `--standby-on-demand SECONDS` | off | For a relay where a second line costs: no standby while idle. One opens the moment a call runs or the active link degrades, and closes after this long without either |
| `--cut-off-after SECONDS` | `5` | Tells the relays and devices below that it is cut off from the core once its path up has been broken this long and no other link reaches the core |
| `--steady-for SECONDS` | `10` | It says it is connected again once its path has been good this long |

The first link up carries everything; the others stand by, kept alive
every second. A link that closes is replaced by a standby at once; one
that goes silent within about 2 seconds, if the standby goes on being
heard, and voice sent meanwhile is lost. If they fall silent together,
it is the line they share, and nothing moves: the calls go on when it is
back. A move to a better link is made before the old one is left, so no
call is cut. Where every link loses packets the relay tries another
once, then after 30 s, and each time after twice as long, up to 5
minutes. A link that is down is tried again after a random delay that
doubles, up to 2 seconds.

### Links from the directors

A local or mobile relay can take its links up from the directors, with
`--upstream directors` and the directors given as for reporting:
`--director NAME=ADDRESS` or `--directors NAME[:PORT]`, and
`--director-trust`. It asks a director once at start, every `--ask-every`
seconds, and at once when its path up is lost and no other link offers a
route. It tries the directors in turn: first the one that answered last,
then all the others it knows, starting at a random one: those given,
those the last answer named and those the DNS name finds. It holds no
session at a director and reports nothing to it, so it takes no
`--region` or `--announce`.

The relay connects to every relay the answer names at the same time. The
first to complete carries everything and the next stands by. At each
later ask it does the same for the relays it holds no link to. It moves,
make before break, only to a relay whose round-trip time is shorter than
the active link's by more than `--better-by`; the standby is replaced the
same way. So relays that are about as near as each other are never
swapped. A link the answers no longer name is let go once it is down.

The relay needs `--device-issuer`, `--cert` and `--key`, as a director
answers only a relay with a certificate, and `--upstream-trust`, the
relays' issuer. Fixed `--upstream ADDRESS` links given with it are a
fallback: taken whenever an ask leaves the relay without a link up, and
let go once a relay a director named carries everything. With
`--renew`, the certificate is renewed through the relay the active link
goes to at each try, whichever a director named.

## Local relays

| Option | Default | What it does |
|---|---|---|
| `--discovery IPV4-ADDRESS\|%INDEX` | off | Answers devices on a local network that look for a relay. An IPv4 address names the interface; `%INDEX` an IPv6 interface by index. Repeat for each network. Needs `--name` |
| `--discovery-port PORT` | `17373` | The port questions go to |
| `--discovery-group GROUP` | `239.255.73.83`, `ff02::8073:7273` | The multicast group to listen on, IPv4 or IPv6 |

Devices check the relay's certificate by `NAME.relay.NETWORK`, which
`--cert` must name among its hosts. Devices must be set to the same port
and groups.

## Fetching and caching

| Option | Default | What it does |
|---|---|---|
| `--cache PATTERN` | none | Keeps fetched objects under this pattern, such as `fw/**`. Repeat for more |
| `--cache-bytes N` | 64 MiB | Most bytes kept in all, on each core with `--cores` |
| `--fetch-streams N` | `8` | Most fetches served at once, on each core with `--cores`; others wait their turn. At the default, calls through the relay kept a p99 delay of 1 to 5 ms while 3,000 devices fetched an image, with one spike of about 45 ms; an occasional slow run lost 1 to 2 % of the voice |

## Certificates while running

| Option | Default | What it does |
|---|---|---|
| `--expiry-margin SECONDS` | `600` | Sessions on an old certificate are asked to reconnect no later than this before it ends |
| `--wind-down SECONDS` | `86400` | A session whose peer's certificate ends is asked to reconnect within this before |
| `--longest-call SECONDS` | `14400` | A session in a call may go on after its certificate ended until its call is over, but no longer than this |
| `--renew SECONDS` | off | Renews the relay's own certificate once a third of its life has passed, retrying within this. Needs `--device-issuer`, `--cert` and `--key` |
| `--enroll-code FILE` | off | A new relay enrolls with the code in this file, while `--cert` does not exist yet. Needs `--cert`, `--key`, `--device-issuer` and `--name` |
| `--enroll-at ADDRESS` | | The issuer's door. Needed with `--enroll-code` |
| `--enroll-name NAME` | | The name in the door's certificate. Needed with `--enroll-code` |

## Draining

| Option | Default | What it does |
|---|---|---|
| `--drain-to URI` | off | On SIGTERM, first sends devices there by GOAWAY, as given: write it as `moqt://ADDRESS:PORT?n=NAME`, which devices read (a URI they cannot read keeps them at this relay). A relay that reports to directors asks one where to first, and uses this only when none answers |
| `--drain-pace N` | `300` | Idle devices sent away a second on each core, every one however long it takes; devices in calls go at half of it |
| `--drain-within SECONDS` | `25` | How long devices in calls are left at least to end their calls. Once it is up and every idle device has been told, they are sent away too, and move their calls; the relay stops once they have gone, at most `--goaway-timeout` later, with whatever else is left |

See [Operations](operations.md#stopping-and-draining).
