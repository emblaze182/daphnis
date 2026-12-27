# location-server options

[Back to the relay manual](README.md)

The location server keeps where every device is, in memory, from what
the core relays push to it. It keeps no list of relays: a relay that
connects and pushes is known by the name it pushes under, for as long as
its connection lasts. When a relay's connection ends, its devices are
dropped, unless it has connected again meanwhile.

It needs no disk and no database. A location server that starts is filled
from another one of its region, within a second or so
([below](#a-server-that-starts)), and by the relays as they connect again,
which takes them up to a minute. The devices of other regions it learns from
their location servers ([Other regions](#other-regions)).

| Option | Default | What it does |
|---|---|---|
| `-f FILE` | | Its options from a TOML file, as for the relay ([A configuration file](relay-options.md#a-configuration-file)) |
| `--network NAME` | required | The network's name, as for the relays |
| `--listen ADDRESS` | `[::]:4460` | Where core relays push their devices |
| `--lookup-listen ADDRESS` | `[::]:4461` | Where call servers and core relays ask where a device is. Same certificate |
| `--fill-from ADDRESS[,ADDRESS]` | none | The region's other location servers, where relays push to them (port 4460): a server that starts takes the whole table from one of them |
| `--other-region ADDRESS[,ADDRESS]` | none | The location servers of another region, where relays push to them (port 4460). Repeat for each other region: this server follows one location server of each |
| `--location-server-name NAME` | `localhost` | The name in the certificates of all these location servers, one for all, as relays use |
| `--location-trust FILE` | `--issuer` | Their certificate, or their issuer's, DER. Needed only without `--issuer` |
| `--self-signed FILE` | | Makes a certificate for `localhost` at start and writes it to `FILE` |
| `--cert FILE`, `--key FILE` | | Its certificate and PKCS#8 key, DER. Give these or `--self-signed` |
| `--max-waiting N` | `10000` | Most lookups one lookup connection may have waiting at once; one more is answered busy. A core relay keeps one waiting for each track it sends after a device |
| `--stats SECONDS` | `10` | How often its figures are printed (0 is taken as 1). If its output goes away, as when the program reading its log ends, the server goes on without it |
| `--issuer FILE` | off | Checks roles in certificates against this issuer (DER) |
| `--reload SECONDS` | `10` | How often the `--cert` file is checked for a renewed certificate |
| `--expiry-margin SECONDS` | `600` | Connections on an old certificate are moved no later than this before it ends |
| `--wind-down SECONDS` | `86400` | A peer whose certificate ends is asked to reconnect within this before |
| `--renew SECONDS` | off | Renews its certificate once a third of its life has passed, retrying within this. Needs `--issuer`, `--renew-at`, `--renew-name`, `--cert` and `--key` |
| `--renew-at ADDRESS` | | The core relay it renews through |
| `--renew-name NAME` | | The name in that core relay's certificate |
| `--enroll-code FILE` | off | A new location server enrolls once with the code in this file, while the `--cert` file does not exist yet. Needs `--cert`, `--key`, `--issuer`, `--enroll-at`, `--enroll-name` and `--name` |
| `--enroll-at ADDRESS` | | The issuer's door |
| `--enroll-name NAME` | | The name in the door's certificate |
| `--name NAME` | | Its name, for enrolling: it becomes `NAME.location-server.NETWORK` |
| `--key-exchange NAME` | `hybrid-or-p256` | The key exchanges both its ports take, as the relay's ([Key exchange](relay-options.md#key-exchange)): `hybrid-or-p256`, `hybrid` or `p256` |

With `--issuer`:

- Only a core relay may push, and only under its own name.
- Only call servers and core relays may look devices up; anyone else is
  closed with application error 1, `not allowed to look up`.
- Only another location server is given the table.

Without `--issuer`, anyone may push and look up: for trying it out only.

Its ports' limits are fixed: on the push port 4 requests and 4 streams a
connection and an idle time of 30 s; on the lookup port 4 streams a
connection and an idle time of 5 s, kept alive by the askers. What travels
on both is in [The location service on the wire](../../building/location-protocol.md).

## A server that starts

Give every location server of a region the others with `--fill-from`. The same
list may go to all: a server's own address in it does no harm.

```sh
location-server --network relay-net \
  --cert ls2.der --key ls2.key.der --issuer issuer.der \
  --fill-from 10.0.0.5:4460 --location-server-name ls.location-server.relay-net
```

- It asks them in turn, about every second, until one that is full itself
  gives it the table, and prints `filled from another location server: N
  devices in T`.
- Until then it answers "busy" for a device it does not know, and an asker
  turns to another location server. It never says "not found" of a device
  that may be connected.
- If none can fill it, as when a whole region starts, that ends after 90 s:
  `not filled from another location server within 90s: N devices known`.
  Every relay has connected again by then.
- It goes on following the other server until every relay pushes to it
  itself, so a relay that cannot reach it yet is still known. Then it closes
  that connection.
- Why another server does not fill it is said on standard error, once for
  each reason.

Without `--fill-from` a server that starts says "not found" of every device
whose relay has not connected to it yet.

## Other regions

Give every location server the location servers of each other region, one
`--other-region` a region, and in those regions the ones of this. In a file it
is a list:

```toml
fill-from    = "10.0.0.6:4460"
other-region = ["10.1.0.5:4460,10.1.0.6:4460", "10.2.0.5:4460,10.2.0.6:4460"]
```

- It follows one server of each region and prints `told by another region's
  location server at ADDRESS in T: N devices known`. When that one is lost, it
  follows the region's next one.
- It then knows every device of every region: plan memory for all of them, 150
  MB a million.
- It tells its core relays of those of the other regions, which they ask for
  what crosses ([Watching across
  regions](relay-options.md#watching-across-regions)). One of a region that is
  cut off is left out until the region is back.
- Core relays push to the location servers of their own region only. Relay
  names must differ between regions: `relay NAME pushes in two regions: one is
  ignored` says that two have the same. A core relay that goes to another
  region gets a new name.
- While a region is cut off, its devices are still found where they were
  last known, for a day at most. One that connects in another region is found
  there at once.
- A server that starts answers "busy" for a device it does not know until it
  has heard of every region, 90 s at most: `N other regions not heard of
  within 90s`.

With a device comes the address of the core relay that has it, so it is reached
from any region; for that, core relays give their public addresses with
`--announce` ([Where a core relay is
reached](relay-options.md#where-a-core-relay-is-reached)).

## Renewal

When its certificate is renewed:

- relays' pushes are told to reconnect and move without a gap;
- lookup connections are closed at the first moment no lookup waits, from
  a random time no later than `--expiry-margin` before the old certificate
  ends, and at the latest when it ends.

## Key exchange

Our own servers offer ML-KEM-768 with P-256 first, so each of their connections
should take it; a call server with a client of its own takes what that offers.
Each period's figures end with the handshakes on both ports since it started, by
the key exchange they chose: `handshakes_hybrid=N handshakes_p256=N`. A
`handshakes_p256` that rises means a server of an older build; once it stays
where it is, `--key-exchange hybrid` turns P-256 off. What a lookup costs on the
hybrid: [The post-quantum key exchange](post-quantum.md#the-location-server).
