# location-server options

[Back to the relay manual](README.md)

The location server keeps where every device is, in memory, from what
the core relays push to it. It keeps no list of relays: a relay that
connects and pushes is known by the name it pushes under, for as long as
its connection lasts. When a relay's connection ends, its devices are
dropped, unless it has connected again meanwhile.

It needs no disk and no database. A restarted location server is filled
again by the relays as they connect.

| Option | Default | What it does |
|---|---|---|
| `-f FILE` | | Its options from a TOML file, as for the relay ([A configuration file](relay-options.md#a-configuration-file)) |
| `--network NAME` | required | The network's name, as for the relays |
| `--listen ADDRESS` | `[::]:4460` | Where core relays push their devices |
| `--lookup-listen ADDRESS` | `[::]:4461` | Where call servers and core relays ask where a device is. Same certificate |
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

Without `--issuer`, anyone may push and look up: for trying it out only.

Its ports' limits are fixed: on the push port 4 requests and 4 streams a
connection and an idle time of 30 s; on the lookup port 4 streams a
connection and an idle time of 5 s, kept alive by the askers. What travels
on both is in [The location service on the wire](../../building/location-protocol.md).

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
