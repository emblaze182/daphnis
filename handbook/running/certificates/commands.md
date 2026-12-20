# issuer commands

[Back to the certificate services manual](README.md)

Every command needs `--network NAME`, the network's name. Days are whole
days.

## issuer serve

Runs the door and the renewals.

| Option | Default | What it does |
|---|---|---|
| `-f FILE` | | Its options from a TOML file, as for the relay ([A configuration file](../relay/relay-options.md#a-configuration-file)): `issuer serve -f issuer.toml` |
| `--dir DIR` | required | The issuer's directory. The working issuer is made there on first start |
| `--factory FILE` | required | The factory CA's certificate (DER). Its key stays offline |
| `--listen ADDRESS` | `[::]:17443` | Where the door takes connections (QUIC) |
| `--name NAME` | `test` | The door's name: it shows `NAME.enroll.NETWORK` |
| `--host HOST` | none | One more DNS name in the door's certificate, beside `NAME.enroll.NETWORK`. Repeat for more |
| `--birth-name TEMPLATE` | `{serial}` | A device's name from its birth certificate. Must contain `{serial}` |
| `--days N` | `30` | A device certificate's life in days. Each life given here is 1 to 36500 |
| `--relay-days N` | `30` | A local relay's certificate's life |
| `--server-days N` | `7` | Every other server's certificate's life |
| `--door-per-address N` | `30` | Most connections a minute from one address. The rest are refused before the handshake |
| `--door-per-second N` | `100` | Most connections a second in all. Reaching it raises an alert, at most once a minute |
| `--key-exchange NAME` | `hybrid-or-p256` | The key exchanges the door takes, as the relay does ([Key exchange](../relay/relay-options.md#key-exchange)): `hybrid-or-p256`, `hybrid` or `p256` |
| `--relay NAME=ADDRESS` | none | A core relay to watch for renewals. Repeat for each |
| `--watch PREFIX` | none | A prefix to watch there. Repeat for each. Goes with `--relay` |

## issuer birth

The factory tool. Run it offline.

```sh
issuer birth --network NAME --factory-dir DIR [--force] SERIAL[/UNIQUE-ID] ...
```

Makes the factory CA in `DIR` once, then a birth certificate and key for
each serial, valid 20 years. `--force` makes one again for a serial that
has one.

## issuer server

Makes a server's first certificate by hand. `issuer relay` is the same
command, under its older name.

| Option | Default | What it does |
|---|---|---|
| `--dir DIR` | required | The issuer's directory |
| `--role ROLE` | required | `core-relay`, `relay`, `location-server`, `call-server` or `director` |
| `--name NAME` | required | The server's name |
| `--out DIR` | required | Where `<name>.der` and `<name>.key.der` are written |
| `--host HOST` | none | One more DNS name, beside its full name `NAME.ROLE.NETWORK`, which is always there. Repeat for more |
| `--serves PATTERN` | none | For a relay: what it may serve. Repeat for more |
| `--hears PATTERN` | none | For a relay: what it may only listen to |
| `--relays PATTERN` | none | For a relay: relays below it that it may carry |
| `--relay-days N` | `30` | Life, for a local relay |
| `--server-days N` | `7` | Life, for every other server |

## issuer provisioner

Makes the deployment automation's certificate,
`NAME.provisioner.NETWORK`.

| Option | Default | What it does |
|---|---|---|
| `--dir DIR` | required | The issuer's directory |
| `--name NAME` | required | The automation's name |
| `--out DIR` | required | Where its certificate and key are written |
| `--server-days N` | `7` | Its life |

## issuer code

Asks the door for a new server's enrollment code, and prints it.

| Option | What it does |
|---|---|
| `--at ADDRESS` | The door's address |
| `--door NAME` | The name in the door's certificate |
| `--trust FILE` | The working issuer's certificate |
| `--cert FILE`, `--key FILE` | The provisioner's certificate and key |
| `--role ROLE`, `--name NAME` | The new server's role and name, as in the inventory |

All are required.

## issuer renew

Renews the provisioner's own certificate at the door. Takes `--at`,
`--door`, `--trust`, `--cert` and `--key` as `code` does, and
`--force yes` to renew before it is due.

## issuer status

Prints what the issuer gave and what needs a look. For monitoring.

| Option | Default | What it does |
|---|---|---|
| `--dir DIR` | required | The issuer's directory |
| `--left PERCENT` | `25` | A certificate with less than this share of its life left and no renewal needs a look |
| `--alert-hours N` | `24` | Alerts of this many last hours are shown |
| `--all yes` | off | Lists every certificate |
| `--birth-name TEMPLATE` | `{serial}` | As for `serve`, so a blocked serial is known by its name |

Exit status: `0` when nothing needs a look, `2` when something does, `1`
on a file it could not read for another reason than its absence, or a bad
inventory line. A missing directory or file reads as empty. Run it where
the issuer runs.

## issuer block

```sh
issuer block --network NAME --dir DIR [--reason TEXT] [--birth-name TEMPLATE] NAME
```

Puts `NAME` on the never-renewed list: a device's name or serial, a
server's name or full name. See [Operations](operations.md#blocking).
