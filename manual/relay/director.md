# The director

[Back to the relay manual](README.md)

A device or relay asks the director where to connect. A new device,
which has only its birth certificate, also learns where to enroll. One
answer carries all of it, on the same port as the relays, UDP 17443.

Core relays and concentrators report themselves to every director (see
[Reporting to the directors](relay-options.md#reporting-to-the-directors)).
The director gives a relay by the name in its certificate, at the
addresses it announced, and chooses by region order. Round-trip times
and load are planned, not built.

## Starting

```
director --network relay-net \
  --cert director.der --key director.key \
  --issuer issuer.der --factory factory.der \
  --plan plan.txt
```

| Option | Default | What it does |
|---|---|---|
| `-f FILE` | | Its options from a TOML file, as for the relay ([A configuration file](relay-options.md#a-configuration-file)) |
| `--network NAME` | required | The network's name, the same for every program |
| `--listen ADDRESS` | `[::]:17443` | Where askers connect (QUIC, UDP) |
| `--cert FILE` | required | The director's certificate, DER, named `<name>.director.<network>` |
| `--key FILE` | required | Its private key, PKCS#8 DER |
| `--issuer FILE` | required | The working issuer's certificate: askers that are enrolled |
| `--factory FILE` | required | The factory CA's certificate: askers with a birth certificate |
| `--plan FILE` | required | The region order, the enrollment service and the directors |
| `--reload SECONDS` | `10` | How often the plan file is read again when it has changed |
| `--per-address N` | `60` | New connections a minute from one address; more are refused before the handshake |
| `--per-second N` | `1000` | New connections a second in all; more are refused before the handshake |
| `--silent-after SECONDS` | `15` | A relay core that has reported nothing for this long is given to no asker |
| `--renew SECONDS` | off | Renews its certificate over MoQT once a third of its life has passed, retrying within SECONDS |
| `--renew-at ADDRESS` | | The core relay it renews through |
| `--renew-name NAME` | | The name in that core relay's certificate |
| `--enroll-code FILE` | off | Enrolls once with a code from the provisioner when the `--cert` file is not there yet |
| `--enroll-at ADDRESS` | | The enrollment service |
| `--enroll-name NAME` | | The name in the enrollment service's certificate |
| `--name NAME` | | The director's own name, as in `d1.director.relay-net` |

Its certificate is renewed like every server's (see
[Certificate renewal](../certificates/renewal.md)): a `--cert` file
written anew is taken while it runs (write the key first), and with
`--renew` it renews itself on `.relay/director/<name>` through a core
relay where the issuer service watches `.relay`. Each asker's
connection lasts one answer, so none outlives a certificate.

It prints `director listening on ADDRESS`, one line about the plan, and
`plan: N regions` whenever a changed plan is taken. A plan with a mistake
is not taken: it prints `plan not changed: line N: ...` and keeps the
one it has. If its output goes away, as when the program reading its log
ends, the director goes on without it.

Give the director a time service, such as chrony or systemd-timesyncd:
it puts its clock in every answer only while the kernel says the clock
is synchronised. New devices set their clock from it.

## The relays

Each core of a core relay or concentrator connects to the director over
MoQT, on the director's own port, and reports its state every few
seconds: its region, the addresses askers are to use, its sessions and
whether it drains. Nothing about relays is configured at the director,
and directors do not talk to each other: each gets every relay's report.

- Only a server with a certificate from the working issuer whose role is
  `core-relay` or `relay` may report. Its name is taken from that
  certificate, never from the report.
- A relay is forgotten when its session ends, or when it has reported
  nothing for `--silent-after` seconds.
- A relay that drains is given to no asker.
- For a relay with several cores, the core with the fewest sessions is
  named in the answer.
- A relay of a region the plan does not name is not given.

A director that knows no relay answers no asker: it closes the
connection with code 2, `no relay known yet`, and the asker tries the
next director. A director that has just started fills up within seconds,
as the relays connect to it again.

## The plan file

```
# How long an asker keeps an answer, in seconds.
valid-for 3600
# Regions in the order they are tried; the first is this director's.
regions eu-central eu-west us-east
# The enrollment service, for devices with a birth certificate.
enroll e1.enroll.relay-net 198.51.100.50:17443
# Every director, so askers keep a current list.
director d1.director.relay-net 203.0.113.2:17443 [2001:db8::2]:17443
director d2.director.relay-net 192.0.2.2:17443
```

- Each name is the name in that server's certificate.
- Each place has an IPv4 address, an IPv6 address, or both, always with
  the port.
- The relays are not in it: they report themselves. A plan with a
  `relay` line is not taken.

## What it answers

- `first`, `second`, `third`: relays of the first region, a different
  one first for each asker in turn. If that region has fewer than
  three, relays of the next regions fill in.
- `failover`: the first relay of each further region, up to two.
- `enroll`: only for an asker with a birth certificate.
- `directors`: every director in the plan.
- `time`: the director's clock in milliseconds, when it is
  synchronised.

An asker without a certificate is closed without an answer. A refused
asker tries the next director on its list. A refusal is printed once a
minute per address (`director: ADDRESS is at its limit of N a minute`),
and the total once a minute (`director: at its limit of N connections a
second`).
