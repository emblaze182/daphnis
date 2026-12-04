# The director

[Back to the relay manual](README.md)

A device or relay asks the director where to connect. A new device,
which has only its birth certificate, also learns where to enroll. One
answer carries all of it, on the same port as the relays, UDP 17443.

Core relays and concentrators report themselves to every director (see
[Reporting to the directors](relay-options.md#reporting-to-the-directors)).
The director gives a relay by the name in its certificate, at the
addresses it announced, and chooses by region order. The relays also report their connections'
round-trip times by network, which the director keeps; choosing by them
and by load is planned, not built. Directors find one another through the
relays: a new one joins an active one, and no list of directors is kept
anywhere.

## Starting

```
director --network relay-net \
  --cert director.der --key director.key \
  --issuer issuer.der --factory factory.der \
  --plan plan.txt --announce 203.0.113.2:17443 --announce [2001:db8::2]:17443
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
| `--plan FILE` | required | The region order and the enrollment service |
| `--announce ADDRESS` | required | An address askers and relays are to reach this director at, IPv4 or IPv6, with the port. Repeat for both |
| `--join ADDRESS` | | An active director's address, for a new director: see [Adding a director](#adding-a-director) |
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

It prints `director listening on ADDRESS`, its name and announced
addresses, one line about the plan, and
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

## Adding a director

Start the new director with `--join` and the address of a director
that runs:

```
director ... --cert d2.der --key d2.key --announce 192.0.2.2:17443 \
  --join 203.0.113.2:17443
```

- The new director connects there with its own certificate, which must
  be a director's from the working issuer, and says where it is.
- The active director tells every relay that reports to it. The relays
  report to the new director too, so its table fills within seconds. No
  list of relays is copied.
- Every director tells its relays of every director it knows: itself,
  those that joined it, and those its relays report they are connected
  to. So a relay that reaches one director soon reports to all, and every
  answer gives all of them.
- A relay checks a director it is told of by its certificate, which must
  name the name it was given under.

**Stopping a director.** On SIGTERM or Ctrl-C the director tells its
relays and the director it joined that it leaves, and stops half a
second later. They drop it at once, and the other directors stop giving
it within seconds. A director that ends without a word is tried again
by the relays, with a wait that doubles up to a minute, and forgotten
after a day (`--forget-director-after` at the relay). A relay keeps
trying a director it was given by `--director` or the DNS name.

## The plan file

```
# How long an asker keeps an answer, in seconds.
valid-for 3600
# Regions in the order they are tried; the first is this director's.
regions eu-central eu-west us-east
# The enrollment service, for devices with a birth certificate.
enroll e1.enroll.relay-net 198.51.100.50:17443
```

- Each name is the name in that server's certificate.
- Each place has an IPv4 address, an IPv6 address, or both, always with
  the port.
- The relays are not in it: they report themselves. Nor are the
  directors: they find one another. A plan with a `relay` or `director`
  line is not taken.

## What it answers

- `first`, `second`, `third`: relays of the first region, a different
  one first for each asker in turn. If that region has fewer than
  three, relays of the next regions fill in.
- `failover`: the first relay of each further region, up to two.
- `enroll`: only for an asker with a birth certificate.
- `directors`: every director known, this one first.
- `time`: the director's clock in milliseconds, when it is
  synchronised.

An asker without a certificate is closed without an answer. A refused
asker tries the next director on its list. A refusal is printed once a
minute per address (`director: ADDRESS is at its limit of N a minute`),
and the total once a minute (`director: at its limit of N connections a
second`).
