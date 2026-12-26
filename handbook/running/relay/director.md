# The director

[Back to the relay manual](README.md)

A device or relay asks the director where to connect. A new device,
which has only its birth certificate, also learns where to enroll. One
answer carries all of it, on the same port as the relays, UDP 17443.

Core relays and concentrators report themselves to every director (see
[Reporting to the directors](relay-options.md#reporting-to-the-directors)).
The director gives a relay by the name in its certificate, at the
addresses it announced. It chooses by how far each relay is from the
asker's network, as the relays report it, and by load (see [What it
answers](#what-it-answers)). Directors find one another through the
relays: a new one joins an active one, and no list of directors is kept
anywhere.

Local and mobile relays ask it for their links up as a device asks, and
report nothing (see [Links from the
directors](relay-options.md#links-from-the-directors)). A relay that
drains asks it where to send its devices (see [A relay that
drains](#a-relay-that-drains)).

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
| `--join ADDRESS` | | An active director's address, for a new director; repeat for more: see [Adding a director](#adding-a-director) |
| `--reload SECONDS` | `10` | How often the plan file and the `--cert` file are checked for a change |
| `--per-address N` | `60` | New connections a minute from one address; more are refused before the handshake |
| `--per-second N` | `1000` | New connections a second in all; more are refused before the handshake |
| `--key-exchange NAME` | `hybrid-or-p256` | The key exchanges it takes, as the relay does ([Key exchange](relay-options.md#key-exchange)): `hybrid-or-p256`, `hybrid` or `p256` |
| `--silent-after SECONDS` | `15` | A relay core that has reported nothing for this long is given to no asker |
| `--out-above PERCENT` | `90` | A relay whose least-loaded core is above this load is given to no asker |
| `--penalty-from PERCENT` | `70` | Load above this adds to a relay's score |
| `--penalty-max MS` | `200` | What a full core adds to a relay's score, rising evenly from `--penalty-from` |
| `--near MS` | `5` | Relays this close to the best score are given in turn |
| `--renew SECONDS` | off | Renews its certificate over MoQT once a third of its life has passed, retrying within SECONDS |
| `--renew-at ADDRESS` | | The core relay it renews through |
| `--renew-name NAME` | | The name in that core relay's certificate |
| `--enroll-code FILE` | off | Enrolls once with a code from the provisioner when the `--cert` file is not there yet |
| `--enroll-at ADDRESS` | | The enrollment service |
| `--enroll-name NAME` | | The name in the enrollment service's certificate |
| `--name NAME` | | The director's own name, as in `d1.director.relay-net` |

Its certificate is renewed like every server's (see [Certificate
renewal](../certificates/renewal.md)): a `--cert` file written anew is
taken while it runs (write the key first), and with `--renew` it renews
itself on `.relay/director/<name>` through a core relay where the issuer
service watches `.relay`. Each asker's connection lasts one answer. A
relay's reporting connection lasts until either side ends it: its
certificate is checked when it connects, and the connection is not ended
when the certificate does.

It prints `director listening on ADDRESS`, its name and announced
addresses, one line about the plan, and `plan: N regions` whenever a
changed plan is taken. Once a minute, when they have changed, it prints
its handshakes since the start by the key exchange they chose, askers',
relays' and other directors' together: `handshakes_hybrid=N
handshakes_p256=N`. A device is meant to ask a director only on its first
connect and when every relay it keeps has failed, so these counts do not
show when every device has moved; the relays' do. With `--key-exchange
hybrid` a device that offers P-256 alone, such as one long kept in its
box, gets no answer. A plan with a mistake is not taken: it prints `plan
not changed: line N: ...` and keeps the one it has. If its output goes
away, as when the program reading its log ends, the director goes on
without it.

Give the director a time service, such as chrony or systemd-timesyncd:
it puts its clock in every answer only while the kernel says the clock
is synchronised. New devices set their clock from it.

## The relays

Each core of a core relay or concentrator connects to the director over
MoQT, on the director's own port, and reports its state every few
seconds: its region, the addresses askers are to use, its sessions, its
load and whether it drains, and the round-trip times to its devices'
networks. Nothing about relays is configured at the director, and
directors share no table: each gets every relay's report. They talk only
to learn of each other (see [Adding a director](#adding-a-director)).

- Only a server with a certificate from the working issuer whose role is
  `core-relay` or `relay` may report. Its name is taken from that
  certificate, never from the report.
- A relay that reports may be given to any asker: the director does not read
  what its certificate lets it serve. So a concentrator that reports needs a
  certificate that covers every device the directors may send it (`serves **`
  covers all); the relay above refuses the names it does not cover.
- A relay is forgotten when its session ends, or when it has reported
  nothing for `--silent-after` seconds.
- A relay that drains is given to no asker.
- For a relay with several cores, the least loaded core is named in the
  answer, and of equal ones the one with the fewest sessions.
- A relay of a region the plan does not name is not given.

A director that knows no relay answers no asker: it closes the
connection with code 2, `no relay known yet`, and the asker tries the
next director. One whose relays are all above `--out-above`, or in no
region of the plan, does the same with `no relay of the plan's regions
below its limit`. A director that has just started fills up within
seconds, as the relays connect to it again.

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
after a day (`--forget-director-after` at the relay). Either way it may
start again under its name, at the same address or another: it joins as a
new one does, and the relays report to it there. A relay keeps trying a
director it was given by `--director` or the DNS name.

## The plan file

```
# How long an asker keeps an answer, in seconds.
valid-for 3600
# Regions in the order they are tried; the first is this director's.
regions eu-central eu-west us-east
# The enrollment service, for devices with a birth certificate.
enroll e1.enroll.relay-net 198.51.100.50:17443
```

- `regions` is required. `valid-for` is 3600 when not given.
- Each name is the name in that server's certificate.
- Each place has an IPv4 address, an IPv6 address, or both, always with
  the port.
- The relays are not in it: they report themselves. Nor are the
  directors: they find one another. A plan with a `relay` or `director`
  line is not taken.

## What it answers

- `first`, `second`: the relays with the best score, in any region of
  the plan. The score is the median round-trip time the relay reported
  for the asker's network, plus a penalty for load. Relays within
  `--near` of the best are given in turn, a different one first for each
  asker, so that one relay is not given to everybody.
- `third`: a relay with no time for the asker's network yet, of the same
  region as `first` if there is one. The asker's race to the three
  measures it, and the relay reports the time from then on. If every
  relay has a time, it is the next best.
- `failover`: the best relay of each region of the plan other than
  `first`'s, the first two in the plan's order.
- For a network no relay has a time for, as a new provider's, the score
  is the region's place in the plan and the load: the first region's
  relays in turn, then the next regions'.

The load of a relay is that of its least-loaded core, which the answer
names: the higher of the share of a CPU it used and its sessions against
its `--max-sessions`. Each asker counts as a session at its `first` until
that relay's next report. Up to `--penalty-from` the load adds nothing;
above, it adds up to `--penalty-max` at a full core, so a nearer relay
that is busy gives way to a farther one that is not. A relay above
`--out-above` is not given.

The rest of the answer:

- `enroll`: only for an asker with a birth certificate.
- `directors`: every director known, this one first.
- `time`: the director's clock in milliseconds, when it is
  synchronised.

### A relay that drains

A core relay or concentrator that drains asks with the request `drain`
and its own certificate. The answer has the same form; the relay sends
its devices to `first`, `second` and `third` in turn:

- only relays of the same level or higher: core relays for a core relay,
  concentrators and core relays for a concentrator; never the relay
  itself, one that drains, or one above `--out-above`;
- from the relay's own region if it has another to give, else from the
  first region of the plan that has one;
- those up to `--penalty-from` in turn, starting one further along for
  each asker, then the others by load;
- `failover`: the least loaded relay of each of the next two regions.

With no relay to give, the director closes the connection with code 2,
`no relay to drain to`, and the relay asks the next director, then falls
back on its `--drain-to`.

An asker without a certificate is closed without an answer. A refused
asker tries the next director on its list. A refusal is printed once a
minute per address (`director: ADDRESS is at its limit of N a minute`),
and the total once a minute (`director: at its limit of N connections a
second`).
