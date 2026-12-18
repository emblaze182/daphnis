# Running it: the concept

What an operator runs, watches and does, and what devices and calls see when
something goes wrong. The commands and options are in Part 2:
[Relay network](../running/relay/README.md) and
[Certificates](../running/certificates/README.md).

## What runs where

| Part | How many | Where |
|---|---|---|
| Core relays | as many as the devices need, in each region | servers with public addresses, one relay per CPU core |
| Relays below | one or more per site or access network, as wanted | at the site; a relay below runs on one core |
| Location servers | two or more per region | any server; memory for 150 MB per million devices |
| Directors | two or more | servers with public addresses |
| Issuer | one | a host of its own, its keys protected |
| Factory CA | one | an offline station where devices are made |

Every program is one binary with its options on the command line or in a
TOML file. Collect both its outputs: figures go to standard output, and
errors to standard error, where the issuer also notes every certificate it
gives, every refusal and every alert. There is no database, no shared storage
and no configuration service: the only files are certificates and keys, the
relay's rules and scopes, the director's plan, and the issuer's directory
with its inventory, block list and logs.

## Watching it

- **Each relay** prints a line of counters every `--stats` seconds: sessions,
  tracks, datagrams and streams in and out and dropped, devices verified,
  refused and replaced, handshakes of each key exchange, refused or paced,
  and more ([every counter](../inside/statistics.md)). With several cores,
  one line per core and one summed.
- **The location servers** print their table's size and changes, and how many
  connect counts came from the future (which should stay at 0).
- **The directors** see every relay's sessions, load and draining state, and
  answer only with relays that report.
- **The issuer**: `issuer status` lists every certificate it gave and what
  needs a look (not renewed with a quarter of its life left, ended, alerts
  of the last day) and exits with 2 when anything does, for a monitoring
  system to call. Alerts (a clone, an inventory that cannot be read) are also
  written to `alerts.log`.

## Certificates while running

Renewal needs nobody. The operator's part:

- **A new server**: an inventory line, then a code from the deployment
  automation, or a certificate made by hand for the first servers.
- **A changed server** (a new address, a wider list for a site relay): change
  its inventory line; its next certificate says it.
- **A blocked device or server**: `issuer block NAME`. Its certificate ends
  within its lifetime.
- **The issuer down** stops nothing at once. A server renews after a third of
  its 7 days, so it has more than four and a half days before its
  certificate ends; a device that renews at two thirds of its 30 days has
  ten.

## Maintenance without dropping calls

- **Stopping a relay** (SIGTERM) drains it: its devices are sent to other
  relays a director names, at 300 a second a core, idle devices first; calls
  get 25 s to end, then move with their devices. A second SIGTERM, or
  SIGINT, stops at once.
- **The supervisor must wait for the drain.** A drain of `D` devices on `C`
  cores takes about `D / (300 × C)` seconds plus the calls' 25 s: 150,000
  devices on two cores took about 260 s. A container stopped with the usual
  ten seconds' grace cuts every device that is left.
- **Upgrading** is a rolling restart, one relay at a time, each drained. A
  relay started again with the same reset key ends its old connections at
  once, so devices that did not move notice at their next packet.
- **While running**, a relay reads its rules file again, and takes a renewed
  certificate file; directors are added and leave with no restart; the
  director's plan is read again when it changes. Other options are read at
  start.

## When something fails

| What fails | What devices and calls see |
|---|---|
| A relay dies | Its devices notice at their idle time, then reconnect at a random moment within their window. What servers send them is held and flows when they are back. |
| A relay core panics | That core refuses new connections at once; its devices reconnect elsewhere; the other cores drain and the program exits for its supervisor to start it again. |
| A location server | Nothing, if there is another: relays push to all, askers use the next. One that comes back is filled again from the relays' snapshots. |
| A director | Nothing for devices that have an answer: it holds an hour. Others ask the next director. |
| The issuer | Nothing for days (see above). |
| The link between core relays | Calls across it pause; each comes back within about a second of the path. |
| A site relay's uplink | It moves to its other uplink before the first one fails, or as soon as it does, make before break. |
| A device's network or NAT | The connection follows the new address; voice pauses for under two seconds. |
| Everything at once | Devices reconnect at random moments; relays refuse what they cannot finish without cost; 150,000 devices were back on one core 97 to 122 s after a restart, and 155 to 190 s after a kill. |

## The host

- **Linux** for a relay with several cores (one port shared by all cores
  needs the kernel's help); any system for one core.
- **A core left to the kernel** for the network card's work, and the card's
  interrupts kept off the relay's cores.
- **A large UDP receive buffer**: the relay asks for 8 MB and says what it
  got. On Linux the kernel's limit (`net.core.rmem_max`) must allow it, or
  the relay needs `CAP_NET_ADMIN`.
- **Each relay its own reachable address**, not behind a load balancer: a
  GOAWAY or a director names the address a device should go to.
- **Behind a NAT of the host's own** (Docker's published ports), the UDP
  connection tracking must keep a flow longer than the devices' keep-alive.
