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
| Location servers | two or more per region | any server; memory for 150 MB per million devices, of all regions together |
| Directors | two or more | servers with public addresses |
| Issuer | one | a host of its own, its keys protected |
| Factory CA | one | an offline station where devices are made |

Every program is one binary with its options on the command line or in a
TOML file. Collect both its outputs: figures go to standard output, and
errors to standard error, where the issuer also notes every certificate it
gives, every refusal and every alert. There is no database, no shared storage
and no configuration service: the only files are certificates and keys, the
relay's rules, scopes and reset key, the director's plan, the programs' option
files if used, and the issuer's directory with its inventory, block list and
logs.

## Watching it

- **Each relay** prints a line of counters every `--stats` seconds: sessions,
  tracks, datagrams and streams in and out and dropped, devices verified,
  refused and replaced, handshakes of each key exchange, refused or paced,
  and more ([every counter](../inside/statistics.md)). With several cores,
  one line per core.
- **The location servers** print their table's size and changes, and how many
  connect counts came from the future (which should stay at 0).
- **The directors** see every relay's sessions, load and draining state, and
  answer only with relays that report.
- **The issuer**: `issuer status` prints how many names have a certificate and
  what needs a look (not renewed with a quarter of its life left, ended, alerts
  of the last day) and exits with 2 when anything does, for a monitoring system
  to call; `--all yes` lists every one. Alerts (a clone, an inventory or
  block list that cannot be read) are also written to `alerts.log`.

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

- **Stopping a relay** (SIGTERM) drains it if it reports to directors or was
  given `--drain-to`: its devices are sent to other relays, at 300 a second a
  core, idle devices first; calls get 25 s to end, then move with their
  devices. **Any other relay stops at once and cuts its devices.** A second
  SIGTERM, or SIGINT, stops at once.
- **The supervisor must wait for the drain.** A drain of `D` devices on `C`
  cores takes about `D / (300 × C)` seconds plus the calls' 25 s: 150,000
  devices on two cores took about 260 s. A container stopped with the usual
  ten seconds' grace cuts every device that is left.
- **Upgrading** is a rolling restart, one relay at a time, each drained. A
  relay started again with the same reset key ends its old connections, so
  devices that did not move notice at their next packet, where their QUIC
  library checks stateless resets; others notice at their idle time.
- **While running**, a relay reads its rules and scopes files again, and takes a
  renewed certificate file; a relay below that a new scopes file narrows is
  disconnected and links again. Directors are added and leave with no restart;
  the director's plan is read again when it changes. Other options are read at
  start.

## When something fails

| What fails | What devices and calls see |
|---|---|
| A relay dies | Its devices notice at their idle time, then reconnect at a random moment within their window. A running call is silent until then (85 s in a test with a 75 s idle time) and goes on when the device is back, within 6 minutes; voice sent meanwhile is lost. A call whose server was connected to that relay is lost, unless the server connects again and publishes anew. |
| A whole region, without a word | Calls and devices of the other regions notice nothing. The region's devices notice at their idle time and try the relays they were told, those of other regions last: with a 75 s idle time 1,024 devices were back 105 s after the fault at the median, 113 s at most, and their calls 86 s after it at the median. The directors no longer name its relays after about 8 s. Calls to servers in that region are lost. |
| A relay core panics | On a relay of several cores that can drain: that core refuses new connections at once, its devices reconnect elsewhere, the other cores drain, and the program exits for its supervisor to start it again. Any other relay exits at once. |
| A location server | Nothing, if there is another: relays push to all, askers use the next. One that comes back is filled from another in about a second, answers "busy" until then, and the relays push to it again within a minute. |
| All location servers of a region, or the way to it | Other regions go on finding its devices where they were last known, for a day at most, and a device that connects elsewhere is found there at once. Location servers that start again are told by the other regions what those last knew. Calls that run go on. |
| A director | Nothing for devices that have an answer: it holds an hour. Others ask the next director. |
| The issuer | Nothing for days (see above). |
| The link between core relays | Calls across it pause for as long as the line is broken, and nothing moves: over simulated distances of 90 to 220 ms (`./run moqt-regions-test`) voice was back 0.1 s after the line, after breaks of 3, 10 and 20 s, and however often they came. What could not be sent meanwhile is dropped, not sent late. A call goes another way only when its device connects elsewhere. A device whose track ended meanwhile has to publish it again ([Writing a device](../building/device.md#sending-and-receiving)). |
| A site relay's uplink | It moves to its other uplink before the first one fails, make before break; from one that falls silent, within about 2 seconds, if the other is still heard. If both fall silent, it is taken for the site's own line: nothing moves unless a director answers and names relays that do, and the calls go on when the line is back. If both its relays are gone without a word, as when a region is cut off, that takes 2 to 9 seconds. |
| A device's line, for some seconds | The call stays and nothing moves. The relay asks the device at least once a second, so voice to it is back within a second of the line: 0.1 to 0.9 s after cuts of 8 s in a test. Voice from it is back once its own QUIC sends again ([Writing a device](../building/device.md#keeping-the-connection)). A device that is gone for good is asked until its idle time, if something sent to it waits for an answer: 5,000 of them at once cost 7 % of a core. |
| A device's network or NAT | The connection follows the new address. When a NAT restarted in a test, voice paused for 0.5 s at the median, 1.6 s at most. |
| Everything at once | Devices reconnect at random moments; relays refuse what they cannot finish, at little cost; 150,000 devices were back on one core 97 to 122 s after a restart, and 155 to 190 s after a kill. |

## The host

- **Linux** for a relay with several cores (one port shared by all cores
  needs the kernel's help). One core runs on macOS too; other systems are not
  tried.
- **A core left to the kernel** for the network card's work, and the card's
  interrupts kept off the relay's cores.
- **A large UDP receive buffer**: the relay asks for 8 MB and says what it
  got. On Linux the kernel's limit (`net.core.rmem_max`) must allow it, or
  the relay needs `CAP_NET_ADMIN`.
- **Each relay its own reachable address**, not behind a load balancer: a
  GOAWAY or a director names the address a device should go to.
- **Behind a NAT of the host's own** (Docker's published ports), the UDP
  connection tracking must keep a flow longer than the devices' keep-alive.
