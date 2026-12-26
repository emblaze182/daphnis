# Certificate services operations

[Back to the certificate services manual](README.md)

## The issuer's directory

| File | What it is |
|---|---|
| `issuer.der` | The working issuer's certificate. Every device and server trusts it |
| `issuer.key.pem` | Its key. The most valuable file. Back it up and keep it private |
| `inventory.txt` | What each server's certificate says. See [Enrollment](enrollment.md#the-inventory) |
| `servers/<role>/` | The last certificate given to each server, which renewals copy |
| `blocked.txt` | Names and serials given no certificate any more, at the door or by renewal, and no enrollment code. The commands run by hand (`issuer server`, `issuer provisioner`) do not check it |
| `enrolled.log` | Every certificate given to a device, server or provisioner, one line each with how: at the door (`birth`, `code enrollment`, `provisioner renewal`), by renewal over the relays (`renewal`, `server renewal`), and by the `server` (`first`) and `provisioner` commands |
| `alerts.log` | Alerts, read by `status` |
| `codes.key` | The key that signs enrollment codes |

There is no database: everything that must survive a restart is in these
files. Used codes and the latest renewals, for the clone alert, are kept in
memory only.

## Its output

The service notes every certificate it gives and every refusal on
stderr; connections refused at the door's limits are noted at most once a
minute. Once a minute, when they have changed, it prints the door's
handshakes since the start by the key exchange they chose, on stdout:
`handshakes_hybrid=N handshakes_p256=N`. Our own servers come with the
hybrid, a device with what it offers. A device comes to the door only
to enroll first and when its certificate has run out, so these counts do
not show when every device has moved; the relays' do. With
`--key-exchange hybrid` a device that offers P-256 alone, such as one
long kept in its box, cannot enroll. If that output goes away, as when
the program reading its log ends, it goes on without it. The commands
below fail instead when they cannot write their output.

## Checking with status

```sh
issuer status --network relay-net --dir issuer
```

It prints how many devices and servers have a certificate from the issuer,
and what needs a look:

- a certificate with less than `--left` percent (25) of its life left
  and no renewal;
- one that ended and is not blocked;
- an alert of the last `--alert-hours` (24): a name renewing from two places, a
  code used again, the door's limit reached, an inventory or block list that
  could not be read, the door's own certificate that could not be made anew;
- lines of `enrolled.log` it cannot read.

It also lists servers in the inventory with no certificate yet; they do
not count as needing a look.

Run it from monitoring: exit status `2` means something needs a look, `1` that
`status` could not read a file itself and says which. A directory or file that
is not there reads as empty, so a wrong `--dir` gives `0 certificates` and exit
status `0`: check that the count is not zero.

## Blocking

```sh
issuer block --network relay-net --dir issuer --reason "lost" xx/acme/site1/d7
```

- The name, or serial, goes on `blocked.txt` with the reason and the
  date.
- Its certificate is renewed no more, and ends by itself. `block` prints
  when.
- Running sessions go on until then. With short server lifetimes that is
  at most 7 days for most servers.
- Blocking twice changes nothing.
- A server is blocked by its short name in every role: `block c1` stops
  the renewal of `c1.core-relay` and of `c1.location-server` alike.
- A blocked provisioner gets no enrollment codes from that moment on. A code
  it got before works until it expires, 15 minutes at most. A server that
  enrolled with one has a certificate of its own: block it by its own name.
- To lift a block, delete its line from `blocked.txt`.
- A `blocked.txt` the issuer cannot read stops every certificate and code it
  would give at the door or by renewal, as who is blocked is then not known,
  and raises an alert, again every hour while requests come. Nothing is cut:
  certificates in use go on until they end, and requests succeed again once it
  can be read. A missing file blocks nobody.

This is also how a server is taken out of service: block it, and its
certificate runs out.

## Common problems

| What you see | Likely cause |
|---|---|
| A new server does not get a certificate with its code | The code is used, or older than 15 minutes, or its role and name are not the server's inventory line |
| `... is not in the inventory` | Add the server's line before asking for its code |
| Devices are not renewed | The issuer does not watch the core relay they are on (`--relay`), or not their prefix (`--watch`) |
| `the block list cannot be read` | The issuer may not open `blocked.txt`, or it is not plain text (UTF-8). No one gets a certificate or a code until it can be read |
| A server's change in the inventory does not show | It takes effect at the server's next renewal, after a third of its certificate's life |
| `status` shows a name renewing from two places | Two machines use one name, or a key was copied. Block it if in doubt |
| The door's limit alert | More connections than `--door-per-second`, such as after a large outage, or a flood. The rest are refused before the handshake |
