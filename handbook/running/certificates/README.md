# Certificate services manual: issuer

Part 2 of the [handbook](../../README.md). Why it works this way:
[The security concept](../../overview/security.md).

`issuer` gives every device and every server of a relay network its
certificate, renews it before it ends, and stops renewing what you
block. It is one program with several commands.

- [The parts](#the-parts) (this page)
- [Setting up](setting-up.md): the factory CA, the issuer, first
  certificates for servers
- [Enrollment with codes](enrollment.md): the inventory and new servers
- [Renewal](renewal.md): over the relays, before certificates end
- [Commands](commands.md): every command and option
- [Operations](operations.md): `status`, `block`, the issuer's
  directory, problems

## The parts

```
factory station (offline)            issuer (online)
  factory CA ── birth certificates     working issuer ── every certificate in use
                for each device           │
                                          ├─ the door: first certificates,
                                          │  for a birth certificate or a code
                                          └─ renewals, watching the core relays
```

- **The factory CA** signs a birth certificate for each device when it
  is made, valid 20 years. Its key stays offline, on the factory station.
  The issuer only needs its certificate.
- **The working issuer** signs every certificate in use: devices',
  relays', location servers', call servers', directors'. Everything in the
  network trusts it. Its key lives in the issuer's directory.
- **The door** (`issuer serve`) is where a device or server without a
  valid certificate gets its first one:
  - a device shows its birth certificate;
  - a new server shows an enrollment code, single use, from the
    deployment automation.
- **Renewal** happens over the relays: a device or server asks before
  its certificate ends, and the issuer, which watches the core relays,
  answers with a new certificate for its new key.
- **The inventory** (`inventory.txt`) says what each server's
  certificate says: its names and what a relay may serve. A changed line
  reaches a running server at its next renewal.

## Lifetimes

| Certificate | Valid | Option |
|---|---|---|
| Birth certificate (device) | 20 years | fixed |
| Device | 30 days | `--days` |
| Local relay | 30 days | `--relay-days` |
| Every other server: core relay, relay that carries relays below, location server, call server, director | 7 days | `--server-days` |
| Provisioner (the deployment automation) | 7 days | `--server-days` |
| The door's own | 30 days, made anew while it runs | fixed |
| Working issuer | 20 years | fixed |
| Factory CA | 30 years | fixed |

Short lifetimes are the way servers are taken out: a server you block
is renewed no more, and its certificate ends by itself.

## Server names and roles

A server's certificate names it `NAME.ROLE.NETWORK`. The roles are:

| Role | For |
|---|---|
| `core-relay` | A core relay |
| `relay` | A relay below |
| `location-server` | A location server |
| `call-server` | A call server, or another server that reaches devices |
| `director` | A director |
| `provisioner` | The deployment automation, which asks for codes |
| `enroll` | The issuer's door itself |
