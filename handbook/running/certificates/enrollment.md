# Enrollment with codes

[Back to the certificate services manual](README.md)

A new server gets its first certificate with a single-use code, so no
one copies keys around. The server makes its own key, and its
certificate says what its line in the inventory says.

## The inventory

`inventory.txt` in the issuer's directory has one line per server:
`ROLE NAME`, then any of these pairs, as many as needed:

| Pair | Means |
|---|---|
| `host NAME` | One more DNS name in its certificate. Its full name, such as `c1.core-relay.relay-net`, is always there |
| `serves PATTERN` | For a relay below: names it may publish, announce, subscribe to and report |
| `hears PATTERN` | For a relay below: names it may only subscribe to and fetch |
| `relays PATTERN` | For a relay below: relays below it that it may carry |

```text
# role           name  what its certificate says
core-relay       c1    host c1.example.net
location-server  ls1   host ls1.example.net
relay            l1    serves xx/acme/site1/** hears fw/**
relay            l2    serves xx/acme/site2/** relays l3
relay            l3    serves xx/acme/site2/b/**
```

`#` starts a comment. A line that cannot be read is an error that names
its line number.

The inventory is read when it is needed, so a change needs no restart:

- **A new server** must have a line before a code is asked for it.
- **A running server** with a line is renewed with what the line says
  at the time of renewal. A changed line reaches it at its next renewal.
- **A server with no line** is renewed with what its last certificate
  said.
- **An inventory with a line that cannot be understood** gives servers no
  renewal and raises an alert. They keep their certificates until then.
- **A missing inventory file, or one the issuer may not open,** counts as
  empty, without an alert: servers are then renewed with what their last
  certificate said. Check the file's permissions after changing it.

## Getting a code

The deployment automation asks the door, with its provisioner
certificate:

```sh
issuer code --network relay-net --at 10.0.0.20:17443 \
  --door door.enroll.relay-net --trust issuer.der \
  --cert certs/deploy.der --key certs/deploy.key.der \
  --role relay --name l1
```

It prints the code:

- single use;
- valid 15 minutes;
- for that one role and name, which must be in the inventory.

**The code is a secret.** Pass it to the new server as one, for example
as a file only it can read.

## The new server enrolls

The new server is started with the code, while its `--cert` file does
not exist yet:

| Program | Options |
|---|---|
| `moqt-relay` | `--enroll-code FILE --enroll-at ADDRESS --enroll-name NAME`, with `--cert`, `--key`, `--device-issuer` and `--name` |
| `location-server` | `--enroll-code FILE --enroll-at ADDRESS --enroll-name NAME --name NAME`, with `--cert`, `--key` and `--issuer` |
| `director` | `--enroll-code FILE --enroll-at ADDRESS --enroll-name NAME --name NAME`, with `--cert`, `--key` and `--issuer` |

It makes its key, shows the code at the door, writes the certificate and
key to `--cert` and `--key`, and starts. Once the file exists, the code
is not used again, so the same start command works on every restart.

A used code works no more. The issuer keeps the used codes in memory
only, so after a restart of the issuer a used code would work again
until it expires: 15 minutes at most.
