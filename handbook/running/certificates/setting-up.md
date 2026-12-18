# Setting up the certificate services

[Back to the certificate services manual](README.md)

The examples use the network name `relay-net`, the factory station's
directory `factory/` and the issuer's directory `issuer/`.

## 1. The factory CA and birth certificates

On the factory station, which stays offline:

```sh
issuer birth --network relay-net --factory-dir factory 100234 100235
```

- The first run makes the factory CA in `factory/`: `factory.der` and
  `factory.key.pem`. Keep this directory offline.
- For each serial it writes `<serial>.der` and `<serial>.key.der`, the
  device's birth certificate and key, valid 20 years.
- A serial that has one already is refused, since two boards with one
  serial would take each other's place. `--force` makes it again, for
  the same board on purpose.
- `SERIAL/UNIQUE-ID` also puts a unique ID into the certificate's
  serialNumber.

Copy only `factory/factory.der` to the issuer's machine.

## 2. Start the issuer

```sh
issuer serve --network relay-net --dir issuer --factory factory.der \
  --name door --host door.example.net \
  --birth-name 'xx/acme/{serial}' \
  --relay c1=10.0.0.10:17443 --watch xx --watch .relay
```

- The first start makes the working issuer in `issuer/`: `issuer.der`
  and `issuer.key.pem`. **`issuer.der` is what every device and server
  trusts.** Hand it to them.
- The door listens on `[::]:17443` (QUIC, UDP). Its certificate names
  `door.enroll.relay-net` and every `--host`.
- A device that shows its birth certificate gets a certificate for
  `--birth-name`, with `{serial}` replaced by its serial, valid
  `--days` (30). The default name is the serial alone.
- `--relay` and `--watch` serve renewals over the relays. See
  [Renewal](renewal.md).

## 3. First certificates for servers

Two ways:

- **By hand**, with `issuer server`, for the first servers or a test
  network:

  ```sh
  issuer server --network relay-net --dir issuer --out certs \
    --role core-relay --name c1 --host c1.example.net

  issuer server --network relay-net --dir issuer --out certs \
    --role relay --name l1 --serves 'xx/acme/site1/**' --hears 'fw/**'
  ```

  It writes `certs/c1.der` and `certs/c1.key.der`, and records the
  certificate in `issuer/servers/core-relay/`, which renewals copy.
  The certificate always carries the server's full name, such as
  `c1.core-relay.relay-net`, which the network's own ends connect to it by;
  `--host` adds a DNS name for anyone who uses another.

- **By enrollment code**, for the deployment automation: the server
  makes its own key, and its certificate comes from its inventory line.
  See [Enrollment with codes](enrollment.md). The key never leaves the
  server.

## 4. The deployment automation's certificate

```sh
issuer provisioner --network relay-net --dir issuer --name deploy --out certs
```

It writes the automation's certificate, `deploy.provisioner.relay-net`,
valid `--server-days` (7), into `certs/`. With it, the automation asks
the door for enrollment codes. It renews it with `issuer renew`, daily.
