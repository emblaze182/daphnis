# Renewal

[Back to the certificate services manual](README.md)

Certificates are renewed over the relays, before they end, without
anyone's help. Nothing needs to reach the issuer's door for it.

## How it works

1. A device or server makes a new key, subscribes to the track `cert` of
   its own namespace, where the answer will come, and publishes its
   request on `cert-request`:
   - a device in its own name, when its software decides;
   - a server on `.relay/<role>/<name>`, once a third of its
     certificate's life has passed.

   The request carries its current certificate and the time, and is
   signed with its current key. It proves the key itself, not by the
   namespace it came in.
2. The request goes up to the core relay.
3. The issuer, connected to every core relay, watches for requests and
   answers each once, also when it hears it through several relays. It
   gives a certificate for the new key only when the
   current certificate is its own and still valid, names the same device
   or server as the request and is not blocked, the signature holds, the
   time is within 10 minutes of its own clock, and the key is new; at most
   once a minute through one relay, and not through a second relay within
   ten minutes, which raises a clone alert. Otherwise it answers with the
   reason.
4. The device or server writes it and takes it at once. A server first
   checks that the answer is from the issuer, names it as its current
   certificate does and fits its new key; a wrong answer leaves its files
   as they were. Its running connections are moved over without a gap,
   and no call is cut.

## Setting the issuer to watch

`issuer serve` takes:

- `--relay NAME=ADDRESS`, once for every core relay of the region. A
  device's requests go up to its own core relay only, so the issuer must
  watch every one.
- `--watch PREFIX`, once for each part of the name tree to watch: the
  devices' prefixes, such as `xx`, and `.relay` for servers.

```sh
issuer serve ... \
  --relay c1=10.0.0.10:17443 --relay c2=10.0.1.10:17443 \
  --watch xx --watch .relay
```

The issuer connects to each core relay as `NAME.core-relay.NETWORK`,
showing a certificate it gives itself, `door.enroll.NETWORK`. It
connects again a second after a session ends, and ever more rarely, up to
once a minute, where the relay ends each one at once. A relay with several
cores tells the issuer at each connection how many it has, and the issuer
watches each core.

## What a renewal gives

- **A device:** a new certificate for its name, valid `--days` (30).
- **A server with an inventory line:** what the line says now, valid
  `--relay-days` (30) for a local relay, and `--server-days` (7) for
  every other server.
- **A server with no line:** what its last certificate said.
- **A name you blocked:** nothing. Its certificate ends by itself.

## The servers' side

| Program | Option |
|---|---|
| `moqt-relay` | `--renew SECONDS`, with `--device-issuer`, `--cert` and `--key`. A relay below renews through the relay above its active link goes to at each try, a core relay through itself |
| `location-server` | `--renew SECONDS --renew-at ADDRESS --renew-name NAME`, through a core relay |
| `director` | `--renew SECONDS --renew-at ADDRESS --renew-name NAME`, through a core relay |

`SECONDS` is how soon a failed try is retried. All three write the new
certificate into their `--cert` and `--key` files.

They write both beside these first, as `FILE.new`, and then put them in
their place. A server stopped in between, or whose disk is full, starts
again with the pair it had or the new one. So the server must be allowed
to write in the files' folder (where a file is a link, in the folder it
leads to), and in a container the folder is mounted, not the single files.

The new files keep the group and the mode of those they replace, and belong
to the user the server runs as. If that user is not in the group, the group
cannot be kept: it may not read the new files unless everyone may, and the
server says so on stderr. A server's first key is readable by its owner
alone.

## The deployment automation

The provisioner's certificate is renewed at the door, not over the
relays. Run this daily:

```sh
issuer renew --network relay-net --at 10.0.0.20:17443 \
  --door door.enroll.relay-net --trust issuer.der \
  --cert certs/deploy.der --key certs/deploy.key.der
```

Once a third of its life has passed, or at once with `--force yes`, it
makes a new key, asks with its current certificate, and writes the new
key to `--key`, then the certificate to `--cert`, as a server does.
Before then it prints when it is due.
