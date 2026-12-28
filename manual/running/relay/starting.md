# Starting relays

[Back to the relay manual](README.md)

Every relay and location server needs `--network`, the network's name,
the same for every program of one network. The examples use
`relay-net`. Certificates and keys are files in DER form; keys are
PKCS#8.

## One relay, to try it out

```sh
moqt-relay --network relay-net --self-signed relay.der
```

- It listens on `[::]:17443` (QUIC, UDP).
- `--self-signed FILE` makes a certificate for `localhost` at start and
  writes it to `FILE`, for clients to trust.
- No certificates are checked: any client may connect.

It prints `moqt-relay listening on [::]:17443` and runs until stopped.

## A core relay with a location server

Start the location server:

```sh
location-server --network relay-net \
  --cert ls1.der --key ls1.key.der --issuer issuer.der
```

- Relays push their devices to it on `[::]:4460`.
- Lookups are asked on `[::]:4461`.
- With `--issuer`, it takes pushes only from core relays, each under its
  own name, and lookups only from call servers and core relays.
- A second one gets `--fill-from` with the address of the first, and the
  first that of the second: one that starts is then filled from the other
  ([A server that starts](location-server-options.md#a-server-that-starts)).
- With several regions, each location server gets the others' with
  `--other-region` ([Other
  regions](location-server-options.md#other-regions)).

Start the core relay:

```sh
moqt-relay --network relay-net --name c1 \
  --cert c1.der --key c1.key.der --device-issuer issuer.der \
  --location-server 10.0.0.5:4460 --location-trust issuer.der \
  --location-server-name ls1.location-server.relay-net \
  --lookup 10.0.0.5:4461 --lookup-trust issuer.der \
  --lookup-name ls1.location-server.relay-net \
  --announce 203.0.113.10:17443 --announce [2001:db8::a]:17443
```

- `--name c1` with `--device-issuer`: its certificate must name it
  `c1.core-relay.relay-net`.
- `--location-server` is where it pushes its devices. Give several,
  separated by commas, to push to each; they must all show the one name
  given ([Location servers](relay-options.md#location-servers-core-relay)).
- `--announce` is where relays of other regions reach it. Those of its own
  region do so where it listens, at the address its location server sees; give
  `--internal` if that is not the right one ([Where a core relay is
  reached](relay-options.md#where-a-core-relay-is-reached)).
- `--lookup` lets it find a device elsewhere: a subscription nobody here
  serves is looked up, and a device found at core relay `c2` is reached
  over a link to `c2`, at the address the location server gives. No core
  relay needs a list of the others. A track a server
  publishes into a device's namespace goes there too, follows the
  device when it moves to another core relay, and goes there again
  when the link to that relay was lost and is back.

## A relay below

```sh
moqt-relay --network relay-net --name l1 \
  --cert l1.der --key l1.key.der --device-issuer issuer.der \
  --upstream 10.0.0.10:17443 --upstream-trust issuer.der \
  --upstream-name c1.core-relay.relay-net
```

- Its certificate must name it `l1.relay.relay-net`. What it may serve
  is written in its certificate (see [Files](files.md#what-a-relay-below-may-serve)).
- Subscriptions no local device can serve go up. Its devices are
  reported to the location servers through the core relay above.
- It takes no `--location-server`.

### Two links up

```sh
  --upstream 10.0.0.10:17443 --upstream 10.0.2.10:17443@192.0.2.7
```

Each `--upstream` is one link. `@LOCAL` sends it from that local
address, as for a second provider. Where certificates are checked, all
links given this way go to the one relay `--upstream-name` names; for
links to different relays above, take them from the directors
(`--upstream directors`). The first link up carries everything; the
others stand by. See [Relay options](relay-options.md#links-up).

## Several cores

```sh
moqt-relay ... --cores 4
```

One relay per core, all on the one `--listen` address and port (Linux
only). Each core runs on its own thread, pinned to one CPU. When the
process may use more CPUs than the cores asked for, the first CPU is
left for the kernel's network work.

- Each packet reaches its core by its connection ID. The kernel's UDP
  GRO is off on these sockets, as it would join packets one sender
  meant for several cores and give them all to one; a relay on one core
  keeps it.
- A device reaches the devices on its own core directly. Others are
  reached over a link to their core, as to a peer, on a relay that looks
  devices up (`--lookup` and `--name`, with its devices pushed to the
  location servers). Without that, a device reaches only those on its own
  core.
- Each core pushes its own devices to the location servers.
- Not yet with more than one core: `--upstream` and `--discovery`. A
  relay below runs on one core.

## A new relay that enrolls itself

A new relay gets its first certificate with a single-use code from the
deployment automation:

```sh
moqt-relay --network relay-net --name c3 \
  --cert c3.der --key c3.key.der --device-issuer issuer.der \
  --enroll-code code.txt --enroll-at 10.0.0.20:17443 \
  --enroll-name door.enroll.relay-net --renew 300
```

- While `--cert` does not exist yet, it makes its own key, sends the code
  to the issuer's door, and writes the certificate its inventory line
  says. With the file there, the code is not used.
- It is a core relay without `--upstream`, and a relay below with it.
- `--renew 300` then renews it before it ends. See
  [Operations](operations.md#certificate-renewal).

How to get a code is in the
[certificate services manual](../certificates/enrollment.md).
