# The daphnis handbook

daphnis is a network of relays that keeps devices reachable over QUIC and
MoQT: it finds every device wherever it connects, carries its calls, messages
and software updates, and gives every device and server a short-lived
certificate. This handbook says what it is for, why it is built the way it
is, how to run it, how to build on it, and how it is made.

| If you want to | Read |
|---|---|
| judge whether it is worth having | Part 1 |
| run a network | Part 2, after Part 1's [Running it](overview/operations.md) |
| write a device, an app or a server for it | Part 3 |
| read or change the code | Part 4 |

## Part 1: What it is and why

1. [What daphnis is for](overview/problem.md): the problem and the answer
2. [What it does](overview/use-cases.md): every use case, with the test and
   the measurement that show it
3. [Why it is built this way](overview/design.md): each decision, its reason,
   and what was turned down
4. [The security concept](overview/security.md): what is protected, how,
   and where the protection ends
5. [Running it](overview/operations.md): what runs where, what an operator
   does, and what devices see when something fails
6. [Capacity and cost](overview/capacity.md): what one server carries,
   measured
7. [How it is checked](overview/quality.md): tests, chaos, fuzzing, review,
   measuring
8. [Where it stands](overview/status.md): what is not built, not measured,
   and the risks

## Part 2: Running it

- [Relays, location servers and directors](running/relay/README.md)
  - [Starting](running/relay/starting.md)
  - [Relay options](running/relay/relay-options.md)
  - [Location server options](running/relay/location-server-options.md)
  - [Files](running/relay/files.md): rules and relay scopes
  - [Operations](running/relay/operations.md): output, renewal, devices that
    move, draining, problems
  - [The director](running/relay/director.md)
  - [The post-quantum key exchange](running/relay/post-quantum.md): where it
    is used, turning the old one off, and what it costs
- [Certificates](running/certificates/README.md)
  - [Setting up](running/certificates/setting-up.md)
  - [Enrollment with codes](running/certificates/enrollment.md)
  - [Renewal](running/certificates/renewal.md)
  - [Commands](running/certificates/commands.md)
  - [Operations](running/certificates/operations.md)

## Part 3: Building on it

- [Writing a device or client](building/device.md)
- [Writing a server that reaches devices](building/server.md)
- [What daphnis adds to MoQT](building/extensions.md): every extension, port
  and protocol name
- [The director on the wire](building/director-protocol.md)
- [The location service on the wire](building/location-protocol.md)
- [Certificates on the wire](building/certificate-protocols.md): the door
  and renewal
- [NAT probes and local discovery](building/probes-and-discovery.md)

## Part 4: Inside

- [How the code is built](inside/architecture.md): crates, cores, the path
  of a datagram
- [Building and testing](inside/building-and-testing.md): containers, tests,
  chaos, fuzzing, load tests
- [The load tools](inside/tools.md)
- [Every counter](inside/statistics.md)
- [Changed copies of libraries](../vendor/README.md)

## Words

| Word | Means |
|---|---|
| device | Anything that connects to a relay from outside: hardware, an app, a program, another server's client |
| server | A program on the operator's side that reaches devices, such as a call server |
| core relay | A relay at the top of the network, which tells the location servers its devices |
| relay below | A relay at a site or in an access network, linked up to a relay above |
| peer | Another core relay, linked on demand to reach its devices |
| track | A stream of objects one party publishes and others subscribe to, named by a namespace and a name |
| namespace | A name on the name tree, such as `xx/acme/site1/d7`; a device's name is its namespace |
| connect count | A device's clock when it connects; the higher is the newer session |
| make before break | The new path runs before the old one is closed |
| drain | A relay sending its devices elsewhere at a set pace before it stops |
| issuer | The service that gives and renews certificates |
| birth certificate | The long-lived certificate a device has from the factory, used once to enroll |
