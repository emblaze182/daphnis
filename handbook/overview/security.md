# The security concept

What daphnis protects, against whom, how, and where its protection ends. The
commands and files are in [Certificates](../running/certificates/README.md);
the protocols in [Certificate protocols](../building/certificate-protocols.md).

## What is protected

- **Who is on the network.** Only devices and servers with a valid
  certificate from the network's issuer connect, each in the one role its
  certificate names.
- **What each may do.** A device publishes and subscribes under its own name
  and where the rules allow; a server does what its role allows; a relay
  below serves only the devices its certificate lists.
- **The traffic between any two parties** that talk directly: encrypted and
  authenticated by TLS 1.3 inside QUIC.
- **The keys.** The key of every certificate got by enrollment or renewal is
  made on the machine that uses it and never leaves it. Two kinds are made
  elsewhere and carried over: a device's birth key, at the factory station,
  and the first key of a server whose certificate is made by hand.
- **The network's availability.** Limits keep a storm, or one device that
  misbehaves, from using up a relay, a director or the issuer. They do not
  stop a deliberate flood ([below](#where-the-protection-ends)).

All of this holds once certificate checks are turned on (`--device-issuer` on
relays, `--issuer` on location servers). A relay started without them, as for
a first try, admits anyone under any name.

## Identities

**Two authorities.**

```
factory CA (offline) ──signs──▶ birth certificate, one per device, 20 years
working issuer ────────signs──▶ every certificate in use: devices 30 days,
                                site relays 30 days, other servers 7 days,
                                the enrollment door 30 days
```

- The **factory CA** stays at an offline station where devices are made. It
  signs one birth certificate per device, named by the device's serial, and
  nothing else. The issuer's host holds only its certificate, never its key.
- The **working issuer** signs every certificate that is used on a
  connection. Its certificate is what every relay and server trusts. Its key
  stays on the issuer's host.

**Names and roles.** A server's certificate names it `NAME.ROLE.NETWORK`, such
as `l3.relay.relay-net`; the roles are core relay, relay, location server,
call server, director, enrollment (the issuer's door) and provisioner (the
deployment automation). What each role may do is fixed in the code, not in
configuration. Every other certificate is a device's, and its name is the
device's place in the name tree, such as `xx/acme/site1/d7`. The issuer puts
a server's full name among its certificate's DNS names, and whoever connects
to a server checks it by that name. Each network has its own issuer, and
nothing in it trusts another network's; the network's name is also part of
every server's name and of the names of the project's own protocols.

**First certificates.**
- A **device** shows its birth certificate at the issuer's door with a key it
  has just made, and gets a working certificate for the name its serial maps
  to, and no other.
- A **server** shows a single-use code at the door. The deployment
  automation asks for the code with its provisioner certificate; a code
  names one role and name, is signed by the issuer, lasts 15 minutes and
  works once. What the certificate says comes from the server's line in the
  issuer's inventory file; with no line there is no code.

**Renewal.** A device or server asks for its next certificate over the
relays, before the current one ends, with a new key. The request carries the
current certificate and is signed with the current key, so whoever relays it
(a site relay, a gateway) cannot ask for someone else's certificate. The
issuer also checks that the name is one of its own, the clock is right, the
key is new and the name is not blocked. A server's new certificate says what
its inventory line says now, or, with no line, what its last one said: taking
a line out stops nothing, blocking the name does.

## On every connection

Every connection is mutual TLS 1.3 inside QUIC, with one exception: a new
server shows the enrollment door a single-use code in place of a certificate.
A new device shows its birth certificate, to a director and to the door only.

- A **relay** checks a device's certificate against the issuer. The device's
  name comes from the certificate; a name it gives in its session setup must
  agree. A server is accepted only in the role its certificate names.
- A **device** checks the relay's certificate: its issuer, and that it names
  the relay it meant to reach. A director's answer and a GOAWAY name the
  certificate the device must find at the place they send it to; DNS never
  decides who a device talks to.
- **Servers** reach each other by their certificate names, and check role and
  name.
- An **expired certificate names nobody**, even on a connection resumed with
  a TLS ticket, which skips the full check: the expiry is checked again
  there. At a relay no idle session outlives the certificate it was opened
  with: the relay asks each to reconnect before that ends, and one in a call
  once its call is over. A running call may go on after the end, for four
  hours at most (`--longest-call`). A director checks the certificate of a
  relay that reports to it when it connects, not again while it stays.

## Who may do what

- **Rules.** A file of patterns says who may publish and subscribe where. By
  default a device may use only its own name; what no rule allows is
  refused. Rules are checked once per request, never per packet. The file is
  read again while the relay runs, and requests the new rules no longer allow
  are ended at once.
- **Relays below.** A site relay's certificate lists the devices it may
  serve, what its devices may hear from above, and the relays it may have
  below it. The relay above holds it to that list; a file there can narrow it
  further.
- **Location servers** take device locations only from core relays, each only
  under its own name, answer lookups only from call servers and core
  relays, and give their table only to another location server. Those of
  different regions believe each other: one that was broken into could
  misplace any device, in every region. It could also give a wrong address for
  a core relay; whoever goes there leaves again, as the certificate is not that
  relay's.
- **Names the network keeps.** Namespaces that start with a dot are the
  network's own. A device may only read the list of directors there, and
  each server may use only its own renewal path.
- **One session per device** at each relay server, or two while it moves. A
  device's newer connection replaces its older one; an older or equal one is
  refused. Only the certificate's name counts, so no session can end another
  device's. Across relays, the location servers follow the newer one.

## Keys

- Private keys are replaced at every renewal, by new ones made where they are
  used.
- After a renewal, the old key is replaced on disk and every TLS ticket made
  with the old certificate is forgotten.
- The keys of TLS tickets are rotated every six hours.
- With `--reset-key`, a relay's key for stateless resets is kept in a file of
  its own, so a restarted relay can end its old connections; a reset is sent
  only for a connection ID the relay gave out itself.

## Availability

- **Before the costly part of a handshake**, the key exchange and the
  certificates, a relay refuses connections beyond the handshakes it has in
  progress (1,024 a core), and a director or the issuer's door beyond a rate
  per address and in all (director: 60 a minute per address, 1,000 a second;
  door: 30 a minute per address, 100 a second). A handshake not done in 10 s is
  dropped. The location servers have no such limit: keep their ports to the
  operator's own network.
- **Per device**, a relay caps the requests and streams a session may open
  (64 each). A soft limit of sessions, if one is set (`--max-sessions`), sends
  new ones to another relay.
- **Connect counts** far ahead of the clock are refused, so a device with a
  wrong clock cannot claim its name for ever.
- **NAT probes** need a device certificate, ask at most 5 minutes ahead, and
  hold few answers.
- **Local discovery** answers only on the local network, never with more
  bytes than the question, and at most 5 times a second per sender.
- **Stateless resets**, with `--reset-key`, are limited to one a millisecond
  per core.
- **Downloads** run a few at a time, and one that takes nothing for 30 s is
  ended, so stalled devices cannot hold up everyone's updates.
- **Faults stay small.** On a relay of several cores that has somewhere to send
  its devices, a panic stops only the core it happens on, and the others drain.
  Any other relay stops as a whole, and its devices connect elsewhere.

## Post-quantum

Every server takes the hybrid key exchange (ML-KEM-768 with P-256) first, so
traffic recorded today on a connection that used it cannot be decrypted later
with a quantum computer. A client that offers P-256 alone does not have that
protection, and the devices of today are such clients. P-256 alone stays
accepted until every client offers the hybrid, which the servers' counts show;
then it is turned off by configuration. Certificates and signatures are still
P-256: they protect connections only while they are made, so a later quantum
computer cannot use them against traffic of the past. See [Post-quantum key
exchange](../running/relay/post-quantum.md).

## The software itself

- The lint run checks every dependency against the published advisories,
  the changed copies too, by the version each was made from; it allows only
  crates from crates.io under permissive licences, and refuses wildcard
  versions. The advisories are those last downloaded (`./run fetch`).
- Builds and tests run with no network and a read-only source folder;
  downloads happen in a separate step. Build images are pinned by digest.
- The readers of certificates, of MoQT messages, datagrams and streams, and
  of the director's tracks and answers are fuzzed. The smaller protocols
  (local discovery, NAT probes, location updates and lookups, renewal and
  enrollment requests) are covered by tests, not fuzzed.
- The few changed libraries are kept as copies with every change marked. A
  copy does not follow new releases by itself; the lint run fails when an
  advisory covers its version.

## Threats and answers

| Someone who | gets | because |
|---|---|---|
| copies a device's certificate but not its key | nothing | TLS proves the key |
| steals a device's key | that device's name, until the name is blocked and its last certificate ends | the thief can renew as the device can; renewals through two relays within ten minutes are refused and raise a clone alert |
| runs a site relay or gateway | the traffic of its own devices, and of those the directors send it if it reports to them ([below](#where-the-protection-ends)); no other device's name or certificate | per-hop encryption; renewals signed by the device; the relay's list of what it serves |
| answers DNS or local discovery falsely | one failed connect | the certificate decides, never the answer |
| sends a device to a relay of their own | nothing | the device checks the name it was told to find |
| floods a relay with handshakes | new devices refused while it lasts; those connected, and their calls, go on | limits before the handshake; forged addresses are not filtered ([below](#where-the-protection-ends)) |
| fakes the time to a device | nothing, but for whoever holds the key of a server's certificate that ended lately, and only before the device's first time | time comes only over authenticated connections, only from servers whose clock is synchronised |
| sends malformed messages | a closed session | strict reading; the main parsers fuzzed |
| steals the working issuer's key | every certificate until it is replaced | kept on one host; see below |

## Where the protection ends

- **Relays are trusted.** Encryption is per hop: a relay sees what passes
  through it. What must stay secret even from relays, or be proven to come
  from its sender, must be encrypted or signed by the device and the server
  themselves. Software images are, by their maker.
- **Directors believe what relays report.** They do not read what a relay's
  certificate lets it serve. Whoever holds a site relay's key can report to
  the directors as a near relay with little load, be sent devices of other
  sites, and see what they send. Going up, the relay above still takes nothing
  in those devices' names from it. The network is meant for one owner, whose
  relays are all their own.
- **Servers are trusted.** A call server's or a director's session is not held
  to a list of names at a relay. Whoever takes one over can publish and
  subscribe under other names there, and can block software updates, though
  not forge them.
- **A stolen device key can be used to renew.** Whoever holds a device's
  current key can do what the device can, renewing included, until the name is
  blocked. And a relay that drops renewal requests can let the certificates of
  the devices behind it run out.
- **Blocking is not immediate.** A blocked device keeps working until its
  certificate ends, up to 30 days (30 for a site relay, 7 for other servers).
  Shorter lifetimes shorten that, at the cost of more renewals. A blocked
  provisioner gets no new enrollment codes from that moment on; one it already
  has works for up to 15 minutes.
- **A stolen issuer key** is the worst case: every relay and server must be
  given a new issuer's certificate, and every device must enroll again with
  its birth certificate. A spare issuer, trusted in advance so the switch
  needs no new files, is planned, not built.
- **The issuer remembers in memory** the codes it has taken and the last keys
  it saw. After it restarts, a code already used works again until it
  expires (15 minutes at most), and a device's first renewal is not compared
  with its last key.
- **A deliberate flood keeps new devices out.** Handshakes begun and left
  silent each hold a place for 10 s: about 100 a second fill the 1,024 places
  of a core, from any address, forged ones too. While that lasts, new
  connections are refused. Measured on AWS, with 2,000 a second for 30 s at a
  relay that another was just sending its devices to: 30,549 of those devices
  could not get in and were cut when the other relay stopped, all were back
  about 50 s after the flood ended, and the running calls went on.
  QUIC Retry would stop forged addresses, at the price of one more round trip
  on a connect, and not every device's QUIC stack follows it. It is not used.
  The director's and the door's limits for all together can be used up in the
  same way.
- **Not built yet:** permissions for one device to reach another directly,
  and a role for operators who command relays.
- **Not yet load tested:** the issuer's door.
