# Certificates on the wire

How a device or server gets its first certificate (the door) and every one
after it (renewal over MoQT). Running the issuer is in
[Certificates](../running/certificates/README.md); why it works this way is in
[Security](../overview/security.md).

All certificates and keys are ECDSA P-256. A certificate request is PKCS#10 in
DER, for a key the requester has just made; its subject's common name is the
name asked for.

## The door

The issuer's door listens on UDP 17443 with ALPN `<network>-enroll-1`
(`relay-net-enroll-1`), TLS 1.3, no 0-RTT, an idle time of 10 s. Its
certificate names it `NAME.enroll.NETWORK` and every `--host` it was given, both
as DNS names; check it by the first.

The client opens one bidirectional stream, writes its request, at most 4,096
bytes, and finishes the stream. The door answers with one byte and the rest
of the stream:

- `0x00`, then the certificate in DER (or a code, for a provisioner);
- `0x01`, then the reason, in UTF-8.

What the client writes depends on what it shows in the TLS handshake:

| The client shows | It writes | It gets |
|---|---|---|
| its birth certificate, from the factory CA | the request alone | a device certificate for the name the door makes from the serial, valid `--days` (30) |
| nothing | `enroll CODE`, a line feed, then the request | a server certificate as the issuer's inventory line says, for the role and name the code was given for |
| a provisioner's certificate | `code ROLE NAME` | an enrollment code, as text |
| a provisioner's certificate | `renew`, a line feed, then the request | the provisioner's next certificate |

Anyone else gets `not for this door: with a valid certificate, renew over
MoQT`. A provisioner whose name is blocked gets neither code nor certificate.
A certificate that has ended counts as none, also on a connection resumed with
a ticket. A device's name must come from its serial by the door's
`--birth-name` template, and the serial must not be blocked. A serial that
enrolls from a second IP address within ten minutes is refused, with a clone
alert; a device whose address changed has to wait that long.

**Codes** read `role:name:expires:nonce:mac`: the role and name the code is
for, when it expires (Unix seconds, 15 minutes after it was made), 16
hexadecimal digits of random nonce, and an HMAC-SHA256 under a key only the
issuer has. A code works once. The issuer keeps used codes in memory only, so
after its restart one works again until it expires.

**Limits.** The door refuses connections beyond `--door-per-address` (30) a
minute from one address and `--door-per-second` (100) in all, before the
handshake.

Reference: `moqt_location::enroll::ask` (birth certificate) and
`moqt_location::enroll::with_code`.

## Renewal over MoQT

A device renews over the connection it has, through its relay. A server opens
a connection of its own to a core relay, or to the relay above it, for the
renewal alone; it sends the connect count (`0x3F02`) and no name, or the relay
closes it ("no connect count"). The namespace:

- a device: its own name, such as `xx/acme/site1/d7`;
- a server: `.relay/<role>/<name>`, such as `.relay/core-relay/c1`.

The requester:

1. subscribes to the track `cert` in that namespace, waiting (rendezvous
   timeout 10 s);
2. publishes the track `cert-request` in that namespace and sends one object
   (group 0, subgroup 0, object 0): the envelope below;
3. reads one object on `cert`: `0x00` and the new certificate in DER, or
   `0x01` and the reason;
4. checks that the new certificate names the same identity, comes from the
   issuer and is for the new key; writes the key, then the certificate; and
   connects again with them.

The envelope:

```
0x01                 version
time      u64        the requester's clock, Unix seconds
len       u16        then the current certificate, DER
len       u16        then the request for the new key, DER
len       u16        then the signature, DER
```

Integers are big-endian; nothing follows the signature. The signature is
ECDSA P-256 with SHA-256, by the **current** key, over the label
`<network>-renewal-1` (`relay-net-renewal-1`, not sent) followed by every
byte from the version to the end of the request.

**The issuer checks** that the current certificate is its own and valid now;
that its name and the request's name are the namespace's; that the clock is
within 10 minutes of its own; that the signature holds; and that the key is
new. The name must not be blocked; it gets at most one renewal a minute
through the same relay; and a renewal through another relay within ten minutes
is refused, with a clone alert. Besides:

- **for a device**, that its name comes from a serial by the `--birth-name`
  template. The new certificate names the device and nothing else, valid
  `--days`.
- **for a server**, that the issuer has a record of it (it was given a
  certificate before), and that every line of the inventory can be understood.
  The new certificate says what the inventory line says now, or what the last
  one said if the line is gone; it is valid `--server-days`, or `--relay-days`
  for a relay that carries no relays below.

**When.** A server renews once a third of its certificate's life has passed.
A device decides for itself; the issuer's status report expects two thirds.

Reference: `moqt_location::renewal::renew_once`, `keep_renewed`, and
`moqt_location::envelope`.
