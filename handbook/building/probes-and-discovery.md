# NAT probes and local discovery

Two small protocols beside MoQT, both optional for a device.

## NAT probes

A NAT forgets a mapping that carries nothing for a while, and then the
device can no longer be reached until it sends again. How long is the NAT's
own and nobody says. A probe measures it: the device asks the relay to send
it a pong after a delay, on a second connection that carries nothing else.
If the pong comes, the mapping lasted that long. The device then keeps alive
its real connection just often enough.

- QUIC to the relay's own port (17443), ALPN `nat-probe/1`. Where the relay
  checks certificates, the device shows its own; without one it is refused.
- Ping and pong are QUIC DATAGRAMs of two variable-length integers as QUIC
  encodes them (RFC 9000, section 16, **not** as MoQT does), and nothing
  else: a sequence number the device chooses, then the delay in
  milliseconds.
- The relay sends the pong with the ping's two numbers once the delay has
  passed, on the same connection, to the address the connection uses then.
  A pong is never sent again, so a late or lost pong cannot pass for one in
  time.
- The delay may be at most 300 s, and at most 4 pongs may be pending; a
  relay holds at most `--probes` (10,000) probe connections a core. Anything
  else on the connection closes it with application error 2 (broken); a
  relay that takes no more probes, or a device without a certificate where
  one is needed, gets error 1 (refused).
- A probe is never a device at the relay: no session, no location, no
  tracks. The relay counts `probes`, `pongs` and `probes_refused`.

A device should probe on a connection of its own: a keep-alive on the probe
connection would refresh the mapping it is measuring. Its idle time must be
above the longest delay it asks.

Reference: `moqt_quic::probe`.

## Local discovery

A relay at a site answers devices on its own network that look for a relay
nearby. The answer is only a hint: the device connects to the relay like to
any other, by its certificate.

- **The device asks** with one UDP datagram to a multicast group that stays
  on its network: `239.255.73.83` with TTL 1, or `ff02::8073:7273` on the
  interface, port 17373. Any of the three may be configured otherwise at the
  relay.
- **Every local relay answers** by unicast, and announces itself once when it
  starts, so a device already connected elsewhere learns of it.
- **The device takes the relay's address** from where the answer came from,
  never from what it says, and connects to `<name>.relay.<network>` at the
  port given. The relay's certificate must name that, so a false answer costs
  one failed connect.

The datagram, version 1:

```
"RSD1"        4 bytes, magic
kind          1 byte: 1 question, 2 answer, 3 announcement
nonce         8 bytes, the question's, repeated in its answer
-- answer and announcement:
port          2 bytes, the relay's QUIC port
name_len      1 byte, at most 100
name          the relay's short name
-- question: zeros to 128 bytes in all
```

A relay answers only a question of the full 128 bytes, never with more
bytes, at most 5 times a second to one sender and to at most 4,096 senders a
second. It listens on the group address, so a question sent to its own
address from elsewhere is never seen.

A relay answers discovery with `--discovery` and `--name`, on one core
([Relay options](../running/relay/relay-options.md#local-relays)).
