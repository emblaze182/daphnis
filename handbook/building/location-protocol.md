# The location service on the wire

A location server knows which core relay has each device, and nothing else.
Core relays tell it (pushes); servers and other core relays ask it (lookups).
Both run over QUIC with TLS 1.3, on two ports of the location server. This
page is for writing a client of either. Running a location server is in
[Location server](../running/relay/location-server-options.md).

Numbers below are MoQT's variable-length integers (vi64), as in the rest of
MoQT, unless a byte is named.

## The table

For each device a location server holds:

- the core relay where others reach it, and that relay's core on a relay
  server with several;
- the device's connect count (its clock in milliseconds when it connected,
  see [SETUP options](extensions.md#setup-options));
- the relay that told it, and in which snapshot.

A device below a relay below is held as "at relay `l1`", and the relay below
as a line of its own, `relay:l1`, "at core relay `c1`". A lookup follows that
chain to the top: at most 8 relays above the device's own; a longer chain, or
one that loops, is answered "not found".

Of two reports of one device, the one with the higher connect count wins,
whichever relay sent it. A count more than 600 s ahead of the location
server's clock is ignored and counted (`counts_ahead`): a device clock far in
the future must not hold its name for ever.

There is no disk and no list of relays. A location server that starts empty
is filled from another one of its region, if it is told of one
([below](#filling-a-location-server-port-4460)), and by the relays' snapshots
as they connect again (a million devices in 0.11 to 0.14 s in the load test).

A departure takes a device's entry away if it has the entry's count and comes
from the relay that reported it, or if its count is higher: the device was
then somewhere else after what the server knows.

## Pushes: core relay to location server, port 4460

The core relay connects out with ALPN `moqt-18`, sends SETUP, and publishes
one track:

- namespace `relay/<name>`, or `relay/<name>/<core>` on a relay server with
  several cores (the core in decimal);
- track `locations`, alias 1.

A location server takes one such track per session, and with certificates on
only from a core relay whose certificate names that relay
(`<name>.core-relay.<network>`). Anything else is refused: NOT_SUPPORTED
"only location updates here" or "one track per session", UNAUTHORIZED "only
that core relay".

Each group is one subgroup stream and starts with a snapshot of every device
the relay has, then carries the changes. A new group starts a new snapshot; its
number must be higher than the last one's, or its stream is stopped. One
object's payload:

```
kind (u8)          0 snapshot, 1 snapshot end, 2 changes
change, change, …  back to back, to the end of the payload
```

and one change:

```
flags (u8)         bit 0: the device arrived (else it left)
                   bit 1: a relay name follows
connect_count      the device's connect count
device_len, device the device's name
[at_len, at]       if bit 1: the relay below it is at
```

A snapshot is split into objects of at most about 32 KiB. "Snapshot end" says
the snapshot is complete: the server drops every device of this relay that it
did not confirm. A payload that cannot be read closes the session with
PROTOCOL_VIOLATION "bad location update".

The relay writes a snapshot in portions of 250 to 500 devices, about 1,000
with a million on the core, and everything else on that core, voice too, has
its turn after each. With nothing else to do, the next portion follows at
once. The devices may change meanwhile: the changes since the snapshot began
follow it in order, so a device in a snapshot may already have left, and the
changes say so.

A core relay's track carries its whole subtree: its own devices, the devices
of the relays below it (with `at`), and those relays (`relay:<name>`). A relay
below never talks to a location server: the relay above subscribes to the same
track of it, over the link the relay below opened, and merges it. It takes
the lines 250 at a time, and looks for those a closed link or a new snapshot
leaves behind in portions as above, so a long list neither comes nor goes in
one go. Until that is done, about 0.1 s for 250,000 devices on an idle core, a
device of a relay that was lost is still held to be there.

A relay below with several links sends its track over the one that carries its
traffic, and its first group there has as its number the relay's clock in
milliseconds at the moment that link took over, always higher than at the last
one. That number is the connect count of its own line, `relay:<name>`: so it is
found where it is, also when it takes a link it had opened before the one it
leaves.

**Several location servers.** A core relay pushes to every location server it
is given, each on its own connection; each one is complete. When the session to
one ends, that server drops the relay's devices, unless a newer session of the
same relay has already taken over. A relay reconnects with backoff from 1 s up
to 60 s, full jitter.

**Slow servers.** A location server that falls more than 65,536 changes behind
loses its group and gets a new snapshot.

**Certificate renewal.** When a location server's certificate was renewed, or
the relay's own nears its end, the location server sends GOAWAY with an empty
URI. The relay opens a new session to it, pushes a snapshot there, and closes
the old one 500 ms later. A relay that has not moved after 10 s is closed.

## Filling a location server, port 4460

A location server that starts with `--fill-from` takes the whole table from
another one of its region, so that the core relays, which carry voice, need
not hurry. It connects as a relay does, with ALPN `moqt-18`, and sends
SUBSCRIBE for namespace `location-server`, track `locations`. With
certificates on, only a certificate of role `location-server` is given the
table; any other is refused with UNAUTHORIZED "only location servers". A
server that is still being filled itself refuses with DOES_NOT_EXIST "not full
itself yet" and a retry interval of 1 s.

Each group is one subgroup stream: the whole table, then what changes in it.
An object's payload is records back to back, at most about 32 KiB, each
beginning with one byte:

```
0 line       source, then one change as in a relay's track
1 source     source, name_len, name, core_plus1 (0 for none)
2 lost       source
3 complete
```

- `source` is the giving server's number for a relay, or for one core of it.
  Every number is named by a record 1 before any other record about it. A
  relay without a device is named too.
- `lost`: that relay's session at the giving server ended, and all its lines
  go.
- `complete` comes behind the table and every change made while it was read.
  Records 0 to 2 go on after it.

The table is read in portions of 250 to 500 devices, with everything else on
that thread between, as a relay's snapshot is. A server more than 65,536
changes behind loses its group and gets a new one.

**What the new server believes.** The copy counts for a relay until that relay
pushes to the new server itself. From the start of its first snapshot there,
only the relay's own word adds devices; of the copy, a line with a higher
connect count still takes an older entry away. What the copy brought of that
relay stays until its snapshot is complete.

**Until it is full,** the new server answers lookups of a device it does not
know with "busy", at once. It is full when the copy is complete, and so is
each snapshot a relay has begun; or 90 s after its start, when every relay has
long connected again.

**When the copy ends.** The new server closes the session once every relay
pushes to it itself. While one does not, the copy goes on, and with it
that relay's devices are known. If a relay's push to the new server breaks
meanwhile, the copy starts again, as the other server may still have the
relay; a server that was full by then answers "not found" for that relay's
devices until the copy has them again, as any location server does that loses
a relay. If the giving server is lost, the new one asks all it knows again,
every second; what it was given stays for 90 s.

## Lookups

On port 4461, ALPN `<network>-lookup-3`, TLS 1.3. With certificates on, the asker shows a
certificate of role `call-server` or `core-relay`; anyone else is closed with
application error 1, "not allowed to look up".

The asker opens one bidirectional stream and writes lookups back to back.
Answers come on the same stream, in any order, matched by `id`. A connection
takes at most 4 such streams.

A lookup:

```
id                 chosen by the asker
wait_ms            0: answer now
device_len, device the device's name, at most 4,096 bytes
relay_len, relay   a place to be away from: a core relay's short name;
                   empty for none
core_plus1         that relay's core plus one; 0 for none
```

An answer:

```
id
status (u8)        0 found, 1 not found, 2 busy: ask another server
-- if found:
connect_count
relay_len, relay   the core relay where others reach the device (short
                   name, such as c1)
local_len, local   the relay the device itself is at, if that is below;
                   empty if the same
core_plus1         the core, plus one; 0 for none
```

Answers name relays by short name, never by address: the asker must know
the core relays by name, as a core relay knows its peers from `--peer`.

**When a lookup is answered:**

- Without a place to be away from: at once if the device is known, or if
  `wait_ms` is 0. Otherwise as soon as the device arrives anywhere, or when
  the wait ends with "not found".
- With a place to be away from: as soon as the device is somewhere else;
  when the wait ends, with wherever it is then. A core relay uses this to
  follow a device that moved, without asking again and again.
- A connection holds at most `--max-waiting` (10,000) waiting lookups; one
  more is answered "busy".
- A server that is being filled answers "busy" at once for a device it does
  not know, whatever the wait: the device may be connected all the same.

**Keeping the connection.** A lookup connection stays open. When a certificate
on it nears its end, the location server closes it at a moment when no lookup
waits on it, and at the latest when the certificate ends; the next lookup
connects again. An asker sends a keep-alive every second and counts a
connection silent for 5 s as lost; a lookup not answered 5 s after its wait
gives up the connection, and the next lookup connects again. With several
location servers an asker tries them in turn and stays with the first that
answers. Told "busy", it asks the next for that device, and stays with that one
if it knows more; told so by all, it asks again a little later.

Bytes that cannot be read, or a name over 4,096 bytes, end that stream, and
the lookups waiting on it are dropped.
