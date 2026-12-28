# Relay files

[Back to the relay manual](README.md)

Both files are read at start, where a broken file stops the relay. They
are read again whenever they change, checked every `--rules-reload`
seconds (10). A broken file read later is reported and the previous one
kept. `#` starts a comment.

## Patterns

Both files, and `--cache`, use patterns on the name tree, levels split
by `/`:

- `xx/acme/site1` matches that name exactly;
- `*` is any one level: `xx/*/site1`;
- `**` at the end is any number of further levels, none included:
  `xx/acme/**`. `**` alone matches everything.

## The rules file

`--rules FILE` decides what devices may publish and subscribe beyond their own
name. It needs `--device-issuer`: a relay that checks no certificates could hold
nobody to it, and refuses to start. One rule per line: who, what, where.

```text
# who                 what        where
**                    subscribe   {parent}/**      # siblings hear each other
xx/acme/*/monitor     subscribe   {up:2}/**        # a monitor hears its customer
xx/acme/site7/*       subscribe   xx/acme/site9/**
```

- **who:** a pattern on the device's name.
- **what:** `publish`, to publish tracks and announce namespaces; or
  `subscribe`, to subscribe, fetch, and ask for everything under a
  prefix.
- **where:** a pattern on the name asked for. It may start with
  `{self}` (the device's own name), `{parent}` (one level up) or
  `{up:N}` (N levels up). A request for everything under a prefix is
  allowed only by a pattern ending in `**`.

**An announcement covers everything below its name.** `publish xx/acme/site7`
lets a device publish tracks in exactly that name, but also announce it, and
the relay then asks that device for the tracks of `xx/acme/site7/d7` too, if
`d7` has not published or announced them. Write such a rule only for a device
that may answer for all of them.

Every device may always publish and subscribe in its own name
(`{self}/**`). The file adds to that, and whatever no rule allows is
refused. When the file changes, requests it no longer allows are ended. A
track that already flows because a device announced its namespace goes on
until nobody listens to it any more or the device's session ends; nothing
new is asked of that device there. Without the file, a device has only its
own name. Besides, every device
may subscribe to `.relay/directors`, which a relay that reports to
directors serves itself (see [Reporting to the directors](relay-options.md#reporting-to-the-directors)).

## What a relay below may serve

A relay below may serve only what its certificate says, written there
by the issuer from its inventory line:

| In the certificate | Means |
|---|---|
| `NETWORK-serves:PATTERN` | Names it may publish, announce, subscribe to and report in its location feed |
| `NETWORK-hears:PATTERN` | Names it may only subscribe to and fetch, such as `fw/**` for firmware |
| `NETWORK-relays:PATTERN` | Relays below it that it may carry |

A certificate with none of them may serve nothing.

## The relay scopes file

`--relay-scopes FILE` narrows what relays below may serve, on this
relay. One line per pattern:

```text
l1 serves xx/acme/site1/**
l1 hears fw/**
l2 serves xx/acme/site2/**
l2 relays l3
```

A relay named here may serve, hear and carry only what both its
certificate and this file allow. When the file changes, a relay whose
limits are narrowed is closed and links up again. It needs
`--device-issuer`.
