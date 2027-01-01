# How it is checked

A change to daphnis goes through the same steps: a test that fails before the
change, the whole test suite and the lint after it, the load test of what it
touched with figures before and after, where it touches a path under load, and,
since 17 December 2026, a second reading by another AI model. This page says
what each of those covers, and what none of them can.

## Tests

- **816 saved tests** run on every change (`./run test`); 30 more are run by
  hand: 27 measurements, the long chaos run, and local discovery over IPv6,
  which needs a network of its own. Most of the 816 run over real QUIC on
  loopback, not over mocks: the tests of a call that moves start three core
  relays, relays below them, a location server and devices, and send voice
  through them.
- **The programs are tested as programs.** Tests start the relay, director,
  location server and issuer binaries with their options and files, and
  check what they print and how they stop.
- **Each test is named for what it shows,** such as
  `a_call_moves_to_another_core_relay_and_loses_no_voice_either_way`. The
  [use cases](use-cases.md) cite them.
- **A test first.** A change starts with a test that fails without it, so
  every fixed fault stays fixed.

## Chaos over the whole network

One test builds a whole network over real QUIC: three core relays of one to
three cores, three relays below, one of them with two uplinks, two location
servers, a third of another region that follows either of them, two devices in
a call and others that fetch software. Every certificate is checked. No core
relay is given a list of the others. A director and an issuer are not part of it. Then it does random harm, from a
seed:

- cuts the links between relays and slows them;
- shuts relays down, and kills them without a word, the location servers too,
  which then start empty and are filled from each other;
- swaps a relay's certificate, as a renewal does;
- moves devices and drops them off.

When it stops, everything must settle: every device where all location servers
say it is, the call's voice flowing again with no packet heard twice, every
device known to the servers that watch by prefix, none of whose sessions ended
over a track offered twice, no relay holding anything left over. A short run of
40 faults is part of every `./run test`. A batch of 30 short and 30 long runs
(400 faults each) checks larger changes; the last one (2027-01-01), with 36
long runs, settled 66 of 66. The one before (2026-12-28) settled 59 of 60: a
long run showed the last fault told next. That of 2026-12-21 settled 60 of 60,
each long run with 15 to 39 renewals, 60 to 84 relay restarts and deaths, and
81 to 173 reroutes. Of the three on 2026-12-20, two settled 60 of 60 and one 59
of 60: a long run showed the second fault told next. The full batches of
2026-12-18 and 2026-12-02 settled 60 of 60; those between were of 30 short and
4 to 10 long runs. A smaller one (2026-12-19), 42 short and 18 long with the
third location server, settled 60 of 60; of 36 short and 6 long after that, one
short run showed the first fault told next. A failing run prints its seed,
which replays the same faults in the same order (`CHAOS_SEED`); the timing
between them still differs from run to run.

One fault it found took long to understand. **Voice heard twice:** three long
runs in November and December 2026 ended with 2 to 8 packets of the call heard
twice, and replaying their seeds settled every time. On 19 December a short run
showed it, and its seed brought it back in 28 of 102 replays. When a track
moves to another link and packets overtake each other there, as when a slow
path becomes fast, a few came over both links and both were passed on. Since
the repair that seed settles 72 times of 72
(`a_new_uplink_out_of_order_passes_each_object_once`). A second cause showed on
20 December, 14 packets twice in one long run, and its seed brought it back in
7 of 128 replays, with the build before pause and resume too. A track whose
source went away was found at another core of the same relay, which had it
over a path 75 ms slower, and the packets that core was behind were passed on
again. A track looked for anew now skips, for the drain time, what passed
already, unless its new source is the publisher itself, whose new publication
may number anew. Since then that seed settles 70 times of 70
(`a_track_looked_for_anew_passes_nothing_twice_from_a_source_behind_the_old`).

**A server that does not hear of a device:** in one long run of 30 on 28
December a server that watched by prefix at one core relay was not offered a
device's track, 20 s after all was quiet. When a device comes from one core
relay to another, the new one waits up to half a second before it lets the old
one go. Whoever began to watch in that time was not told of the track by the
new one, and lost it when the old one let it go
(`a_watch_that_begins_while_a_track_goes_over_is_offered_it`,
`a_watch_hears_a_device_that_moves_twice_at_once`). The log of such a run
showed a second fault, which the test had not noticed. While a device moves, two
relays have its track for a moment, and a server could be offered it twice
before it had answered once; the protocol makes it end its whole session then
(`a_track_from_two_core_relays_is_offered_once_before_the_answer`). The test
counts such sessions now: with the relay as it was, 4 long runs of 6 had 8 to
84 of them, and since the repair none of 66 runs has any.

One fault stays open:

- **A stopped relay's port still taken** after the 10 s the test allows, on a
  heavily loaded machine. The likely cause, not proven, is the QUIC library
  holding the port until the closed connections have drained. Only the test
  restarts a relay inside one process; a relay program's port is free as
  soon as it ends.

## Fuzzing

The main readers of what comes from others are fuzzed with libFuzzer, guided by
coverage: certificates, MoQT messages, datagrams, subgroup and fetch streams,
and the director's tracks and answers. What a reader of MoQT or of the
director's tracks accepts must be written back by its writer and read again the
same. Local discovery, NAT probes, location updates and lookups, and renewal and
enrollment requests are covered by tests, not fuzzed. Fuzzing found two faults
when it was introduced, both fixed with a test that failed first:

- an empty datagram that ends its group closed its publisher's session;
- writing a fetch stream overflowed at the highest object ID.

After that, five minutes of each target found nothing (26 million inputs for
the MoQT wire format).

## Dependencies and lint

`./run lint` refuses a warning from the Rust linter and code not formatted
the standard way, also in a 32-bit build (armv7), and checks every dependency against the published
advisories, its source (crates.io only), its version range (no wildcards) and
its licence (permissive only). The libraries used as changed copies are
checked by the published version each copy was made from. The advisories are
those of the last `./run fetch`. Builds run with no network; dependencies are
downloaded in a separate step and the build images are pinned by digest.

## Measuring, before and after

- **Load tools** drive the real programs or, for voice, locations and
  downloads, the same libraries inside the tool, with thousands to a million
  simulated devices, and report one line of figures per run: relay CPU per
  datagram and per connect, memory per device, latency, what was delivered
  ([the tools](../inside/tools.md)).
- **Before and after**: a change that touches a hot path is measured with the
  binaries of both builds, run in turn on the same machine, several times,
  with medians and ranges; figures from different days are not compared.
- **On real servers**: the same tools run on AWS, a relay server and a load
  server in one placement group, from scripts in `scripts/` that build the
  servers, run, collect and delete everything.
- **The simulated devices follow real ones.** A storm that seemed to collapse
  a relay turned out to be the simulator reconnecting faster than a device
  does. The simulator was fixed first; the relay then got a limit on
  handshakes in progress, which halved the time to recover.

## Review

Since 17 December 2026 each change to the code written by Claude is read by a
second AI model, Qwen, before it is committed: at first a large one in the
cloud, since 18 December a smaller one on the developer's own machine. It
cannot change anything. Claude checks every finding against the code and
records whether it holds and what was done. The code before that was reviewed
by Claude alone. A few parts were written by Qwen and reviewed by Claude.

## What none of this shows

- **Real devices and real networks.** Simulated devices on servers in one data
  centre are not devices on mobile lines in many countries. Nothing has run
  in production.
- **Long running.** The longest runs are minutes to hours, not months.
- **Every path at scale.** Some cases are measured in tests on one machine
  only, such as a call that moves on its own, without a drain.
