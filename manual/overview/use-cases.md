# What it does: the use cases

Each case below says what happens, what shows that it works (the saved test
that checks it, and where there is one, a measurement), and whether it is
built in full. Tests run in `./run test` on every change; most measurements
name the command that repeats them. Measurements "on AWS" ran over a real
network between servers in one data centre; all others ran on one machine
over loopback, where they show what the code costs, not what a network adds.

"Device" is anything that connects to a relay from outside: hardware, an app,
a program, another server's client. "Server" is a program on the operator's
side that reaches devices, such as a call server.

## Everyday operation

### 1. A server reaches an idle device, and a device reaches the server

**What happens.** A device holds one QUIC connection to its relay and waits with
a subscription on its own incoming track. That waiting subscription is its
registration: it exists while the connection does, and ends with it. A server
that wants the device sends on that track; the relay forwards it at once. The
other way, the device publishes on its own track and the server, which watches a
whole prefix of devices with one subscription, hears it. An idle device costs
the server nothing.

**Shown by.** `a_waiting_device_is_reached_again_as_soon_as_its_publisher_leaves`,
`a_device_signal_reaches_the_session_that_asked_for_tracks`. On AWS
(`scripts/aws-idle-bench.sh`): a million devices, each with its own checked
certificate, connected to one 16-vCPU server in 107 s. The server reached a
waiting device in 0.27 ms at the median (0.65 ms at p99), a device reached
the server in 0.41 ms (0.88 ms). 1,000 calls were set up in 0.5 s and their
voice delivered to 100.00 %.

**Built:** yes.

### 2. A device is found wherever it is connected

**What happens.** Devices may connect to any relay. Core relays tell the
location servers which devices they have, as they arrive and leave; a relay
that wants a device it does not have looks it up and links to the core relay
that has it. A lookup can wait for a device that is reconnecting, so nobody
polls. Something sent to a device that moves follows it to its new relay.

**Shown by.** `a_device_under_another_core_relay_is_found_and_reached`,
`a_device_that_moves_to_another_core_is_found_there`,
`a_waiting_lookup_is_answered_when_the_device_connects`,
`a_track_sent_after_a_device_that_was_gone_reaches_it_when_it_comes_back`,
`a_publish_into_a_device_follows_it_to_another_core_relay_and_loses_nothing`,
`a_new_server_is_filled_by_its_neighbour_before_any_relay_connects`,
`a_server_being_filled_is_busy_and_the_asker_goes_on`,
`every_region_knows_every_device`, `a_region_cut_off_is_last_known`.
Measured (`./run moqt-location-test`): a location server holds a million
devices in about 120 bytes each; one that starts empty has them all in 0.10 to
0.14 s, from a relay or from another location server; 100,000 devices changing
relay every second cost it 8 to 9 % of a core. A lookup over the network is
answered in 52 µs at the median. When it
was built, a relay followed a device that moved, with nothing else running,
in 70 to 88 µs.

**Built:** yes, across regions too. No core relay needs a list of the others:
the location servers say where each is reached.

### 3. A server watches many devices across the network

**What happens.** A server subscribes once to a prefix, such as every device
of one customer, at one core relay. It hears the devices of that prefix at
every core relay of the region and at the relays below them: its relay learns of
the others from the location servers, and asks them all. A core relay that
starts later is asked as soon as it has connected to its location servers. A
relay below that changes from one core relay to another takes its devices'
tracks along, and the server loses nothing they say.

**Shown by.** `a_watch_hears_every_core_relay_of_the_region`,
`a_watch_hears_devices_on_every_core_of_another_core_relay`,
`a_watch_goes_on_without_a_location_server`,
`a_watch_loses_nothing_while_a_relay_below_hops`,
`a_device_signal_below_reaches_the_session_above_that_asked_for_tracks`,
`a_watch_is_still_heard_at_peers_after_a_wider_one_ends`; across regions
`a_call_put_into_a_pool_is_answered_from_another_region`,
`a_call_is_taken_over_by_another_region_once_nobody_has_it`,
`only_what_crosses_is_watched_in_another_region`,
`a_region_that_comes_back_is_watched_again`, and with real distances
`./run moqt-regions-test`.

**Built:** yes, inside one region; across regions for the prefixes that are to
cross ([Watching across
regions](../running/relay/relay-options.md#watching-across-regions)).

### 4. A call between two devices of one site stays at the site

**What happens.** A relay below serves the devices of a site or an access
network. A call between two of its devices runs through it alone; only what
leaves the site goes up.

**Shown by.** `a_local_publisher_takes_over_a_subscription_that_went_up`,
`a_device_under_the_same_core_relay_is_reached_from_below`,
`an_idle_device_that_moves_below_the_callees_core_relay_is_served_from_below`.
Measured (`moqt-relay-load --below 1`): a relay above takes everything a
fully loaded relay below sends for a fifth of a core, about 1.2 µs a
datagram.

**Built:** yes.

### 5. Software updates for many devices at once

**What happens.** Devices fetch an image through the relays. A relay can keep
it, so a thousand devices fetching one image cost one fetch upstream. Only a
few fetches run at a time, so calls keep their latency while thousands of
devices fetch. A fetch that breaks resumes where it broke. The image is
signed by its maker and checked by the device; the relays do not have to be
trusted for that.

**Shown by.** `a_whole_image_is_fetched_and_resumed_from_where_it_broke`,
`a_device_below_fetches_through_both_relays_and_both_keep_the_image`,
`an_image_larger_than_the_cache_is_forwarded`,
`a_fetch_that_makes_no_progress_is_ended`. Measured when it was built
(the tool is `moqt-fetch-load`): 3,000 devices fetched a 2.8 MB image through
one relay in about 8 s (15.5 s in one run of eleven) with one fetch upstream,
while calls kept a p99 latency of 1 to 5 ms, with one spike of about 45 ms. In
rare runs the download took 20 to 28 s and 1 to 2 % of the voice was lost.

**Built:** yes.

### 6. A new device's first day

**What happens.** A device leaves the factory with a long-lived birth
certificate and its key, the issuer's certificate to check servers by, and
where to find a director. It asks a director where to go; the answer
names the issuer's door, the relays to try, two in other regions for
failover, the directors, and the time. At the door it shows its birth
certificate and a key it has just made, and gets a working certificate for
30 days. From then on it needs only its relay. A new server enrolls the same
way with a code that the deployment automation asks for, valid 15 minutes and
once.

**Shown by.** `a_birth_certificate_gets_the_enrollment_service_the_relays_and_the_time`,
`a_new_server_enrolls_once_with_a_code_from_the_provisioner`,
`a_code_expires`, `a_blocked_serial_and_a_clone_are_refused`.

**Built:** yes, on the network's side. What the device does is its
software's; this repository has a reference in its tests.

### 7. Certificates renew themselves, even in the middle of a call

**What happens.** Before its certificate ends, a device or server asks for
the next one over the relays it is connected to, with a new key, signed with
the current one. No idle connection to a relay outlives the certificate it
was opened with: the relay asks each session to reconnect in time, spread out
so they do not all come at once. A session in a call is asked only once the
call has ended; the call may go on past the certificate's end, for four hours
at most.

**Shown by.** `a_device_renews_through_the_relay`,
`a_renewal_proves_the_current_key_itself`,
`a_relay_below_renews_through_the_relay_it_is_linked_to_now`,
`a_renewed_certificate_file_is_taken_while_the_relay_runs`,
`an_expired_certificate_names_nobody_even_on_a_resumed_connection`,
`a_call_outlives_its_certificate_no_longer_than_the_longest_call`. Every long
chaos run swaps the certificates of relays 15 to 36 times while a call runs.

**Built:** yes.

### 8. A device is blocked

**What happens.** `issuer block NAME` and the device's certificate is renewed
no more. It ends by itself within its lifetime, at most 30 days, and with it
the device's connection, or a running call four hours later at most. A name
that renews through two relays within ten minutes is taken for a clone: the
second renewal is refused and raises an alert.

**Shown by.** `a_blocked_name_is_written_down_once_and_renewed_no_more`,
`one_name_renewed_through_two_relays_at_once_is_a_clone`.

**Built:** yes. The block is not immediate; see [Security](security.md).

## Maintenance without dropping calls

### 9. A relay is taken down while calls run

**What happens.** A relay that is told to stop (SIGTERM) asks a director
where its devices should go, and sends them there at a set pace, idle devices
first. Calls get a set time to end on their own; those still running then
move to the new relay with their device, make before break. Relays below
move to another link.

**Shown by.** `a_drained_relay_sends_idle_devices_away_and_lets_calls_finish`,
`a_call_at_a_draining_relay_moves_when_the_drain_time_is_up_and_loses_no_voice`,
`draining_a_core_relay_moves_a_relay_below_with_its_call_and_loses_nothing`.
On AWS (`scripts/aws-drain-bench.sh`), 300,000 devices on two core relays of
two cores each: the draining relay sent all its 150,000 devices away in about
260 s, cut none, and every call moved. No voice was lost up to 600 calls;
at 700, 535 packets in two seconds (99.998 % delivered); at 1,000, 7 % of the
voice toward the devices, as the relay that took them had no CPU left. Before
the paced drain, cutting the devices after 25 s, 3 % of that voice was lost at
100 calls and 47 % at 1,000.

**Built:** yes, for devices and relays below. A server in a call at a
draining relay is not moved yet; its call ends with the relay.

### 10. A call moves to another relay without a gap

**What happens.** A device that moves to another relay, because its relay
drains, its network changes or a better relay is found, opens its new session
first. The new session takes over what the old one published, what others
send it follows it there, and the old session ends only once it carries no
call.

**Shown by.**
`a_call_moves_to_another_core_relay_and_loses_no_voice_either_way`,
`a_call_moves_from_below_a_core_relay_and_loses_no_voice`,
`a_device_that_can_moves_its_call_to_a_new_session_at_the_same_relay`. Measured
with 200 calls moving at 1,000 a second: no packet lost and none heard twice, in
every run; the server took the device's voice from the new relay half a
millisecond after it began there at the median, 9 ms at most.

**Built:** yes, for devices.

### 11. A server of several cores is restarted, or one core fails

**What happens.** With `--cores N` a relay runs one relay on each of N CPU
cores, all behind one port. If the code on one core fails (a panic) and the
relay has somewhere to send its devices, only that core stops: its socket
refuses new connections at once, so devices go elsewhere within 0.1 s rather
than waiting for a timeout, and the other cores drain before the program
exits for its supervisor to restart it. Otherwise, and on a relay of one core,
the whole program stops at once. A relay started again with its reset
key ends its old connections at their next packet, so devices do not wait
for their idle timeout to notice.

**Shown by.** `a_core_that_panics_is_stopped_and_the_others_drain`,
`a_connect_to_the_core_that_panicked_is_refused_at_once`,
`a_relay_started_again_with_its_reset_key_resets_its_old_connections`. On AWS,
both relays killed and restarted: every device on a live session again after 104
s, the relays resetting about 3,200 old sessions a second at first. The calls
were lost: every relay was down, and the load tool's call server does not
connect again.

**Built:** yes.

## Faults

### 12. A relay dies without a word

**What happens.** Its devices notice at their idle time, then reconnect after
a random wait, so they do not all come at once. The track a server sends to a
device is kept at the server's relay for up to 6 minutes while the device
cannot be reached, and flows again when it is back; voice sent in between is
lost.

**Shown by.** The chaos test (see [Quality](quality.md)) kills relays at
random while calls run. On AWS, a relay killed during a drain: both
directions of voice were back after the devices' idle time and one failed
try, 85 s. With the call server's own relay killed instead, the calls were
lost: the load tool's call server does not connect again.

**Built:** yes, for the device's side. A call outlives the death of the
server's relay only if the server connects again and takes it up, which is
the server's to do.

### 13. The link between two core relays is cut

**What happens.** The core relays notice that their link is dead and connect
again when the path is back. The server's track to the device is kept meanwhile,
the voice sent in between is lost; the device's track was ended, and the device
offers it again ([Writing a
device](../building/device.md#sending-and-receiving)).

**Shown by.**
`a_devices_voice_to_a_peer_core_relay_comes_back_after_a_cut_between_them`,
`a_servers_voice_to_a_device_at_a_peer_core_relay_comes_back_after_a_cut_between_them`.
On AWS, a 45 s cut with 100 calls and 100,000 devices: no device cut, and each
call's voice back in both directions 0.9 s after the path was at the median, 1.9
s at most.

**Built:** yes.

### 14. A site relay with two uplinks loses one, or one gets worse

**What happens.** A relay below can hold links to two relays above. It measures
both all the time and moves to the better one before the one it is on fails,
make before break. Links that fall silent together are the site's own line: then
nothing moves, however often it breaks. With `--standby-on-demand`, for a relay
on a mobile line, it keeps no second link while idle, and opens one the moment a
call starts. A relay below whose relay above has lost the core is told so, and
moves.

**Shown by.** `a_degraded_link_hops_make_before_break_and_calls_lose_nothing`,
`a_closed_active_link_fails_over_to_the_standby_at_once`,
`a_line_that_breaks_again_and_again_moves_nothing_and_brings_no_old_voice`,
`a_relay_below_whose_line_breaks_keeps_its_links`,
`a_relay_below_keeps_its_standby_through_silence_and_after_a_move`,
`a_mobile_relay_keeps_no_standby_while_idle_and_opens_one_for_a_call`,
`a_relay_below_a_cut_off_concentrator_finds_its_way_and_its_devices_hear_nothing`.
Measured: a hop with 500 voice tracks lost and doubled nothing; failing over to
the standby took 24 to 29 ms, with every subscription back after about 0.1 s; a
mobile relay's standby was up 0.2 ms after a call began; a relay below whose
core relay stopped was linked to another after 0.3 s at the median, 0.74 s at
most.

**Built:** yes.

### 15. A device changes network, or its NAT forgets it

**What happens.** QUIC carries the connection over the change of address; on
a relay of several cores the connection stays on its core. A device can learn
how long its NAT keeps a mapping with a probe the relay answers, and keep
alive no more often than that.

**Shown by.** `a_connection_reaches_the_core_it_names_and_stays_when_its_address_changes`,
`a_probe_hears_its_pong_after_the_delay_it_asked`. On AWS, every device's NAT
restarted at once: no session cut, voice back after 0.46 s at the median,
1.64 s at most.

**Built:** yes.

### 16. Everything reconnects at once

**What happens.** After an outage every device comes back at the same time. A
relay refuses connections beyond the handshakes it can finish, before the
costly part of a handshake, so it finishes what it takes, and the rest try
again a little later, having cost it next to nothing.

**Shown by.**
`a_connection_beyond_the_handshakes_in_progress_is_refused_at_once`,
`a_handshake_not_done_in_time_is_closed_and_gives_its_place_back`. On AWS,
150,000 devices on one relay core, killed: with the limit, all were back in 155
s instead of 320 s at a 5 s keep-alive, with a thirteenth of the dropped
packets. With devices keeping alive every 25 s: 190 s after a kill, 97 s after a
restart with SIGTERM.

**Built:** yes, for devices that come back. A deliberate flood of handshakes can
still keep new devices out while it lasts: QUIC's Retry, which would stop forged
addresses, is not used ([Security](security.md#where-the-protection-ends)).

## Finding the right relay

### 17. A device is sent to the best relay

**What happens.** Directors hear every relay's state: its load, whether it is
draining, and how long round trips take to each network its devices come
from. A device that asks gets the relay with the shortest measured round
trip from its own network, unless that relay is busy, and taken in turn among
near-equals so that devices do not all land on one. The answer holds for an
hour and names failover relays in other regions, so a storm after an outage
goes to the relays and not to the directors.

**Shown by.** `an_asker_is_sent_where_its_network_is_nearest`,
`the_shortest_time_from_the_askers_network_comes_first_in_any_region`,
`a_relay_below_moves_to_a_relay_shorter_by_the_margin`,
`a_draining_relay_is_given_to_no_asker`,
`a_director_that_joins_gets_the_relays_and_each_gives_both`. Measured
(`./run director-test`): about 130 to 145 µs of the director's CPU an answer,
and about 18 µs more when the asker uses the hybrid key exchange.

**Built:** yes. Directors do not yet move devices that are already
connected.

### 18. A device finds a relay on its own network

**What happens.** A relay at a site answers devices that ask on the local
network for a relay nearby. The device checks the relay's certificate like
any other and moves to it.

**Shown by.** `a_device_finds_the_local_relay_and_moves_to_it` on IPv4, and on
IPv6 `a_device_finds_the_local_relay_over_ipv6`, which `./run discovery-test`
runs by hand in a network of its own.

**Built:** yes, on relays of one core.

## Security over time

### 19. Moving to post-quantum key exchange

**What happens.** Every server takes the hybrid key exchange (ML-KEM-768 with
P-256) first, and P-256 alone from clients that do not offer it yet. Each
server counts its handshakes of each kind; when the old kind has gone to
zero, it is turned off by configuration.

**Shown by.** `a_director_that_takes_only_the_hybrid_refuses_an_asker_on_p256`
and the handshake counts. What it costs is measured in [Post-quantum key
exchange](../running/relay/post-quantum.md): 1.2 KB more and one more datagram
each way a connect, 7.5 % more relay CPU a connect, and next to nothing once
connected.

**Built:** yes.
