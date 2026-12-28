//! A MoQT relay.
//!
//! It accepts sessions, remembers which session announced which namespace,
//! and passes objects from each track's publisher to its subscribers
//! (draft section 9). It runs on one core, with all state on that core and
//! no locks: run it inside a `tokio::task::LocalSet`.
//!
//! What it does:
//!
//! - **PUBLISH_NAMESPACE:** records the session as a publisher of the
//!   namespace until the request ends.
//! - **SUBSCRIBE:** the first subscriber of a track makes one SUBSCRIBE to
//!   the publisher whose namespace matches; later subscribers join it.
//!   Every subscriber of a track gets the same Track Alias, so an object is
//!   rewritten once and not once per subscriber.
//! - **Datagrams:** read, alias swapped, sent to each subscriber. Never
//!   waits.
//! - **Subgroup streams:** one stream per subscriber, each object checked
//!   and passed on as it was sent. A subscriber that cannot take a stream
//!   or its bytes at once loses that stream; the others are not delayed.
//! - **SUBSCRIBE_NAMESPACE:** the matching namespaces now, then changes.
//! - **A SUBSCRIBE that waits:** with RENDEZVOUS_TIMEOUT, a SUBSCRIBE for a
//!   track nobody publishes is held until a publisher appears (9.19.6). An
//!   idle device holds one of these for its incoming signals, and costs
//!   nothing beyond this relay.
//! - **PUBLISH:** a publisher offers a track without being asked. It goes
//!   to the subscribers waiting for it and to every session that asked for
//!   the tracks under a matching prefix. With neither, it is refused with
//!   UNINTERESTED, so the publisher knows nobody listens.
//! - **SUBSCRIBE_TRACKS:** the session gets a PUBLISH for every matching
//!   track, now and as they appear. The watches here are asked of the
//!   relay above and of every peer core relay too, merged into the fewest
//!   prefixes that hold them all, for as long as they last.
//! - **Stream limits per session:** every open request and every subgroup
//!   is an open stream. `quinn` keeps an entry for every stream a peer is
//!   allowed to open, whether it opens it or not, and keeps the receive
//!   state of every finished stream for reuse until each allowed stream has
//!   one. So each session starts with small limits for requests and
//!   for subgroup streams, and each doubles when half of it is in use. A
//!   device pays for a few streams; a server that subscribes to many
//!   devices pays for what it holds.
//!
//! - **Location updates:** with a name, the relay
//!   keeps the devices connected to it, as each names itself and its
//!   connect count in its SETUP, and publishes their arrivals and
//!   departures on its location-update track (`moqt-location`). It pushes
//!   the track out to the location servers it is given; nobody can
//!   subscribe to it here.
//!   A device whose connect count is further ahead than the relay's clock
//!   plus a window (10 minutes by default) is closed with UNAUTHORIZED, as
//!   such a count would win every comparison for good.
//!
//! - **Device certificates:** with device checks on, a device
//!   shows a certificate from the device issuer in the QUIC handshake,
//!   checked by TLS; its name is the certificate's common name, and its
//!   connect count comes from its SETUP. A session that claims a device
//!   name in its SETUP without a certificate, or a name other than its
//!   certificate's, is closed with UNAUTHORIZED. Reconnects are resumed
//!   with TLS tickets, which carry the identity.
//!   A verified device then owns the namespace of its name (`xx/acme/4711`
//!   owns `(xx, acme, 4711)` and below), and every request it makes must
//!   be allowed by the rules on the name tree ([`rules`]): by
//!   default only its own namespace, so the namespace is the verified
//!   identity (C-4); a rules file opens more, such as siblings hearing
//!   each other. Anything else is refused with UNAUTHORIZED. When the
//!   rules change ([`Relay::set_rules`]), every running request of a
//!   device is checked again and ended if no longer allowed.
//!
//! - **Roles in certificates:** with checks on, servers show
//!   certificates too, from the same issuer, whose name carries the role:
//!   `l3.relay.relay-net` (`device_auth`). A relay below links up only
//!   with a relay certificate of the name it gives, so its location lines
//!   and its tracks moving between its links are its own; a peer must be
//!   a core relay of its name; telesto and directors may connect; a
//!   device is no relay, a server no device, and a session without a
//!   certificate is closed with UNAUTHORIZED.
//!
//! - **The relay above:** a local relay holds one session to a
//!   relay above it ([`Relay::connect_upstream`]). That session is the
//!   default route: a SUBSCRIBE no local session can serve goes up,
//!   waiting there as long as the subscriber asked; a PUBLISH is offered
//!   up as to any session that asked for tracks; PUBLISH_NAMESPACE of
//!   local sessions is repeated upward, and their SUBSCRIBE_TRACKS merged,
//!   for as long as they last. Nothing that came from above is sent back
//!   up. Subscriptions merge as everywhere, so many devices asking for one
//!   track make one subscription upward.
//!
//! - **Several links upward:** a relay may hold several
//!   links ([`Relay::hold_links`], [`links`]), each a local address and a
//!   relay above. One is active, the others stand by. When the active one
//!   degrades by what QUIC reports and a standby looks better, or when it
//!   breaks, the relay moves everything to another link: tracks from
//!   above are subscribed again over it and switch at their first object
//!   there, tracks sent up are offered over it, announcements and track
//!   requests are repeated. A relay above that sees the same relay below
//!   (by its name) on a new link moves what it gets from it the same way.
//!   Nothing is lost or doubled; the old link is closed once empty. A
//!   mobile relay keeps no standby while idle and opens one the moment a
//!   call goes live over its link or the link degrades. The links may
//!   also come from the directors ([`Relay::take_links_from_directors`]):
//!   the relay asks, races the relays named, and moves to a clearly
//!   nearer one.
//!
//! - **Finding a device elsewhere:** a core relay with a
//!   locator ([`Relay::set_locator`]) that holds a waiting subscription no
//!   session here serves asks the location service where the track's
//!   device is. Found at another core relay, it links to that relay (at
//!   the addresses the location service gives) and subscribes there,
//!   waiting; found here, it keeps waiting, as the track will come from
//!   below. A core relay whose sessions watch tracks under a prefix asks
//!   every core relay the location servers name as of its region, and
//!   every other core of its server, for the same, so a server that
//!   listens hears the devices of the whole region; those of other regions
//!   it asks only for what crosses ([`Locator::across`]). A track that came
//!   from a peer is offered to no other peer, as each asks every other
//!   itself. While a relay below goes from one core relay to another, both
//!   offer its tracks, in either order: the one that came first is taken
//!   from, and the other stands by until that one ends.
//!   Requests from a peer core relay are never passed on, so nothing
//!   loops. A relay below gives its name when it links up, and the relay
//!   above enters "this relay is below me" in its location feed, so the
//!   location service finds devices at the top of their chain. Location
//!   feeds travel over the same links: a relay asks each relay below it
//!   for its feed and merges the lines into its own, so only core relays
//!   push to the location servers, and a relay below holds no connection
//!   besides its link up.
//!
//! - **Following a device that moves:** a track ends only
//!   when its publisher ends it. A publisher whose session goes away
//!   leaves its subscribers a GOING_AWAY, not TRACK_ENDED, and so does a
//!   relay told GOING_AWAY by its source. Where the source went away,
//!   subscribers that are a relay above or a peer are told so and look for
//!   the track themselves; the others keep their subscription if they
//!   asked to wait, and the track is looked for anew: above, or through
//!   the location service at a core relay. A device that leaves this relay
//!   and all below it is no longer waited for here: peers and relays above
//!   waiting for it are told GOING_AWAY at once, a peer that asks for it
//!   later too, and subscribers below are given a grace before it is
//!   looked for again. A track we get from a peer or the relay above,
//!   published or announced below us now, moves there make before break.
//!   A relay below that moves to another link asks there for each track
//!   it gets, waiting where its subscribers wait.
//!
//! - **Sending after a device:** at a core relay with a locator, a track
//!   published into the namespace of a device that is not its publisher
//!   also goes to the core relay where the location service has the
//!   device, and is offered there again until taken, as the device may
//!   ask for it later. Then a lookup waits until the device is reached
//!   elsewhere, as when it moves or its relay below moves to another
//!   core relay, and the track is offered at the new place the same way;
//!   the old place lets it go once the device's session there ends. A
//!   device moving make before break so hears it on both sessions for a
//!   moment. A refusal for any reason but that nobody listens settles it:
//!   the place has the track already. Not followed: a device's own
//!   tracks, and what comes over the link the device is reached through,
//!   which the relay below delivers itself.
//!
//! - **One speaker to a device:** a track in a namespace other than its
//!   publisher's own carries the publisher's certified name from relay to
//!   relay, as a property that no publisher sets itself and nobody else is
//!   told. Whoever publishes the same track meanwhile under another name is
//!   refused, wherever the two are: before a publisher is accepted, the
//!   relay above, the device's core relay, or the relay below that the
//!   device is at is offered the track, and says if it has another. The same
//!   name is the same publisher on the move: it is taken at once where it
//!   comes to the device's own relay, and stands by for its old track
//!   elsewhere.
//!
//! - **Being found on the local network:** a named relay may
//!   answer devices that ask for local relays by multicast
//!   ([`Relay::answer_discovery`], [`discovery`]), and announces itself
//!   once as it starts.
//!
//! - **Soft limit:** above a configured number of sessions, a new
//!   device is told at once with GOAWAY to go to another address. It is
//!   refused whatever it asks meanwhile, and closed with GOAWAY_TIMEOUT if
//!   it stays. Sessions already here stay. Peer core relays,
//!   relays below and servers with a certificate are always taken; where
//!   certificates are not checked, a session that names nothing counts as
//!   a device.
//!
//! What it leaves out, on purpose: authorization beyond the device
//! proof and the rules, a cache, FETCH, priorities and delivery timeouts. Where it falls short of
//! the draft:
//!
//! - One publisher per track: the session that announced the longest
//!   matching namespace last, or the first to PUBLISH it. The draft wants
//!   every matching publisher subscribed (7.7). A second PUBLISH for a
//!   track is refused, unless it is the same publisher's from elsewhere.
//! - A PUBLISH is answered once a subscriber is ready for its objects, so
//!   none is lost; the draft answers it first (7.7).
//! - A session holds a track once: a second SUBSCRIBE for it is refused
//!   with UNAVAILABLE, and a second SUBSCRIBE_TRACKS that wants it hears
//!   PUBLISH_SKIPPED (3.1, 3.6).
//! - A REQUEST_UPDATE pauses or resumes a subscription; the rest it asks
//!   is not looked at, or refused as on SUBSCRIBE, which ends the
//!   subscription. On any other request it is refused.
//! - A subgroup stream under way when a subscription is paused runs to its
//!   end; one that began while it was paused is not sent after it resumes.
//! - A subscriber that joins while a subgroup stream is under way gets the
//!   track from the next stream on.
//! - A location filter with an end is refused; the others are taken as
//!   "from now", since there is no cache to serve earlier objects from. So
//!   are a fill (3.4) and range filters (3.3.2).

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod below;
pub mod cores;
mod directors;
pub mod discovery;
mod drain;
mod fetch;
mod follow;
mod identity;
pub mod links;
mod moves;
mod peers;
mod probe;
mod publish;
pub mod renewal;
pub mod rules;
mod sessions;
mod streams;
mod subscribe;
mod tracks;
mod turns;
mod uplinks;

#[cfg(test)]
mod tests;

pub use directors::{Directed, Lookup, Reporting, TimesReporting};
pub use drain::{session_uri, Drain, Drained, DRAIN_PER_SECOND, SESSION_URI_MAX};
pub use moqt_quic::Clock;
pub use peers::Locator;

use below::Locations;
use drain::{end_for_other_cores, DrainTo};
use identity::{Ruled, Scoped};
use links::HopRules;
use moqt::message::UNSUPPORTED_PROPERTY_DETAIL;
use moqt::{request_error, session_error, KeyValue, Message, Namespace, Parameters, RequestError};
use moqt_location::Addresses;
use moqt_quic::{refusal, Session, SubgroupStream};
use peers::{Covered, Place};
use rules::{RelayScopes, Rules};
use sessions::Pace;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use streams::{ArrivalCounts, LateLoad};
use tokio::sync::{mpsc, watch};
use tokio::task::spawn_local;
use tokio::time::Instant;
use tracks::State;
use uplinks::{LinkSlot, ReachState};

/// How long a publisher may take to answer our SUBSCRIBE, and a subscriber
/// our PUBLISH.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// Track properties a relay must understand to pass the track on (3.7).
/// This relay understands none.
const MANDATORY_PROPERTIES: std::ops::RangeInclusive<u64> = 0x4000..=0x7FFF;

/// The refusal of a track with properties this relay would have to
/// understand, naming each.
pub(crate) fn not_understood(properties: &[KeyValue]) -> Option<RequestError> {
    let details: Vec<KeyValue> = properties
        .iter()
        .map(KeyValue::kind)
        .filter(|kind| MANDATORY_PROPERTIES.contains(kind))
        .map(|kind| KeyValue::Int(UNSUPPORTED_PROPERTY_DETAIL, kind))
        .collect();
    (!details.is_empty()).then(|| RequestError {
        details,
        ..refusal(
            request_error::UNSUPPORTED_EXTENSION,
            "track needs an extension this relay lacks",
        )
    })
}

/// A link to another relay that does not answer is probed at least this
/// often, so a line that was dark carries again at once when it is back.
/// QUIC by itself waits twice as long each time, after a break of 10 s
/// nearly as long again (RFC 9002, 6.2.1).
const PROBE_EVERY: Duration = Duration::from_millis(500);

/// The same for a device or a server: whoever is in a call must be heard
/// again soon, but there are many of them, and one that is gone is probed
/// until its idle time.
const PROBE_CLIENTS_EVERY: Duration = Duration::from_secs(1);

/// How many requests and subgroup streams one session may hold open at
/// once, how long a SUBSCRIBE may wait for a publisher, and how many
/// sessions the relay takes before it sends new ones elsewhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// The request limit a session starts with.
    pub requests_start: u32,
    /// The request limit is never raised above this.
    pub requests_max: u32,
    /// The subgroup stream limit a session starts with.
    pub streams_start: u32,
    /// The subgroup stream limit is never raised above this.
    pub streams_max: u32,
    /// For a device, the request limit is never raised above this: a
    /// device needs a waiting subscription and a few requests per call,
    /// and each open request costs the relay about 10 KB.
    pub device_requests_max: u32,
    /// For a device, the subgroup stream limit is never raised above this.
    pub device_streams_max: u32,
    /// The longest a SUBSCRIBE is held for a publisher, whatever it asks
    /// (9.19.6).
    pub wait_max: Duration,
    /// Handshakes in progress at once, from a connection's first packet to
    /// its session set up; a connection beyond these is refused before any
    /// handshake work (`Incoming::refuse`), and its device tries again by
    /// its own rule. 1,024 by default: on one Graviton4 core a restart of
    /// a large load came back twice as fast as without it, with a
    /// fifteenth of the drops.
    pub handshakes_max: u64,
    /// New connections a second, taken evenly: at most a tenth of a
    /// second's worth at once. A connection beyond them is refused before
    /// any handshake work, as one beyond `handshakes_max`, so in a storm
    /// the calls the relay carries keep their share of its time. Zero
    /// takes them as they come.
    pub handshakes_per_second: u64,
    /// A handshake not done within this is closed and gives its place
    /// back: a device gives up its try after about this long.
    pub handshake_within: Duration,
    /// A track sent after a device that nobody takes any more, as when the
    /// device's session or its relay was lost, is kept this long while the
    /// device may come back, and sent after it again; then it goes and its
    /// publisher is told. 6 min by default: the idle time the relay offers
    /// a session, the longest a device takes to find a dead one.
    pub follow_hold: Duration,
    /// NAT probes ([`moqt_quic::probe`]) held at once; one more is
    /// refused.
    pub probes_max: u64,
    /// The longest delay a probe may ask for its pong, and the most pongs
    /// it may have pending; asking more closes it.
    pub probe_delay_max: Duration,
    pub probe_pending_max: u32,
    /// The soft limit: a new session beyond this many is sent to
    /// `elsewhere`.
    pub sessions_max: u64,
    /// The session URI a GOAWAY gives a session sent elsewhere.
    pub elsewhere: Vec<u8>,
    /// How long a session sent elsewhere may stay before it is closed.
    pub goaway_timeout: Duration,
    /// How far ahead of the relay's clock a device's connect count may be.
    pub count_ahead_max: Duration,
    /// FETCHes served at once; more wait their turn. At 8, 3,000
    /// devices fetching an image at once took as long as at 64, and calls
    /// through the relay kept a p99 latency of about 1 ms against 6.
    pub fetch_streams: u32,
    /// Bytes of tracks kept for FETCH, in all.
    pub cache_bytes: u64,
    /// How long a device may take nothing of a FETCH before it is reset
    /// with TOO_FAR_BEHIND.
    pub fetch_patience: Duration,
    /// The longest an object datagram, such as 20 ms of voice, waits here
    /// for a connection that cannot send, as on a path gone dark or full;
    /// then it is dropped. Without a limit what waited is sent when the
    /// path is back, seconds late, before anything new. A subscriber or a
    /// track may ask for less (8).
    pub datagram_wait: Duration,
    /// How long a FETCH's write may wait before it gives back its turn:
    /// past this it waits on the device or its network, which costs the
    /// relay nothing.
    pub fetch_give_back: Duration,
    /// No session outlives a certificate it was opened with, ours or the
    /// peer's: it is asked to reconnect no later
    /// than this before the certificate ends, and closed when it ends.
    pub expiry_margin: Duration,
    /// A session whose peer's certificate is about to end is asked to
    /// reconnect at random within this window before it ends: the peer
    /// renews well before, and a reconnect then shows the new one.
    pub wind_down: Duration,
    /// Whose word says this server's clock is synchronised: only then
    /// does the relay say its time in its SETUP.
    pub clock: Clock,
    /// A call outlives the end of a certificate it runs on until it ends,
    /// at most this long: a certificate's end never cuts a
    /// call, and this is the backstop. Also the longest an older session
    /// left behind by a device that moved stays for its call.
    pub longest_call: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            requests_start: 8,
            requests_max: 1 << 20,
            streams_start: 8,
            streams_max: 1 << 20,
            device_requests_max: 64,
            device_streams_max: 64,
            wait_max: Duration::MAX,
            handshakes_max: 1024,
            handshakes_per_second: 0,
            handshake_within: Duration::from_secs(10),
            follow_hold: Duration::from_secs(360),
            probes_max: 10_000,
            probe_delay_max: Duration::from_secs(300),
            probe_pending_max: 4,
            sessions_max: u64::MAX,
            elsewhere: Vec::new(),
            goaway_timeout: Duration::from_secs(10),
            count_ahead_max: moqt_location::COUNT_AHEAD_MAX,
            fetch_streams: 8,
            cache_bytes: 64 << 20,
            fetch_patience: Duration::from_secs(30),
            datagram_wait: Duration::from_millis(500),
            fetch_give_back: Duration::from_millis(10),
            expiry_margin: Duration::from_secs(600),
            wind_down: Duration::from_secs(24 * 3600),
            clock: Clock::Kernel,
            longest_call: Duration::from_secs(4 * 3600),
        }
    }
}

/// Has the allocator join each small block given back with its free
/// neighbours at once. glibc otherwise leaves most of them (its fast bins)
/// and joins them all in some later call: 30 ms in one go on the thread that
/// also carries voice, after a relay below with a million devices was lost.
/// Holds for the whole process. Does nothing with another C library.
pub fn join_free_blocks_at_once() {
    // SAFETY: the call takes two numbers and changes only the allocator's
    // own setting, under its locks.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_MXFAST, 0);
    }
}

/// What the relay has done so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Sessions open now.
    pub sessions: u64,
    /// Tracks known now, with a publisher or waiting for one.
    pub tracks: u64,
    /// Of those, the tracks whose subscribers wait for a publisher.
    pub waiting: u64,
    /// Namespaces announced now.
    pub namespaces: u64,
    pub datagrams_in: u64,
    /// Datagrams sent, counted per subscriber.
    pub datagrams_out: u64,
    /// Datagrams for no known track, or that a subscriber could not take.
    pub datagrams_dropped: u64,
    pub streams_in: u64,
    /// Subgroup streams opened, counted per subscriber.
    pub streams_out: u64,
    /// Subgroup streams a subscriber could not take, or lost for being too
    /// far behind.
    pub streams_dropped: u64,
    /// New sessions sent elsewhere by the soft limit.
    pub redirected: u64,
    /// Handshakes in progress now; connections refused because as many
    /// were in progress as `Limits::handshakes_max` allows; handshakes
    /// closed for not being done within `Limits::handshake_within`.
    pub handshakes: u64,
    pub handshakes_refused: u64,
    pub handshakes_late: u64,
    /// Connections refused for coming faster than
    /// `Limits::handshakes_per_second`.
    pub handshakes_paced: u64,
    /// Handshakes done with the post-quantum hybrid, and with P-256
    /// alone: once no device uses P-256 any more, it can be turned off.
    pub handshakes_hybrid: u64,
    pub handshakes_p256: u64,
    /// NAT probes held now, pongs sent, and probes refused for having no
    /// device's certificate where one is needed or for being one too many.
    pub probes: u64,
    pub pongs: u64,
    pub probes_refused: u64,
    /// Devices on the location-update track now.
    pub located: u64,
    /// Devices that showed a valid certificate.
    pub devices_verified: u64,
    /// Verified devices' older sessions ended because the device connected
    /// again with a higher connect count, and connects refused because a
    /// session of the device with the same or a higher count is here.
    pub devices_replaced: u64,
    pub devices_older: u64,
    /// Sessions closed because their certificate does not back what they
    /// claim: none at all, a name other than their
    /// certificate's, a role that may not do it, or a device name that is
    /// no namespace.
    pub devices_refused: u64,
    /// Devices closed because their connect count was further ahead than
    /// the relay's clock allows.
    pub devices_ahead: u64,
    /// Requests of verified devices the rules do not allow, refused.
    pub requests_outside: u64,
    /// Running requests ended because changed rules no longer allow them.
    pub requests_revoked: u64,
    /// Verified devices whose requests the rules check now.
    pub devices_ruled: u64,
    /// Hops from one link upward to another, counted when the old
    /// link is closed.
    pub hops: u64,
    /// Hops whose old link still carried tracks when it was closed after
    /// the settle time: a relay above that did not move them, as a
    /// different relay above never does.
    pub hops_unsettled: u64,
    /// Objects and subgroup streams that came over both the old and the
    /// new uplink of a track while it moved, dropped the second time.
    pub duplicates_dropped: u64,
    /// Tracks whose publisher went away and that were looked for anew,
    /// their subscribers kept: a device or relay below that moved.
    pub rerouted: u64,
    /// Tracks taken over from a peer core relay or the relay above by a
    /// PUBLISH below: the device moved here. Also tracks subscribed to at
    /// a peer core relay where a device was, taken over by a peer's
    /// PUBLISH sent after the device, now here.
    pub taken_over: u64,
    /// Tracks sent after a device offered again at its core relay: it
    /// moved there, or had not asked for the track yet. One that keeps
    /// rising is a track nobody there takes.
    pub offered_after: u64,
    /// Questions of devices looking for local relays, and the
    /// answers sent; questions refused were too short, malformed, or over
    /// their sender's limit.
    pub discovery_questions: u64,
    pub discovery_answers: u64,
    pub discovery_refused: u64,
    /// Devices connected now.
    pub devices: u64,
    /// Devices sent elsewhere by GOAWAY while the relay drains,
    /// those connected and those arriving.
    pub drained: u64,
    /// Relays below whose certificate says what they may serve.
    pub relays_scoped: u64,
    /// Lines of their feeds outside it, dropped.
    pub relay_lines_outside: u64,
    /// FETCHes taken in hand, of those forwarded as they were, and
    /// served from the cache; fills of the cache from upstream; bytes the
    /// cache holds now; FETCHes reset because the device took nothing for
    /// `Limits::fetch_patience`, and turns given back while a device took
    /// nothing or the source brought nothing.
    pub fetches: u64,
    pub fetches_forwarded: u64,
    pub fetch_cache_hits: u64,
    pub fetch_fills: u64,
    pub fetch_cache_bytes: u64,
    pub fetches_too_slow: u64,
    pub fetch_turns_given_back: u64,
    /// 1 while this relay tells those below that it is cut off from the
    /// core, and the REACH messages it sent.
    pub cut_off: u64,
    pub reach_sent: u64,
    /// Sessions asked to reconnect, as a certificate they were opened with
    /// ends, and those closed as it ended.
    pub sent_to_reconnect: u64,
    pub closed_at_expiry: u64,
    /// New sessions of devices that moved make before break, their older
    /// session kept until it carries no call.
    pub devices_moved: u64,
}

/// A flag others can wait on.
struct Flag(watch::Sender<bool>);

impl Default for Flag {
    fn default() -> Flag {
        Flag(watch::channel(false).0)
    }
}

/// A counter others can wait on for a change.
struct Changes(watch::Sender<u64>);

impl Default for Changes {
    fn default() -> Changes {
        Changes(watch::channel(0).0)
    }
}

impl Changes {
    fn bump(&self) {
        self.0.send_modify(|count| *count += 1);
    }
}

/// Sessions by the name they gave, and each name's sessions: two sessions
/// of one name are siblings, as a relay's links are, or a device's while
/// it moves make before break. A session finds its siblings in one lookup,
/// not by going through every session: a core holds tens of thousands of
/// devices, and the siblings are asked for on every PUBLISH.
struct Names<N> {
    by_session: HashMap<u64, N>,
    by_name: HashMap<N, Vec<u64>>,
}

impl<N> Default for Names<N> {
    fn default() -> Self {
        Self {
            by_session: HashMap::new(),
            by_name: HashMap::new(),
        }
    }
}

impl<N: Clone + Eq + std::hash::Hash> Names<N> {
    fn insert(&mut self, session_id: u64, name: N) {
        self.remove(session_id);
        self.by_name
            .entry(name.clone())
            .or_default()
            .push(session_id);
        self.by_session.insert(session_id, name);
    }

    fn remove(&mut self, session_id: u64) {
        let Some(name) = self.by_session.remove(&session_id) else {
            return;
        };
        if let Some(sessions) = self.by_name.get_mut(&name) {
            sessions.retain(|id| *id != session_id);
            if sessions.is_empty() {
                self.by_name.remove(&name);
            }
        }
    }

    fn get(&self, session_id: u64) -> Option<&N> {
        self.by_session.get(&session_id)
    }

    /// The other sessions of the same name; `None` for a session that gave
    /// none.
    fn siblings(&self, session_id: u64) -> Option<HashSet<u64>> {
        let name = self.by_session.get(&session_id)?;
        Some(
            self.by_name
                .get(name)
                .into_iter()
                .flatten()
                .copied()
                .filter(|id| *id != session_id)
                .collect(),
        )
    }
}

#[derive(Default)]
struct Hub {
    limits: Limits,
    locations: Option<Locations>,
    /// Devices must show a certificate; the endpoint's TLS
    /// configuration checks it.
    checking: bool,
    /// The session to the relay above, if any: its number and the session.
    upstream: RefCell<Option<(u64, Session)>>,
    /// Counts changes of the relay above, so announcements and track
    /// requests are repeated to a new session after a break.
    upstream_changes: Changes,
    /// Our links upward, the active one and standby: their
    /// sessions are the relay above; nothing they ask for goes back up.
    link_sessions: RefCell<HashMap<u64, Session>>,
    /// The links the relay holds, if given several or taken from the
    /// directors.
    links: RefCell<Vec<LinkSlot>>,
    /// When links were last left, by name: a link taken from the directors
    /// may be let go and be held again as a new one.
    links_left: RefCell<HashMap<String, tokio::time::Instant>>,
    /// The number of the next link held.
    next_link: Cell<u64>,
    /// The path up is broken, or there is none, and no other link offers
    /// a route: a relay that takes its links from the directors asks
    /// again at once.
    route_lost: Cell<bool>,
    /// Hops between links so far.
    hops: Cell<u64>,
    hops_unsettled: Cell<u64>,
    /// A hop is under way.
    hopping: Cell<bool>,
    /// A mobile relay wants a standby link now: calls run over the active
    /// link, or it degrades.
    standby_wanted: Flag,
    /// The rules for hopping between links, and for moving tracks.
    hop_rules: RefCell<Rc<HopRules>>,
    /// The relays below by session, by the name they gave: two sessions of
    /// one relay are its links, and a track may move from one to the other.
    relay_names: RefCell<Names<Vec<u8>>>,
    /// Servers' sessions by the one renewal path each may use under
    /// `.relay`.
    renewal_paths: RefCell<HashMap<u64, Namespace>>,
    /// How a core relay finds devices elsewhere, if it does.
    locator: RefCell<Option<Rc<Locator>>>,
    /// Where core relays take connections, by name, as the location service
    /// said last.
    servers: RefCell<HashMap<String, Arc<Addresses>>>,
    /// The core relays of every region, as each location server said last,
    /// also one that is gone.
    named: RefCell<HashMap<SocketAddr, Vec<moqt_location::NamedRelay>>>,
    /// Sessions to peer core relays, by name and core.
    peers: RefCell<HashMap<Place, (u64, Session)>>,
    /// Sessions that are peer core relays, either way: their requests are
    /// never passed on.
    peer_sessions: RefCell<HashSet<u64>>,
    /// One link to each peer is made at a time; peers are linked to
    /// side by side, so one that does not answer holds up no other. With
    /// when a peer was last tried in vain.
    peer_connecting: RefCell<HashMap<Place, Rc<tokio::sync::Mutex<Option<Instant>>>>>,
    /// The links to peers just made, for [`peers::serve_peers`].
    peers_linked: RefCell<Option<mpsc::UnboundedSender<(Place, u64, Session)>>>,
    /// What this relay's sessions ask for with SUBSCRIBE_TRACKS, as asked
    /// of the relay above and the peers; what of it is asked of those of
    /// other regions; and whether that asking runs.
    cover: Covered,
    cover_across: Covered,
    repeating: Cell<bool>,
    /// The peers asked, by name: each on its cores, or, as long as it is not
    /// known to run a relay per core, on whichever it gives.
    asked: RefCell<HashMap<String, HashSet<Option<u8>>>>,
    /// The feeds of relays below, by their session and the Track Alias
    /// they chose: subgroup streams of these go to the task that merges
    /// them, not to subscribers.
    intakes: RefCell<HashMap<(u64, u64), mpsc::Sender<SubgroupStream>>>,
    /// How many SUBSCRIBEs of ours a session has not answered yet; no entry
    /// when none.
    unanswered: RefCell<HashMap<u64, watch::Sender<usize>>>,
    /// The subgroup streams come in on each uplink a task serves, counted
    /// for the end of its track ([`streams::Arrivals`]).
    arrivals: ArrivalCounts,
    state: RefCell<State>,
    /// The datagrams of all sessions, the sessions they come from, and
    /// whether the task that passes them on has begun.
    datagrams: quinn::DatagramPool,
    passing: RefCell<HashMap<u64, Session>>,
    passing_begun: Cell<bool>,
    sessions: Cell<u64>,
    datagrams_in: Cell<u64>,
    datagrams_out: Cell<u64>,
    datagrams_dropped: Cell<u64>,
    streams_in: Cell<u64>,
    streams_out: Cell<u64>,
    streams_dropped: Cell<u64>,
    /// How many subgroups wait for a free stream, by the subscriber's
    /// connection ([`Hub::open_late`]); only those with any.
    streams_late: RefCell<HashMap<usize, LateLoad>>,
    redirected: Cell<u64>,
    handshakes: Cell<u64>,
    handshakes_refused: Cell<u64>,
    handshakes_late: Cell<u64>,
    handshakes_paced: Cell<u64>,
    handshakes_hybrid: Cell<u64>,
    handshakes_p256: Cell<u64>,
    /// New connections under `Limits::handshakes_per_second`.
    pace: RefCell<Pace>,
    probes: Cell<u64>,
    pongs: Cell<u64>,
    probes_refused: Cell<u64>,
    devices_verified: Cell<u64>,
    devices_replaced: Cell<u64>,
    devices_older: Cell<u64>,
    devices_refused: Cell<u64>,
    devices_ahead: Cell<u64>,
    requests_outside: Cell<u64>,
    requests_revoked: Cell<u64>,
    duplicates_dropped: Cell<u64>,
    rerouted: Cell<u64>,
    taken_over: Cell<u64>,
    offered_after: Cell<u64>,
    /// Questions and answers of devices looking for local relays.
    discovery: Rc<discovery::Counters>,
    /// Set once the relay shuts down.
    stopped: Flag,
    /// Device sessions now, and relays below by their sessions: draining
    /// sends them elsewhere.
    devices: RefCell<HashMap<u64, Session>>,
    relays_below: RefCell<HashMap<u64, Session>>,
    /// The relays below that are entered in our location feed, by the
    /// session of each link: the relay's own line, and the number it came
    /// under last ([`below::take_feed_below`]).
    entered: RefCell<HashMap<u64, (Vec<u8>, u64)>>,
    /// While the relay drains: where devices are sent, in turn; none
    /// while it asks the directors where.
    draining: RefCell<Option<Rc<DrainTo>>>,
    /// The next place's turn in each list, IPv4 and IPv6.
    drain_turns: Cell<[usize; 2]>,
    drained: Cell<u64>,
    /// How to ask the directors where to drain to, if this core does.
    drain_asking: RefCell<Option<quinn::ClientConfig>>,
    /// Tasks that run in the background, aborted when the relay shuts
    /// down: pushes to location servers, links, discovery, lookups.
    background: RefCell<Vec<tokio::task::AbortHandle>>,
    /// The rules on the name tree.
    rules: RefCell<Rc<Rules>>,
    /// Each verified device's session, by its name: one per device,
    /// with its grants, which change with the rules.
    ruled: RefCell<HashMap<Rc<Namespace>, Ruled>>,
    /// The file that narrows what relays below may serve.
    relay_scopes: RefCell<Rc<RelayScopes>>,
    /// Each relay below whose certificate was checked: what it may serve,
    /// as its requests and its feed see it.
    scoped: RefCell<HashMap<u64, Scoped>>,
    /// Lines of a relay below's feed outside what it may serve, dropped.
    relay_lines_outside: Cell<u64>,
    /// Tracks kept for FETCH.
    cache: RefCell<fetch::Cache>,
    /// Turns to serve a FETCH, `Limits::fetch_streams` of them, made at
    /// first use.
    fetch_turns: std::cell::OnceCell<std::sync::Arc<tokio::sync::Semaphore>>,
    fetches: Cell<u64>,
    fetches_forwarded: Cell<u64>,
    fetch_cache_hits: Cell<u64>,
    fetch_fills: Cell<u64>,
    fetch_cache_bytes: Cell<u64>,
    fetches_too_slow: Cell<u64>,
    fetch_turns_given_back: Cell<u64>,
    /// The directors this core holds a session with, for the devices that
    /// ask (`.relay/directors`), once it reports to directors.
    directors: RefCell<Option<watch::Receiver<Rc<Vec<director::state::DirectorPlace>>>>>,
    /// Sessions below that asked to hear whether we reach the core, and
    /// what we told them.
    reach_below: RefCell<HashMap<u64, Session>>,
    reach: RefCell<ReachState>,
    reach_sent: Cell<u64>,
    /// The relay's own certificate, swapped when renewed.
    credentials: RefCell<Option<moqt_quic::Credentials>>,
    /// This core's part of the server's register of verified devices,
    /// when the server runs a relay per core.
    register: RefCell<Option<cores::CoreRegister>>,
    sent_to_reconnect: Cell<u64>,
    closed_at_expiry: Cell<u64>,
    /// For times picked at random.
    random: Cell<u64>,
    /// Verified devices' sessions, by session: a device that moves make
    /// before break has two for a moment, siblings as a relay's links are.
    device_names: RefCell<Names<Rc<Namespace>>>,
    /// Every device session's own namespace, verified or only named:
    /// what it publishes there is its own and follows no one.
    own_names: RefCell<HashMap<u64, Namespace>>,
    /// Older sessions left behind by devices that moved.
    devices_moved: Cell<u64>,
    /// The core's buffer for rewriting datagrams, one for all its
    /// sessions: each datagram is rewritten in it and copied out at once.
    scratch: RefCell<Vec<u8>>,
}

fn add(counter: &Cell<u64>, count: u64) {
    counter.set(counter.get() + count);
}

/// The relay. Clones are handles to the same relay.
#[derive(Clone, Default)]
pub struct Relay {
    hub: Rc<Hub>,
}

impl Relay {
    pub fn new() -> Relay {
        Relay::default()
    }

    pub fn with_limits(limits: Limits) -> Relay {
        Relay {
            hub: Rc::new(Hub {
                limits,
                ..Hub::default()
            }),
        }
    }

    /// This relay is one core of a server with several: `register`
    /// is its part of the server's register of verified devices, so a
    /// device that connects again on another core ends its session here,
    /// and one older than its session there is refused. Must be called
    /// inside a `tokio::task::LocalSet`.
    pub fn set_register(&self, mut register: cores::CoreRegister) {
        if let Some(endings) = register.take_endings() {
            let task = spawn_local(end_for_other_cores(self.hub.clone(), endings));
            self.hub.background.borrow_mut().push(task.abort_handle());
        }
        *self.hub.register.borrow_mut() = Some(register);
    }

    /// The certificate this relay shows, as its TLS configurations show
    /// it (`moqt_quic::server_config_from`): sessions opened with it are
    /// wound down before it ends, and once it is swapped for a newer one,
    /// at random over the time the old one has left.
    pub fn set_credentials(&self, credentials: moqt_quic::Credentials) {
        *self.hub.credentials.borrow_mut() = Some(credentials);
    }

    /// Answers devices on the local network that ask for local relays,
    /// with this relay's QUIC `port` and its name, on each of the
    /// networks given, and announces it once on each. The sockets are
    /// opened before this returns, so a network that cannot be used is an
    /// error here. Needs a named relay. Must run inside a
    /// `tokio::task::LocalSet`.
    pub fn answer_discovery(
        &self,
        discovery: &discovery::Discovery,
        port: u16,
    ) -> std::io::Result<()> {
        let Some(locations) = &self.hub.locations else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "a relay answers with its name: it needs one",
            ));
        };
        let mut opened = Vec::new();
        for &network in &discovery.networks {
            opened.push(discovery::Answering::open(
                discovery,
                network,
                &locations.name,
                port,
            )?);
        }
        for answering in opened {
            self.hub
                .keep(spawn_local(answering.run(self.hub.discovery.clone())));
        }
        Ok(())
    }

    /// Shuts the relay down, as for maintenance or a restart: it stops
    /// taking sessions and closes every one it has, devices, relays below
    /// and peers alike, so each sees it go at once and goes elsewhere; it
    /// closes its links upward and its pushes to the location servers,
    /// which drop its devices; it stops answering discovery and looking
    /// devices up, and connects nowhere again. Devices reconnect by their
    /// own rule. Its port is free again once QUIC has drained.
    pub fn shutdown(&self) {
        let hub = &self.hub;
        if hub.stopped.0.send_replace(true) {
            return;
        }
        for task in hub.background.borrow_mut().drain(..) {
            task.abort();
        }
        let closing = |session: &Session| {
            session.close(session_error::NO_ERROR, "relay shutting down");
        };
        for slot in hub.links.borrow().iter() {
            if let Some((_, session)) = &slot.session {
                closing(session);
            }
        }
        if let Some((_, session)) = hub.upstream.borrow().as_ref() {
            closing(session);
        }
        for (_, session) in hub.peers.borrow().values() {
            closing(session);
        }
        hub.locator.borrow_mut().take();
        // What keeps sessions, and with them the relay's socket, goes too.
        hub.devices.borrow_mut().clear();
        hub.relays_below.borrow_mut().clear();
    }

    /// Whether the relay has been shut down.
    pub fn is_shut_down(&self) -> bool {
        self.hub.stopped()
    }

    pub fn stats(&self) -> Stats {
        let hub = &self.hub;
        let state = hub.state.borrow();
        Stats {
            sessions: hub.sessions.get(),
            tracks: state.tracks.len() as u64,
            waiting: state.waiting.len() as u64,
            namespaces: state.published.len() as u64,
            datagrams_in: hub.datagrams_in.get(),
            datagrams_out: hub.datagrams_out.get(),
            datagrams_dropped: hub.datagrams_dropped.get(),
            streams_in: hub.streams_in.get(),
            streams_out: hub.streams_out.get(),
            streams_dropped: hub.streams_dropped.get(),
            redirected: hub.redirected.get(),
            handshakes: hub.handshakes.get(),
            handshakes_refused: hub.handshakes_refused.get(),
            handshakes_late: hub.handshakes_late.get(),
            handshakes_paced: hub.handshakes_paced.get(),
            handshakes_hybrid: hub.handshakes_hybrid.get(),
            handshakes_p256: hub.handshakes_p256.get(),
            probes: hub.probes.get(),
            pongs: hub.pongs.get(),
            probes_refused: hub.probes_refused.get(),
            devices_verified: hub.devices_verified.get(),
            devices_replaced: hub.devices_replaced.get(),
            devices_older: hub.devices_older.get(),
            devices_refused: hub.devices_refused.get(),
            devices_ahead: hub.devices_ahead.get(),
            requests_outside: hub.requests_outside.get(),
            requests_revoked: hub.requests_revoked.get(),
            devices_ruled: hub.ruled.borrow().len() as u64,
            hops: hub.hops.get(),
            hops_unsettled: hub.hops_unsettled.get(),
            duplicates_dropped: hub.duplicates_dropped.get(),
            rerouted: hub.rerouted.get(),
            taken_over: hub.taken_over.get(),
            offered_after: hub.offered_after.get(),
            discovery_questions: hub.discovery.questions.get(),
            discovery_answers: hub.discovery.answers.get(),
            discovery_refused: hub.discovery.refused.get(),
            devices: hub.devices.borrow().len() as u64,
            drained: hub.drained.get(),
            relays_scoped: hub.scoped.borrow().len() as u64,
            relay_lines_outside: hub.relay_lines_outside.get(),
            fetches: hub.fetches.get(),
            fetches_forwarded: hub.fetches_forwarded.get(),
            fetch_cache_hits: hub.fetch_cache_hits.get(),
            fetch_fills: hub.fetch_fills.get(),
            fetch_cache_bytes: hub.fetch_cache_bytes.get(),
            fetches_too_slow: hub.fetches_too_slow.get(),
            fetch_turns_given_back: hub.fetch_turns_given_back.get(),
            cut_off: u64::from(hub.reach.borrow().told_cut),
            reach_sent: hub.reach_sent.get(),
            sent_to_reconnect: hub.sent_to_reconnect.get(),
            closed_at_expiry: hub.closed_at_expiry.get(),
            devices_moved: hub.devices_moved.get(),
            located: hub
                .locations
                .as_ref()
                .map_or(0, |locations| locations.feed.devices() as u64),
        }
    }
}

impl Hub {
    /// Keeps a background task, to be aborted when the relay shuts down.
    /// Finished ones are let go now and then, so the list stays short.
    fn keep<T: 'static>(&self, task: tokio::task::JoinHandle<T>) {
        if self.stopped() {
            task.abort();
            return;
        }
        let mut background = self.background.borrow_mut();
        if background.len() >= 64 && background.len().is_power_of_two() {
            background.retain(|task| !task.is_finished());
        }
        background.push(task.abort_handle());
    }

    fn stopped(&self) -> bool {
        *self.stopped.0.borrow()
    }
}

fn going_away() -> RequestError {
    refusal(request_error::GOING_AWAY, "publisher went away")
}

fn request_ok() -> Message {
    Message::RequestOk {
        parameters: Parameters::default(),
        properties: Vec::new(),
    }
}
