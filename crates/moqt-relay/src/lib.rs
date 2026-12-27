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

pub mod cores;
pub mod discovery;
mod fetch;
pub mod links;
mod probe;
pub mod renewal;
pub mod rules;
mod turns;

use bytes::Bytes;
use links::{Health, HopRules, Link, LinkStatus, Sample};
use moqt::message::{PUBLISHER_PROPERTY, REACH_OPTION, TAKEN_DETAIL, UNSUPPORTED_PROPERTY_DETAIL};
use moqt::session::{is_reserved, Close, Reach, RequestKind, Role};
use moqt::{
    publish_done, request_error, reset, session_error, Filter, KeyValue, Location, Message,
    Namespace, ObjectDatagram, Parameters, RequestError, SubgroupHeader,
};
use moqt_location::Addresses;
use moqt_quic::{
    implementation_option, refusal, Error, Incoming, KeyExchange, Request, RequestEnd, Session,
    SubgroupStream, SubgroupWriter,
};
use rules::{Grants, Limited, RelayScopes, Rules, Serving, Want};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::spawn_local;
use tokio::time::Instant;

/// How long a publisher may take to answer our SUBSCRIBE, and a subscriber
/// our PUBLISH.
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest a subscriber waits for a publisher, whatever it asks: a time
/// this far ahead can still be reckoned with.
const LONGEST_WAIT: Duration = Duration::from_secs(365 * 24 * 3600);

/// How much longer than a subscriber waits the answer of another relay, which
/// waits as long, may take.
const ANSWER_MARGIN: Duration = Duration::from_secs(1);

/// The longest retry interval of a publisher that we wait for on behalf of
/// subscribers: milliseconds plus one, as REQUEST_ERROR carries it (9.4.1).
const BUSY_MAX: u64 = UPSTREAM_TIMEOUT.as_millis() as u64 + 1;

/// How long a track whose publisher ended it waits for the subgroup
/// streams its PUBLISH_DONE counts and that have not come in: those sent
/// before it may still be on their way (9.9). A count that is never met
/// (a stream reset before its header, or 2^62-1 from a publisher that
/// cannot count) ends the track this much later.
const DONE_STREAMS_WAIT: Duration = Duration::from_secs(2);

type ArrivalCounts = Rc<RefCell<HashMap<(u64, u64), watch::Sender<u64>>>>;

/// The subgroup streams that came in on one uplink, counted from before
/// the first can arrive for as long as this lives: its track ends only
/// once those that PUBLISH_DONE counts are in, so a subscriber gets the
/// last objects and the count of what it got.
struct Arrivals {
    counts: ArrivalCounts,
    uplink: (u64, u64),
    count: watch::Receiver<u64>,
}

impl Arrivals {
    fn count(hub: &Hub, uplink: (u64, u64)) -> Arrivals {
        let (counter, count) = watch::channel(0);
        hub.arrivals.borrow_mut().insert(uplink, counter);
        Arrivals {
            counts: hub.arrivals.clone(),
            uplink,
            count,
        }
    }

    /// Waits until `expected` streams have come in, `DONE_STREAMS_WAIT`
    /// at most.
    async fn all_in(&mut self, expected: u64) {
        let arrived = self.count.wait_for(|count| *count >= expected);
        let _ = tokio::time::timeout(DONE_STREAMS_WAIT, arrived).await;
    }
}

impl Drop for Arrivals {
    fn drop(&mut self) {
        self.counts.borrow_mut().remove(&self.uplink);
    }
}
/// How long a namespace subscriber may take to accept one message.
const WATCH_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Namespace changes, or tracks it is not offered, waiting for one
/// subscriber before it is dropped.
const WATCH_BACKLOG: usize = 1024;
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

/// Who publishes a track, by its properties (`Hub::signed`); none for a
/// track in its publisher's own namespace.
fn publisher_of(properties: &[KeyValue]) -> Option<&[u8]> {
    properties.iter().find_map(|property| match property {
        KeyValue::Bytes(PUBLISHER_PROPERTY, name) => Some(&name[..]),
        _ => None,
    })
}

/// The refusal of a track that nobody takes.
fn nobody_listens() -> RequestError {
    refusal(request_error::UNINTERESTED, "nobody listens")
}

/// What a relay that decides who publishes a track said to our offer of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Said {
    /// It takes the track, or has it already.
    Has,
    /// Nobody there wants it now, or the answer was no word on the track, as
    /// its session broke or drains: it may be offered again.
    NotNow,
    /// Somebody else publishes the track there.
    Another,
}

impl Said {
    fn by(error: &Error) -> Said {
        match error {
            Error::Refused(refused)
                if refused
                    .details
                    .iter()
                    .any(|detail| detail.kind() == TAKEN_DETAIL) =>
            {
                Said::Another
            }
            Error::Refused(refused)
                if !matches!(
                    refused.code,
                    request_error::UNINTERESTED
                        | request_error::GOING_AWAY
                        | request_error::UNAVAILABLE
                        | request_error::TIMEOUT
                ) =>
            {
                Said::Has
            }
            _ => Said::NotNow,
        }
    }
}

/// The answer to an offer, once it is there.
type Answer = watch::Receiver<Option<Said>>;

/// Waits for what a relay says to an offer. One dropped unanswered was not
/// needed: the relay has the track.
async fn said(answer: &mut Answer) -> Said {
    let said = answer.wait_for(Option::is_some).await;
    said.ok().and_then(|said| *said).unwrap_or(Said::Has)
}

/// The track properties OBJECT_DELIVERY_TIMEOUT and
/// SUBGROUP_DELIVERY_TIMEOUT (10.1, 10.2), in milliseconds.
const TIMEOUT_PROPERTIES: [u64; 2] = [0x02, 0x06];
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

pub use moqt_quic::Clock;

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

/// How to drain a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drain {
    /// The session URI devices are sent to, as GOAWAY carries it, where no
    /// director names relays ([`Relay::ask_directors_when_draining`]); none
    /// when empty.
    pub elsewhere: Vec<u8>,
    /// The most idle devices sent away in a second, by this relay (one
    /// core): below what the relays they go to can take, as each arrives
    /// with a handshake. Devices in calls go at half of it.
    pub per_second: u32,
    /// How long devices in calls are left at least to end their calls.
    /// Those still in calls once it is up and every idle device has been
    /// told are sent away too, to move their calls make before break, and
    /// the drain ends once they have gone, at most the GOAWAY timeout
    /// ([`Limits::goaway_timeout`]) after the last was told. A drain takes
    /// the longer of `within` and the idle devices over `per_second`, so
    /// a pod's grace period, after which it is killed anyway, must cover
    /// that and the GOAWAY timeout.
    pub within: Duration,
}

/// What a relay tells the directors about itself, and how often.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reporting {
    /// Its region, as the directors' plans name it.
    pub region: String,
    /// The addresses askers are to use, IPv4 and IPv6, with the port.
    pub addresses: Vec<SocketAddr>,
    /// How often it reports.
    pub every: Duration,
    /// How long a director heard of is tried without a session before it
    /// is forgotten.
    pub forget_after: Duration,
    /// How the core's round-trip times are reported ([`director::times`]).
    pub times: TimesReporting,
}

/// How a core reports its connections' round-trip times by network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimesReporting {
    /// How often the networks that changed are sent.
    pub every: Duration,
    /// How often the whole list is sent.
    pub full_every: Duration,
    /// The networks' sizes, and the most networks in a list.
    pub grouping: director::times::Grouping,
}

impl Default for TimesReporting {
    fn default() -> TimesReporting {
        TimesReporting {
            every: Duration::from_secs(30),
            full_every: Duration::from_secs(300),
            grouping: director::times::Grouping::default(),
        }
    }
}

/// The directors found by a DNS name: its A and AAAA records, each with
/// `port`, looked up again every `every`, and the configuration that takes
/// any director of the network (`moqt_quic::client_config_for_any`).
#[derive(Debug, Clone)]
pub struct Lookup {
    pub name: String,
    pub port: u16,
    pub every: Duration,
    pub config: quinn::ClientConfig,
}

/// How a relay below takes its links upward from the directors
/// ([`Relay::take_links_from_directors`]).
#[derive(Clone)]
pub struct Directed {
    /// The directors given, each by the name in its certificate and its
    /// address.
    pub directors: Vec<(String, SocketAddr)>,
    /// A DNS name and port: each address its A and AAAA records give is a
    /// director, any of the network, looked up again at each ask.
    pub lookup: Option<(String, u16)>,
    /// How to ask a director named (`director::ask::client_config`).
    pub asking: quinn::ClientConfig,
    /// How to ask any director of the network, for those found by name.
    pub asking_any: quinn::ClientConfig,
    /// How to link to a relay above: showing this relay's certificate,
    /// trusting the issuer.
    pub linking: quinn::ClientConfig,
    /// For a mobile relay, the same, kept alive seldom: `Link::quiet`.
    pub linking_quiet: Option<quinn::ClientConfig>,
    /// The local address links are sent from, and asks; its kind picks
    /// the relays' addresses. Without it, any, by each relay's address.
    pub local: Option<std::net::IpAddr>,
    /// How often it asks while its path up works.
    pub every: Duration,
    /// How much shorter a relay's round-trip time must be for a move to
    /// it, or for it to stand by in place of the standby.
    pub better_by: Duration,
    /// Links held while no director has answered and no link is up.
    pub fallback: Vec<Link>,
}

/// How long one director is given to answer.
const ASK_WAIT: Duration = Duration::from_secs(2);

/// A core's state as it is now, for each report to one director.
fn reporter(
    hub: std::rc::Weak<Hub>,
    reporting: Reporting,
    cores: u8,
) -> impl FnMut() -> director::state::State + 'static {
    let mut cpu = CpuShare::new();
    move || {
        let mut state = director::state::State {
            region: reporting.region.clone(),
            addresses: reporting.addresses.clone(),
            cores,
            sessions: 0,
            in_calls: 0,
            max_sessions: None,
            cpu: cpu.share(),
            draining: true,
            directors: Vec::new(),
        };
        if let Some(hub) = hub.upgrade() {
            state.sessions = hub.sessions.get();
            state.in_calls = hub.sessions_in_calls().len() as u64;
            let max = hub.limits.sessions_max;
            state.max_sessions = (max != u64::MAX).then_some(max);
            state.draining = hub.draining.borrow().is_some();
        }
        state
    }
}

/// Reports to every address `lookup.name` has, looking it up again every
/// `lookup.every`: a new address gets its own report, one gone stops. A
/// lookup that fails keeps the directors found before.
/// Where a draining core is to send its devices: the relays a director
/// names, `first` to `third`, as GOAWAYs' session URIs. It asks the
/// directors it holds a session with, from one at random, each at its
/// IPv6 address first, until one answers. Empty when it may not ask
/// ([`Relay::ask_directors_when_draining`]), or none answers or names one.
async fn ask_where_to_drain(hub: &Hub) -> DrainTo {
    let Some(config) = hub.drain_asking.borrow().clone() else {
        return DrainTo::default();
    };
    let held: Vec<director::state::DirectorPlace> = match hub.directors.borrow().as_ref() {
        Some(held) => held.borrow().as_ref().clone(),
        None => return DrainTo::default(),
    };
    let start = hub.random_below(held.len());
    for director in held.iter().cycle().skip(start).take(held.len()) {
        let mut addresses = director.addresses.clone();
        addresses.sort_by_key(SocketAddr::is_ipv4);
        for address in addresses {
            let any: SocketAddr = match address {
                SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
                SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            let Ok(endpoint) = quinn::Endpoint::client(any) else {
                continue;
            };
            let Ok(answer) = director::ask::ask(
                &endpoint,
                config.clone(),
                address,
                &director.name,
                director::DRAIN_REQUEST,
                DRAIN_ASK_WAIT,
            )
            .await
            else {
                continue;
            };
            let named: Vec<&director::Place> = [&answer.first, &answer.second, &answer.third]
                .into_iter()
                .flatten()
                .collect();
            let to = DrainTo::from_places(&named);
            if !to.is_empty() {
                return to;
            }
            // This director has nowhere to send them: another may.
            break;
        }
    }
    DrainTo::default()
}

async fn look_up_directors(reports: director::report::Reports, lookup: Lookup) {
    let mut tasks = tokio::task::JoinSet::new();
    let mut by_address: HashMap<SocketAddr, tokio::task::AbortHandle> = HashMap::new();
    loop {
        let found = tokio::net::lookup_host((lookup.name.as_str(), lookup.port)).await;
        if let Ok(found) = found {
            let found: HashSet<SocketAddr> = found.collect();
            by_address.retain(|address, report| {
                let kept = found.contains(address);
                if !kept {
                    report.abort();
                }
                kept
            });
            for address in found {
                if by_address.contains_key(&address) {
                    continue;
                }
                let report = tasks.spawn_local(reports.to(
                    address,
                    lookup.name.clone(),
                    lookup.config.clone(),
                ));
                by_address.insert(address, report);
            }
        }
        while tasks.try_join_next().is_some() {}
        tokio::time::sleep(lookup.every).await;
    }
}

/// The share of one CPU the calling thread used between two calls.
struct CpuShare {
    thread: Duration,
    wall: Instant,
}

impl CpuShare {
    fn new() -> CpuShare {
        CpuShare {
            thread: thread_cpu(),
            wall: Instant::now(),
        }
    }

    fn share(&mut self) -> f64 {
        let (thread, wall) = (thread_cpu(), Instant::now());
        let used = thread.saturating_sub(self.thread).as_secs_f64();
        let span = wall.duration_since(self.wall).as_secs_f64();
        (self.thread, self.wall) = (thread, wall);
        if span > 0.0 {
            used / span
        } else {
            0.0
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

/// The CPU time the calling thread has used.
#[cfg(target_os = "linux")]
fn thread_cpu() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec for the call to fill.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    if result != 0 {
        return Duration::ZERO;
    }
    Duration::new(
        u64::try_from(time.tv_sec).unwrap_or(0),
        u32::try_from(time.tv_nsec).unwrap_or(0),
    )
}

#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Duration {
    Duration::ZERO
}

/// The recommended pace for draining, on each core: the relay the
/// devices go to takes them beside the calls it carries, and a drain needs
/// no speed.
pub const DRAIN_PER_SECOND: u32 = 300;

/// The longest session URI a GOAWAY carries, as devices read it.
pub const SESSION_URI_MAX: usize = 255;

/// The session URI a GOAWAY gives to send a session to `place` at
/// `address`, one of its addresses, as MoQT's URIs are (draft 23, 6.1
/// and 6.1.2: the client connects to the authority's host and port):
/// `moqt://<address:port>?n=<name>[&c=<core>]`, an IPv6 address in
/// brackets, `n` the name its certificate must give, `c` the core to name.
/// `None` when it would be longer than [`SESSION_URI_MAX`].
pub fn session_uri(place: &director::Place, address: SocketAddr) -> Option<Vec<u8>> {
    let mut uri = format!("moqt://{address}?n={}", place.name);
    if let Some(core) = place.core {
        uri.push_str("&c=");
        uri.push_str(&core.to_string());
    }
    (uri.len() <= SESSION_URI_MAX).then(|| uri.into_bytes())
}

/// Whether a session from `address` has IPv6 to go by: a global unicast
/// IPv6 address (2000::/3); not IPv4, nor IPv4 through a dual-stack
/// socket, link-local or unique local.
fn global_ipv6(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if v6.segments()[0] & 0xe000 == 0x2000)
}

/// Where a draining relay sends sessions, each list in turn: IPv6 first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DrainTo {
    /// For a session from a global IPv6 address.
    v6: Vec<Vec<u8>>,
    /// For any other.
    v4: Vec<Vec<u8>>,
}

impl DrainTo {
    /// From the relays a director named: each relay's IPv6 address for
    /// sessions with IPv6, its IPv4 address for the others; a family no
    /// relay has gives the other's list.
    fn from_places(places: &[&director::Place]) -> DrainTo {
        let uris = |pick: fn(&director::Place) -> Option<SocketAddr>| -> Vec<Vec<u8>> {
            places
                .iter()
                .filter_map(|place| session_uri(place, pick(place)?))
                .collect()
        };
        let (mut v6, mut v4) = (uris(|place| place.address6), uris(|place| place.address));
        if v6.is_empty() {
            v6.clone_from(&v4);
        }
        if v4.is_empty() {
            v4.clone_from(&v6);
        }
        DrainTo { v6, v4 }
    }

    /// One URI for every session: `--drain-to`'s.
    fn given(uri: Vec<u8>) -> DrainTo {
        DrainTo {
            v6: vec![uri.clone()],
            v4: vec![uri],
        }
    }

    fn is_empty(&self) -> bool {
        self.v6.is_empty() && self.v4.is_empty()
    }

    /// The list for a session from `from`.
    fn for_peer(&self, from: IpAddr) -> &[Vec<u8>] {
        if global_ipv6(from) {
            &self.v6
        } else {
            &self.v4
        }
    }

    /// Every URI, each once: the IPv6 ones first.
    fn all(&self) -> Vec<Vec<u8>> {
        let mut all = self.v6.clone();
        for uri in &self.v4 {
            if !all.contains(uri) {
                all.push(uri.clone());
            }
        }
        all
    }
}

/// How long a draining core waits for each director it asks.
const DRAIN_ASK_WAIT: Duration = Duration::from_secs(2);

/// What draining did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drained {
    /// Devices sent away that were connected when it started or came
    /// back while it ran.
    pub devices: u64,
    /// Of those, the devices sent away in calls once `within` was up.
    pub in_calls: u64,
    /// Relays below still carrying tracks through the relay: they had no
    /// other link to go to. A standby link of a relay below carries none.
    pub relays_below: usize,
    /// Devices still here when it ended: told to go and not gone yet, or
    /// idle ones not yet told when `within` was up.
    pub left: u64,
    /// The session URIs devices were sent to, in turn; none when there was
    /// nowhere to send them, and none were sent.
    pub to: Vec<Vec<u8>>,
    /// Whether a director named them; else they are the plan's.
    pub named: bool,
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

type TrackName = (Namespace, Vec<u8>);

/// Where a track stands with its publisher.
#[derive(Debug, Clone)]
enum Status {
    /// Nobody publishes the track: its subscribers wait (9.19.6).
    Waiting,
    /// Our SUBSCRIBE is on its way.
    Pending,
    /// The publisher accepted, with these track properties.
    Live(Vec<KeyValue>),
    /// The publisher refused, or could not be asked.
    Failed(RequestError),
    /// The publisher ended the track.
    Ended,
    /// The publisher went away without ending the track, and nobody here
    /// waits for it to appear elsewhere: subscribers are told GOING_AWAY,
    /// so a relay that can route it anew does.
    Gone,
}

struct Publisher {
    session_id: u64,
    session: Session,
}

/// One subscriber of a track.
struct Downstream {
    session_id: u64,
    session: Session,
    /// False until SUBSCRIBE_OK is written: no object may come before it.
    live: bool,
    /// It asked for no objects (3.1.1).
    paused: bool,
    /// Whether it asked to wait for a publisher.
    waits: bool,
    /// The longest a datagram may wait to be sent to it, in milliseconds:
    /// as it asked, or as long as any may here ([`datagram_wait`]).
    datagram_wait: u32,
    /// Subgroup streams opened for it, for PUBLISH_DONE (9.9).
    streams: Rc<Cell<u64>>,
    /// Told when it is taken off a track whose publisher went away: a
    /// relay above or a peer, which looks for the track elsewhere itself.
    evicted: Rc<Notify>,
}

// Measured on 64 bits; a 32-bit build is smaller and only checked not to
// grow past it.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Downstream>() == 40);
#[cfg(not(target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<Downstream>() <= 40);
// One for each track a relay holds: on 64 bits 24 bytes more since a
// track knows until when it is looked for and by whom, 400 before.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Track>() == 424);
#[cfg(not(target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<Track>() <= 424);

struct Track {
    name: TrackName,
    status: watch::Sender<Status>,
    /// Tells the track's task that the last subscriber left.
    cancel: Rc<Notify>,
    /// Tells a publisher that offered the track that a subscriber is ready
    /// for its objects.
    ready: Rc<Notify>,
    /// The publisher's session and the alias it chose, once it accepted.
    uplink: Option<(u64, u64)>,
    /// The largest location seen or reported by the publisher (3.1.4).
    largest: Option<Location>,
    subscribers: Vec<Downstream>,
    /// Our PUBLISH requests for this track that are not answered yet.
    offers: u32,
    /// The longest a datagram of it may wait to be sent, in milliseconds,
    /// as its publisher says.
    datagram_wait: u32,
    /// The session our SUBSCRIBE for this track went to, until it is
    /// answered and while it lasts; none while the track waits here or is
    /// published to us.
    source: Option<u64>,
    /// The longest that a subscriber asked to wait for a publisher; none if
    /// none did. Whether one that did is still there, each says itself.
    wait: Option<Duration>,
    /// Until when a publisher is looked for: `wait` after the last such
    /// subscriber came, or after the track lost its publisher.
    until: Option<Instant>,
    /// Looks for the track's device elsewhere, while it waits here.
    search: Option<Search>,
    /// While the track moves to another session: the new uplink,
    /// which becomes the track's at its first object.
    incoming: Option<(u64, u64)>,
    /// Told when the track switched to `incoming`.
    moving: Option<Rc<Notify>>,
    /// The uplink the track left, still taken for objects on their way
    /// until it is dropped; objects on it from `from` on came over the new
    /// one already. Without `from`, the track switched before the new one
    /// brought anything; its first object sets `from`. For the drain time
    /// after the track's source went away, the uplink it had then, no
    /// longer taken: the source found next may be behind it, and skips
    /// what passed (`Hub::source_gone`).
    retired: Option<Retired>,
    /// How the track's uplink ended while the track was moving away from
    /// it: left to the move then, and acted on if the move is undone.
    left: Option<Left>,
    /// While voice passes on the track: datagrams, not signals or
    /// pictures on streams. A call is voice flowing, either way.
    voice: Option<Voice>,
    /// While the track is sent after a device (`follow_device`): told when
    /// its last subscriber leaves, as it is then kept for the device, and
    /// when its publisher went away, as nobody sends it then.
    follows: Option<Rc<Notify>>,
    /// Whether every subscriber has it paused: its uplinks are paused then
    /// too (7.2). Kept by [`TrackMut`].
    held: bool,
    /// Told when `held` changes, to the subscriptions that serve the track
    /// ([`Hub::done`]); made by the first of them.
    held_changed: Option<Rc<Notify>>,
}

/// The task of a search ([`locate`]). It ends when this is dropped: with
/// its track, and once that has a source.
struct Search(tokio::task::AbortHandle);

impl Drop for Search {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Voice on a track, as its datagrams are counted: the track carries a
/// call until none has passed for `VOICE_QUIET`.
struct Voice {
    /// Datagrams passed on, wrapping.
    heard: u32,
    /// `heard` when last looked at, and when it was seen to change then.
    seen: u32,
    since: Instant,
}

/// How long a call lasts past its last voice datagram. Voice comes
/// every 20 ms both ways for as long as a call runs, so a pause this long
/// is no call, while a moment lost on a path or a track moved is still
/// one.
const VOICE_QUIET: Duration = Duration::from_secs(3);

/// Tracks are looked at for voice that stopped at most this often, when
/// somebody asks who is in a call.
const VOICE_CHECK: Duration = Duration::from_millis(100);

/// How a track's uplink ended while the track moved.
enum Left {
    /// Its publisher went away: the track is looked for anew.
    Gone,
    /// The track ended there, with this status.
    Ended(Status),
}

/// The uplink a track left when it moved.
struct Retired {
    uplink: (u64, u64),
    from: Option<Location>,
    /// The largest location passed on when the track switched, or brought
    /// by this uplink since: the new one skips up to it.
    seen: Option<Location>,
    /// It has ended, and brings nothing more.
    ended: bool,
}

impl Track {
    /// What to do with an object on `uplink` at `at`: false to drop it as
    /// one the track's other uplink brings. The first object on the incoming
    /// uplink switches the track over to it first, in `Tracks::take`: from
    /// there on the new uplink brings the track, up to there the old one.
    /// The new one may bring earlier objects after its first, where packets
    /// overtake each other: they are taken only if the old one has ended,
    /// and did not bring them or later ones.
    fn take(&mut self, uplink: (u64, u64), at: Location) -> bool {
        match &mut self.retired {
            Some(retired) if retired.uplink == uplink => {
                let taken = retired.from.is_none_or(|from| at < from);
                if taken {
                    retired.seen = retired.seen.max(Some(at));
                }
                taken
            }
            Some(retired) if self.uplink == Some(uplink) => {
                retired.seen.is_none_or(|seen| at > seen)
                    && (retired.ended || retired.from.is_none_or(|from| at >= from))
            }
            _ => true,
        }
    }

    /// The track's new source answered, with the largest location it has
    /// (3.1.4). A relay, which passes on a publication it has from
    /// elsewhere, may have it over a slower path than the source that
    /// went away: what passed is still skipped (`Hub::source_gone`). The
    /// publisher itself starts a publication of its own, taken as it comes,
    /// and so does the very source that went away, back under its alias.
    fn answered(&mut self, uplink: (u64, u64), largest: Option<Location>, relayed: bool) {
        self.uplink = Some(uplink);
        self.largest = largest;
        self.search = None;
        let again = |retired: &Retired| retired.uplink == uplink;
        if !relayed || self.retired.as_ref().is_some_and(again) {
            self.retired = None;
        }
    }

    /// Makes the incoming uplink the track's. Objects on the old one from
    /// `from` on are dropped; all are taken without `from`.
    fn switch(&mut self, from: Option<Location>) {
        let Some(incoming) = self.incoming.take() else {
            return;
        };
        if let Some(uplink) = self.uplink.replace(incoming) {
            // What a source that went away just before brought is skipped
            // too: the uplink left now may not have caught up with it.
            let before = self.retired.take().and_then(|retired| retired.seen);
            self.retired = Some(Retired {
                uplink,
                from,
                seen: self.largest.max(before),
                ended: self.left.is_some(),
            });
        }
        self.source = Some(incoming.0);
        // The move went through: how the old uplink ended no longer
        // matters.
        self.left = None;
        if let Some(moving) = self.moving.take() {
            moving.notify_one();
        }
    }
}

/// One SUBSCRIBE_TRACKS.
struct TrackWatcher {
    id: u64,
    session_id: u64,
    session: Session,
    prefix: Namespace,
    /// Only tracks of this name, when it asked so.
    name: Option<Vec<u8>>,
    /// What our PUBLISH requests to it carry ([`offering`]).
    asked: Rc<Parameters>,
    skips: Skips,
    /// Another watch of its session that was there before it wants some of
    /// the same tracks. Those go to that one, as a session holds a track
    /// once.
    overlaps: bool,
    /// The session's grants, when it is a verified device.
    grants: Option<GrantsWatch>,
    /// The session routes tracks by itself: a peer core relay, or the
    /// relay above. It is offered no track that came from another such
    /// session, which would offer it to it as well, and its watch is not
    /// repeated.
    routes: bool,
}

/// Takes the tracks a SUBSCRIBE_TRACKS is sent no PUBLISH for, to be named
/// to it.
#[derive(Clone)]
struct Skips {
    names: mpsc::Sender<TrackName>,
    /// One was lost, as too many wait: the request ends, and whoever made
    /// it asks anew and hears them all.
    lost: Rc<Cell<bool>>,
}

impl Skips {
    fn tell(&self, name: TrackName) {
        // Closed, there is nobody left to tell.
        if let Err(mpsc::error::TrySendError::Full(_)) = self.names.try_send(name) {
            self.lost.set(true);
        }
    }
}

impl TrackWatcher {
    /// Whether it asked for this track.
    fn wants(&self, name: &TrackName) -> bool {
        self.prefix.is_prefix_of(&name.0) && self.name.as_ref().is_none_or(|only| *only == name.1)
    }
}

/// The parameters of a PUBLISH that answers a SUBSCRIBE_TRACKS: the first
/// ones of its subscription, as asked, and which request it answers
/// (3.6.2).
fn offering(request_id: u64, asked: &Parameters) -> Parameters {
    Parameters {
        authorization_tokens: Vec::new(),
        track_name: None,
        subscribe_tracks_id: Some(request_id),
        ..asked.clone()
    }
}

/// A prefix, and the track name where one is asked, that this relay asks
/// of others for its sessions.
type Wanted = (Namespace, Option<Vec<u8>>);

/// All it asks ([`State::cover`]).
type Cover = Vec<Wanted>;

/// The fewest prefixes that hold every one asked, each with the track name
/// where every one under it asks that prefix and that name.
fn cover_of(mut asked: Vec<(&Namespace, &Option<Vec<u8>>)>) -> Cover {
    // In this order every namespace under a prefix follows it, and a watch
    // of every name comes before those of one name.
    asked.sort_unstable();
    let mut cover: Cover = Vec::new();
    for (prefix, name) in asked {
        match cover.last_mut() {
            Some((held, only)) if held.is_prefix_of(prefix) => {
                if held != prefix || only != name {
                    *only = None;
                }
            }
            _ => cover.push((prefix.clone(), name.clone())),
        }
    }
    cover
}

/// What of a cover is asked of the core relays of other regions: what lies
/// under one of the prefixes that cross between regions, be a watch wider
/// than they are or narrower.
fn crossing(cover: &Cover, across: &[Namespace]) -> Cover {
    let each = cover.iter().flat_map(|(watched, name)| {
        across.iter().filter_map(move |across| {
            if across.is_prefix_of(watched) {
                Some((watched, name))
            } else {
                watched.is_prefix_of(across).then_some((across, name))
            }
        })
    });
    cover_of(each.collect())
}

/// A session to send our PUBLISH for a track to.
struct Target {
    session_id: u64,
    session: Session,
    /// Of the watch it is for; none for a session that did not ask.
    asked: Rc<Parameters>,
    skips: Option<Skips>,
    grants: Option<GrantsWatch>,
    /// For one that waits to know what the session said.
    answered: Option<watch::Sender<Option<Said>>>,
}

/// A device's grants, as they change with the rules.
type GrantsWatch = watch::Receiver<Rc<Grants>>;

/// A verified device here: its session, with the connect count it came
/// with, and where its grants are sent when the rules change.
struct Ruled {
    session_id: u64,
    session: Session,
    connect_count: u64,
    grants: watch::Sender<Rc<Grants>>,
}

/// What one request asks for, checked again whenever the rules change.
struct Guard {
    grants: Option<GrantsWatch>,
    want: Option<Want>,
}

impl Guard {
    fn new(grants: Option<GrantsWatch>, want: Option<Want>) -> Guard {
        Guard { grants, want }
    }

    fn allowed_now(&self) -> bool {
        match (&self.grants, &self.want) {
            (Some(grants), Some(want)) => grants.borrow().allows(want),
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Resolves once the rules no longer allow the request; never for a
    /// session that is not checked.
    async fn lost(&mut self) {
        let Guard {
            grants: Some(grants),
            want: Some(want),
        } = self
        else {
            return std::future::pending().await;
        };
        loop {
            if grants.changed().await.is_err() {
                return std::future::pending().await;
            }
            if !grants.borrow().allows(want) {
                return;
            }
        }
    }
}

enum NamespaceChange {
    Published(Namespace),
    Withdrawn(Namespace),
}

/// One SUBSCRIBE_NAMESPACE.
struct Watcher {
    id: u64,
    prefix: Namespace,
    changes: mpsc::Sender<NamespaceChange>,
}

/// The tracks whose subscribers wait for a publisher, in the order that
/// puts the tracks of a namespace and all below it together, and how many
/// wait in each namespace, by a hash of the namespace as a device name
/// (`xx/acme/4711`), so a device that leaves is checked without a search.
/// Two names with one hash only cost a search, which compares names.
#[derive(Default)]
struct Waiting {
    tracks: BTreeSet<TrackName>,
    devices: HashMap<u64, u32>,
}

impl Waiting {
    /// The hash of a device name given as its fields, the same as of the
    /// name with its `/`.
    fn device<'a>(fields: impl Iterator<Item = &'a [u8]>) -> u64 {
        use std::hash::Hasher;
        let mut hasher = std::hash::DefaultHasher::new();
        for (index, field) in fields.enumerate() {
            if index > 0 {
                hasher.write(b"/");
            }
            hasher.write(field);
        }
        hasher.finish()
    }

    fn of(namespace: &Namespace) -> u64 {
        Waiting::device(namespace.fields().iter().map(Vec::as_slice))
    }

    fn insert(&mut self, name: TrackName) -> bool {
        let device = Waiting::of(&name.0);
        let new = self.tracks.insert(name);
        if new {
            *self.devices.entry(device).or_default() += 1;
        }
        new
    }

    fn remove(&mut self, name: &TrackName) -> bool {
        let removed = self.tracks.remove(name);
        if removed {
            let device = Waiting::of(&name.0);
            if let Some(count) = self.devices.get_mut(&device) {
                *count -= 1;
                if *count == 0 {
                    self.devices.remove(&device);
                }
            }
        }
        removed
    }

    fn contains(&self, name: &TrackName) -> bool {
        self.tracks.contains(name)
    }

    fn len(&self) -> usize {
        self.tracks.len()
    }

    fn iter(&self) -> impl Iterator<Item = &TrackName> {
        self.tracks.iter()
    }

    /// The tracks under a namespace.
    fn under<'a>(&'a self, namespace: &'a Namespace) -> impl Iterator<Item = &'a TrackName> {
        let from = (namespace.clone(), Vec::new());
        self.tracks
            .range(from..)
            .take_while(move |(waiting, _)| namespace.is_prefix_of(waiting))
    }

    /// Whether tracks may wait in the namespace that is this device's
    /// name.
    fn for_device(&self, device: &[u8]) -> bool {
        let hash = Waiting::device(device.split(|&byte| byte == b'/'));
        self.devices.contains_key(&hash)
    }
}

/// What a session has on the tracks: the tracks it carries, as
/// their source or a subscriber, and how many of them carry voice over
/// it, either way: calls, as opposed to tracks that only wait or carry
/// signals.
#[derive(Default)]
struct Load {
    tracks: HashSet<u64>,
    live: u32,
}

/// The sessions on one track: those it is carried over, and those its
/// voice passes over.
#[derive(Default, PartialEq, Debug)]
struct Footprint {
    carried: Vec<u64>,
    live: Vec<u64>,
}

impl Footprint {
    fn of(track: &Track) -> Footprint {
        let mut carried: Vec<u64> = track.source.into_iter().collect();
        let mut live = Vec::new();
        let voice = track.voice.is_some();
        if let Some((publisher, _)) = track.uplink.filter(|_| voice) {
            live.push(publisher);
            live.extend(track.source);
        }
        for subscriber in &track.subscribers {
            carried.push(subscriber.session_id);
            if subscriber.live && voice {
                live.push(subscriber.session_id);
            }
        }
        carried.sort_unstable();
        carried.dedup();
        live.sort_unstable();
        live.dedup();
        Footprint { carried, live }
    }
}

/// Every session's load, kept as tracks change, so nothing ever scans the
/// tracks to learn it.
#[derive(Default)]
struct Ledger {
    sessions: HashMap<u64, Load>,
    /// The sessions voice passes over now: as many as the calls.
    in_calls: HashSet<u64>,
}

impl Ledger {
    fn apply(&mut self, id: u64, before: &Footprint, after: &Footprint) {
        for session in &before.carried {
            if after.carried.binary_search(session).is_err() {
                self.sessions
                    .entry(*session)
                    .or_default()
                    .tracks
                    .remove(&id);
            }
        }
        for session in &after.carried {
            if before.carried.binary_search(session).is_err() {
                self.sessions.entry(*session).or_default().tracks.insert(id);
            }
        }
        for session in &before.live {
            if after.live.binary_search(session).is_err() {
                let load = self.sessions.entry(*session).or_default();
                load.live -= 1;
                if load.live == 0 {
                    self.in_calls.remove(session);
                }
            }
        }
        for session in &after.live {
            if before.live.binary_search(session).is_err() {
                let load = self.sessions.entry(*session).or_default();
                load.live += 1;
                if load.live == 1 {
                    self.in_calls.insert(*session);
                }
            }
        }
        for session in before.carried.iter().chain(&before.live) {
            let idle = self
                .sessions
                .get(session)
                .is_some_and(|load| load.tracks.is_empty() && load.live == 0);
            if idle {
                self.sessions.remove(session);
            }
        }
    }

    fn carries(&self, session_id: u64) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|load| !load.tracks.is_empty())
    }

    fn in_call(&self, session_id: u64) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|load| load.live > 0)
    }

    /// The tracks a session carries.
    fn tracks_of(&self, session_id: u64) -> Vec<u64> {
        self.sessions
            .get(&session_id)
            .map(|load| load.tracks.iter().copied().collect())
            .unwrap_or_default()
    }
}

/// The tracks, with the ledger of what each session has on them. A track
/// is changed only through `get_mut`, whose guard brings the ledger up to
/// date when it is dropped.
#[derive(Default)]
struct Tracks {
    map: HashMap<u64, Track>,
    ledger: Ledger,
    /// The tracks voice passes on, to find those it stopped on.
    voiced: HashSet<u64>,
    /// When they were last looked at.
    voice_checked: Option<Instant>,
}

impl Tracks {
    fn get(&self, id: &u64) -> Option<&Track> {
        self.map.get(id)
    }

    fn get_mut(&mut self, id: &u64) -> Option<TrackMut<'_>> {
        let before = Footprint::of(self.map.get(id)?);
        Some(TrackMut {
            id: *id,
            tracks: self,
            before,
        })
    }

    fn insert(&mut self, id: u64, track: Track) {
        let after = Footprint::of(&track);
        self.map.insert(id, track);
        self.ledger.apply(id, &Footprint::default(), &after);
        self.verify();
    }

    fn remove(&mut self, id: &u64) -> Option<Track> {
        let track = self.map.remove(id)?;
        self.voiced.remove(id);
        self.ledger
            .apply(*id, &Footprint::of(&track), &Footprint::default());
        self.verify();
        Some(track)
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn iter(&self) -> impl Iterator<Item = (&u64, &Track)> {
        self.map.iter()
    }

    /// Takes or drops an object at `at` on `uplink` (`Track::take`), the
    /// first on the track's incoming uplink switching it over; gives the
    /// track to pass the object on. The track's source, uplink and
    /// subscribers must not be changed through it.
    fn take(&mut self, id: u64, uplink: (u64, u64), at: Location) -> Option<(bool, &mut Track)> {
        // One lookup per object; the ledger is brought up to date by hand
        // in the rare case that the object switches the track over.
        let track = self.map.get_mut(&id)?;
        if track.incoming == Some(uplink) {
            let before = Footprint::of(track);
            track.switch(Some(at));
            let after = Footprint::of(track);
            if after != before {
                self.ledger.apply(id, &before, &after);
            }
        }
        // A track that switched before its new uplink brought anything
        // (`QUIET_SWITCH`): the first object there tells where the old one
        // stops, as at a switch.
        if let Some(retired) = &mut track.retired {
            if retired.from.is_none() && track.uplink == Some(uplink) {
                retired.from = Some(at);
            }
        }
        Some((track.take(uplink, at), track))
    }

    /// Voice began to pass on a track: it carries a call, over its
    /// publisher, its source and its subscribers.
    fn voice_began(&mut self, id: u64) {
        let Some(track) = self.map.get_mut(&id) else {
            return;
        };
        if track.voice.is_some() {
            return;
        }
        let before = Footprint::of(track);
        track.voice = Some(Voice {
            heard: 0,
            seen: 0,
            since: Instant::now(),
        });
        let after = Footprint::of(track);
        self.ledger.apply(id, &before, &after);
        self.voiced.insert(id);
        self.verify();
    }

    /// Ends the calls of the tracks no voice passed on for
    /// `VOICE_QUIET`; looks at most every `VOICE_CHECK`, and only at the
    /// tracks with voice.
    fn voice_stopped(&mut self, now: Instant) {
        if self
            .voice_checked
            .is_some_and(|at| now.saturating_duration_since(at) < VOICE_CHECK)
        {
            return;
        }
        self.voice_checked = Some(now);
        let (map, ledger) = (&mut self.map, &mut self.ledger);
        let mut ended = false;
        self.voiced.retain(|id| {
            let Some(track) = map.get_mut(id) else {
                return false;
            };
            let Some(voice) = &mut track.voice else {
                return false;
            };
            if voice.heard != voice.seen {
                voice.seen = voice.heard;
                voice.since = now;
                return true;
            }
            if now.saturating_duration_since(voice.since) < VOICE_QUIET {
                return true;
            }
            let before = Footprint::of(track);
            track.voice = None;
            ledger.apply(*id, &before, &Footprint::of(track));
            ended = true;
            false
        });
        if ended {
            self.verify();
        }
    }

    /// Raises the largest location the track has seen.
    fn saw(&mut self, id: u64, at: Location) {
        if let Some(track) = self.map.get_mut(&id) {
            if track.largest < Some(at) {
                track.largest = Some(at);
            }
        }
    }

    /// In debug builds, as in tests and the chaos test, the ledger is
    /// checked against the tracks after every change.
    fn verify(&self) {
        #[cfg(debug_assertions)]
        {
            let mut expected = Ledger::default();
            for (id, track) in &self.map {
                expected.apply(*id, &Footprint::default(), &Footprint::of(track));
            }
            let view = |ledger: &Ledger| -> BTreeMap<u64, (BTreeSet<u64>, u32)> {
                ledger
                    .sessions
                    .iter()
                    .map(|(session, load)| {
                        (*session, (load.tracks.iter().copied().collect(), load.live))
                    })
                    .collect()
            };
            assert_eq!(view(&self.ledger), view(&expected), "the ledger lost track");
            assert_eq!(
                self.ledger.in_calls, expected.in_calls,
                "the ledger lost a call"
            );
        }
    }
}

/// A track being changed; the ledger follows when it is dropped.
struct TrackMut<'a> {
    id: u64,
    tracks: &'a mut Tracks,
    before: Footprint,
}

impl std::ops::Deref for TrackMut<'_> {
    type Target = Track;
    fn deref(&self) -> &Track {
        self.tracks
            .map
            .get(&self.id)
            .expect("a guarded track stays")
    }
}

impl std::ops::DerefMut for TrackMut<'_> {
    fn deref_mut(&mut self) -> &mut Track {
        self.tracks
            .map
            .get_mut(&self.id)
            .expect("a guarded track stays")
    }
}

impl Drop for TrackMut<'_> {
    fn drop(&mut self) {
        let track: &mut Track = self;
        let held = !track.subscribers.is_empty()
            && track.subscribers.iter().all(|subscriber| subscriber.paused);
        if held != track.held {
            track.held = held;
            if let Some(changed) = &track.held_changed {
                changed.notify_waiters();
            }
        }
        let after = Footprint::of(self);
        if after != self.before {
            self.tracks.ledger.apply(self.id, &self.before, &after);
        }
        self.tracks.verify();
    }
}

#[derive(Default)]
struct State {
    next_id: u64,
    /// Who announced which namespace, the latest last.
    published: BTreeMap<Namespace, Vec<Publisher>>,
    tracks: Tracks,
    by_name: HashMap<TrackName, u64>,
    /// (publisher session, its Track Alias) to our track.
    uplinks: HashMap<(u64, u64), u64>,
    /// The tracks whose subscribers wait for a publisher.
    waiting: Waiting,
    watchers: Vec<Watcher>,
    track_watchers: Vec<TrackWatcher>,
}

impl State {
    fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The publisher for a namespace: the longest prefix of it announced by a
    /// session that is open, and among its announcers the latest; `but` only
    /// if there is no other.
    fn publisher_for(&self, namespace: &Namespace, but: Option<u64>) -> Option<(u64, Session)> {
        let fields = namespace.fields();
        (1..=fields.len()).rev().find_map(|length| {
            let prefix = Namespace(fields[..length].to_vec());
            let open =
                |publisher: &&Publisher| publisher.session.connection().close_reason().is_none();
            let mut publishers = self.published.get(&prefix)?.iter().rev().filter(open);
            let latest = publishers.next()?;
            let publisher = match but {
                Some(but) if latest.session_id == but => publishers
                    .find(|publisher| publisher.session_id != but)
                    .unwrap_or(latest),
                _ => latest,
            };
            Some((publisher.session_id, publisher.session.clone()))
        })
    }

    fn remove_track(&mut self, id: u64) -> Option<Track> {
        let track = self.tracks.remove(&id)?;
        self.by_name.remove(&track.name);
        self.waiting.remove(&track.name);
        let retired = track.retired.as_ref().map(|retired| retired.uplink);
        for uplink in [track.uplink, track.incoming, retired]
            .into_iter()
            .flatten()
        {
            self.uplinks.remove(&uplink);
        }
        Some(track)
    }

    fn add_track(&mut self, name: TrackName, status: Status) -> u64 {
        let id = self.next_id();
        self.by_name.insert(name.clone(), id);
        self.tracks.insert(
            id,
            Track {
                name,
                status: watch::channel(status).0,
                cancel: Rc::new(Notify::new()),
                ready: Rc::new(Notify::new()),
                uplink: None,
                largest: None,
                subscribers: Vec::new(),
                offers: 0,
                datagram_wait: u32::MAX,
                source: None,
                wait: None,
                until: None,
                search: None,
                incoming: None,
                moving: None,
                retired: None,
                left: None,
                voice: None,
                follows: None,
                held: false,
                held_changed: None,
            },
        );
        id
    }

    /// The sessions that asked for the tracks of this namespace with
    /// SUBSCRIBE_TRACKS, without the track's publisher and without those
    /// that are subscribed already (3.6). A track from a peer or the relay
    /// above goes to no peer: each peer asks every other for itself.
    /// Watches of a session that gets it through another are told so.
    fn targets(&self, track_id: u64, publisher_id: u64, routed: bool) -> Vec<Target> {
        let Some(track) = self.tracks.get(&track_id) else {
            return Vec::new();
        };
        self.track_watchers
            .iter()
            .filter(|watcher| {
                watcher.session_id != publisher_id
                    && !(routed && watcher.routes)
                    && watcher.wants(&track.name)
                    && !track
                        .subscribers
                        .iter()
                        .any(|subscriber| subscriber.session_id == watcher.session_id)
            })
            .filter(|watcher| {
                let twice = self.has_earlier_watch(watcher, &track.name);
                if twice {
                    watcher.skips.tell(track.name.clone());
                }
                !twice
            })
            .map(|watcher| Target {
                session_id: watcher.session_id,
                session: watcher.session.clone(),
                asked: watcher.asked.clone(),
                skips: Some(watcher.skips.clone()),
                grants: watcher.grants.clone(),
                answered: None,
            })
            .collect()
    }

    /// Whether a watch its session opened before wants this track too.
    fn has_earlier_watch(&self, watcher: &TrackWatcher, name: &TrackName) -> bool {
        watcher.overlaps
            && self
                .track_watchers
                .iter()
                .take_while(|other| other.id != watcher.id)
                .any(|other| other.session_id == watcher.session_id && other.wants(name))
    }

    /// What this relay's sessions ask for with SUBSCRIBE_TRACKS, as it is
    /// asked of the relay above and of the peer core relays: the fewest
    /// prefixes that hold every watch, each with a track name only where
    /// every watch under it asks that prefix and that name. Watches of the
    /// relay above and of peers are left out, so nothing goes round. Watches
    /// asked upward as they are would overlap, and a track be offered for
    /// the one and skipped for the other.
    fn cover(&self) -> Cover {
        cover_of(
            self.track_watchers
                .iter()
                .filter(|watcher| !watcher.routes)
                .map(|watcher| (&watcher.prefix, &watcher.name))
                .collect(),
        )
    }

    /// Tells the namespace subscribers whose prefix matches. One that
    /// cannot take the change is dropped, and its task resets its stream.
    fn notify(&mut self, namespace: &Namespace, published: bool) {
        self.watchers.retain(|watcher| {
            let Some(suffix) = namespace.suffix_after(&watcher.prefix) else {
                return true;
            };
            let change = if published {
                NamespaceChange::Published(suffix)
            } else {
                NamespaceChange::Withdrawn(suffix)
            };
            watcher.changes.try_send(change).is_ok()
        });
    }
}

/// How a core relay finds a device that is not here: the location
/// service, and the other core relays by name.
pub struct Locator {
    pub lookups: moqt_location::lookup::LookupClient,
    /// Where this relay reaches itself, if it runs a relay per core: each
    /// core is a peer of the others. Tried before the addresses the
    /// location servers have of it.
    pub own: Option<SocketAddr>,
    /// The endpoint and configuration links to peers are made with: one of
    /// IPv6 reaches IPv4 addresses too, not the other way round.
    pub endpoint: quinn::Endpoint,
    pub config: quinn::ClientConfig,
    /// The name every peer is reached by where certificates are not
    /// checked. Where they are, each peer is reached by its own
    /// name as a core relay, `c2.core-relay.relay-net`, and its
    /// certificate must name it so.
    pub server_name: String,
    /// What crosses between regions: watches of what lies under these
    /// prefixes are asked of the core relays of every region, all others of
    /// this region's only.
    pub across: Vec<Namespace>,
}

/// A flag others can wait on.
struct Flag(watch::Sender<bool>);

impl Default for Flag {
    fn default() -> Flag {
        Flag(watch::channel(false).0)
    }
}

/// What a relay asks of others for its sessions' watches, for its
/// holders to follow.
struct Covered(watch::Sender<Rc<Cover>>);

impl Default for Covered {
    fn default() -> Covered {
        Covered(watch::channel(Rc::default()).0)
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

/// A relay above as a director's answer names it: its name and core.
type Named = (String, Option<u64>);

/// One link the relay holds.
struct LinkSlot {
    /// The link's number, for as long as it is held: links taken from the
    /// directors come and go.
    id: u64,
    name: String,
    /// The relay above: its address and the name its certificate gives.
    above: (SocketAddr, String),
    session: Option<(u64, Session)>,
    health: Health,
    /// For a link a director's answer named, the relay above as named
    /// there: its name and core. `None` for a link given.
    named: Option<Named>,
    /// Let go: once its session ends, it is not connected again.
    retired: bool,
    /// The task that holds it.
    task: Option<tokio::task::AbortHandle>,
}

impl LinkSlot {
    /// Whether this is the link of the session `active`; none is of none.
    fn is_of(&self, active: Option<u64>) -> bool {
        let held = self.session.as_ref().map(|(id, _)| *id);
        held.is_some() && held == active
    }

    /// The link's session, if it can take on what another link carries:
    /// open, and not told GOAWAY, after which it refuses every new request.
    fn open(&self) -> Option<&(u64, Session)> {
        self.session.as_ref().filter(|(_, session)| {
            session.connection().close_reason().is_none() && session.goaway().is_none()
        })
    }
}

/// The relay's location-update track.
struct Locations {
    feed: moqt_location::Feed,
    name: String,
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
    /// The links to peers just made, for [`serve_peers`].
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
    /// for the end of its track ([`Arrivals`]).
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
    /// under last ([`take_feed_below`]).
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

/// Whole milliseconds, as REACH carries them.
fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// Whether the path up reaches the core, and what the relay told below.
#[derive(Default)]
struct ReachState {
    /// We told below that we are cut off.
    told_cut: bool,
    /// When what we told last changed.
    told_at: Option<tokio::time::Instant>,
    /// The path up has been broken since then, counted from the break.
    broken_since: Option<tokio::time::Instant>,
    /// The path up has been good since then.
    good_since: Option<tokio::time::Instant>,
}

/// A relay below whose certificate was checked.
struct Scoped {
    name: String,
    session: Session,
    certificate: Serving,
    limited: watch::Sender<Rc<Limited>>,
    grants: watch::Sender<Rc<Grants>>,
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

    /// A relay that publishes its devices' arrivals and departures on its
    /// location-update track, under its name.
    pub fn with_locations(limits: Limits, name: &str) -> Relay {
        Relay {
            hub: Rc::new(Hub {
                limits,
                locations: Some(Locations {
                    feed: moqt_location::Feed::new(),
                    name: name.to_string(),
                }),
                ..Hub::default()
            }),
        }
        .following_departures()
    }

    /// Tracks waiting here for a device that left are looked for anew.
    fn following_departures(self) -> Relay {
        if let Some(locations) = &self.hub.locations {
            let hub = Rc::downgrade(&self.hub);
            locations.feed.on_departure(move |device| {
                if let Some(hub) = hub.upgrade() {
                    hub.device_left(device);
                }
            });
        }
        self
    }

    /// A relay that publishes its devices' locations under its name, and
    /// takes a session as a device only with a certificate. Its
    /// endpoint must use `moqt_quic::device_server_config`, which checks
    /// the certificate against the device issuer.
    pub fn with_device_certificates(limits: Limits, name: &str) -> Relay {
        Relay {
            hub: Rc::new(Hub {
                limits,
                locations: Some(Locations {
                    feed: moqt_location::Feed::new(),
                    name: name.to_string(),
                }),
                checking: true,
                ..Hub::default()
            }),
        }
        .following_departures()
    }

    /// Pushes the location-update track to each location server, through
    /// `endpoint` with `config`, connecting again whenever a push ends, and
    /// tells them the `addresses` others reach this relay at.
    /// Does nothing for a relay without a name. Must run inside
    /// a `tokio::task::LocalSet`.
    pub fn push_locations(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        servers: &[SocketAddr],
        server_name: &str,
        addresses: Addresses,
    ) {
        let Some(locations) = &self.hub.locations else {
            return;
        };
        // Each core of a server with several pushes its own.
        let core = self
            .hub
            .register
            .borrow()
            .as_ref()
            .map(cores::CoreRegister::core);
        let relay = moqt_location::CoreRelay {
            name: locations.name.clone(),
            core,
            addresses,
        };
        for &address in servers {
            // A weak handle: the task is the hub's own.
            let hub = Rc::downgrade(&self.hub);
            self.hub.keep(spawn_local(moqt_location::push_to(
                locations.feed.clone(),
                relay.clone(),
                endpoint.clone(),
                config.clone(),
                address,
                server_name.to_string(),
                move |relays| {
                    if let Some(hub) = hub.upgrade() {
                        hub.named.borrow_mut().insert(address, relays);
                        hub.repeat_to_peers();
                    }
                },
            )));
        }
    }

    /// Reports this core's state to each director, through `endpoint`,
    /// connecting again whenever a report ends
    /// (`director::report::Reports`): to each of `directors`, by its full
    /// name, which its certificate must name, and its address, with
    /// `config`; with `lookup`, to every address its DNS name has,
    /// looked up again every `lookup.every`, taking any director of the
    /// network there; and to every director these tell it of, checked with
    /// `config` by the name they give. Must run inside a
    /// `tokio::task::LocalSet`, on this core's thread: the CPU it reports
    /// is that thread's.
    pub fn push_state(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        directors: &[(String, SocketAddr)],
        lookup: Option<&Lookup>,
        reporting: &Reporting,
    ) {
        let (core, cores) = match self.hub.register.borrow().as_ref() {
            Some(register) => (
                Some(register.core()),
                u8::try_from(register.cores()).unwrap_or(u8::MAX),
            ),
            None => (None, 1),
        };
        // A weak handle: the tasks are the hub's own, kept until they end.
        let hub = Rc::downgrade(&self.hub);
        let about = reporting.clone();
        let (reports, follow) = director::report::Reports::new(
            core,
            reporting.every,
            endpoint,
            config.clone(),
            reporting.forget_after,
            move || Box::new(reporter(hub.clone(), about.clone(), cores)),
        );
        let hub = Rc::downgrade(&self.hub);
        let grouping = reporting.times.grouping;
        reports.report_times(director::report::TimesSource {
            every: reporting.times.every,
            full_every: reporting.times.full_every,
            take: Box::new(move || match hub.upgrade() {
                Some(hub) => hub.network_times(grouping),
                None => Vec::new(),
            }),
        });
        *self.hub.directors.borrow_mut() = Some(reports.held_changes());
        self.hub.keep(spawn_local(follow));
        for (name, address) in directors {
            self.hub.keep(spawn_local(reports.to(
                *address,
                name.clone(),
                config.clone(),
            )));
        }
        if let Some(lookup) = lookup {
            self.hub
                .keep(spawn_local(look_up_directors(reports, lookup.clone())));
        }
    }

    /// This core's connections from below, devices and relays, grouped by
    /// network with their round-trip times, as the directors are told
    /// ([`director::times::group`]).
    pub fn network_times(
        &self,
        grouping: director::times::Grouping,
    ) -> Vec<director::times::NetworkTime> {
        self.hub.network_times(grouping)
    }

    /// Pushes the location-update track on one established session to a
    /// location server, until it ends.
    pub async fn push_locations_on(&self, session: &Session) -> Result<(), Error> {
        match &self.hub.locations {
            Some(locations) => locations.feed.push(session, &locations.name).await,
            None => Ok(()),
        }
    }

    /// Replaces the rules on the name tree. Every verified device
    /// gets its grants again, and each of its running requests that the
    /// new rules no longer allow is ended. Returns the devices updated.
    pub fn set_rules(&self, rules: Rules) -> usize {
        let hub = &self.hub;
        *hub.rules.borrow_mut() = Rc::new(rules);
        let rules = hub.rules.borrow().clone();
        let ruled = hub.ruled.borrow();
        for (device, ruled) in ruled.iter() {
            ruled.grants.send_replace(Rc::new(rules.grants(device)));
        }
        ruled.len()
    }

    /// Replaces the file that narrows what relays below may serve. A relay below whose limits the new file takes anything away
    /// from is closed: it links up again at once, and what it holds is
    /// checked afresh. One the file only widens again keeps its session.
    /// Returns the relays closed.
    pub fn set_relay_scopes(&self, scopes: RelayScopes) -> usize {
        let hub = &self.hub;
        *hub.relay_scopes.borrow_mut() = Rc::new(scopes);
        let scopes = hub.relay_scopes.borrow().clone();
        let mut closed = 0;
        for scoped in hub.scoped.borrow().values() {
            let new = scopes.limit(&scoped.name, scoped.certificate.clone());
            let old = scoped.limited.borrow().clone();
            if *old == new {
                continue;
            }
            let narrowed = match (&old.file, &new.file) {
                (_, None) => false,
                (None, Some(file)) => !scoped.certificate.within(file),
                (Some(old), Some(file)) => !old.within(file),
            };
            if narrowed {
                scoped
                    .session
                    .close(session_error::UNAUTHORIZED, "what it may serve narrowed");
                closed += 1;
            } else {
                scoped.grants.send_replace(Rc::new(new.grants()));
                scoped.limited.send_replace(Rc::new(new));
            }
        }
        closed
    }

    /// Opens the session to the relay above and serves it until it
    /// ends: subscriptions no local session can serve go up, publications
    /// and announcements are repeated up, and what comes down is passed on.
    /// Returns when the session ends; connecting again is the caller's.
    /// Must run inside a `tokio::task::LocalSet`.
    pub async fn connect_upstream(
        &self,
        endpoint: &quinn::Endpoint,
        config: quinn::ClientConfig,
        address: SocketAddr,
        server_name: &str,
    ) -> Result<(), Error> {
        self.hub.begin_passing();
        let connection = endpoint
            .connect_with(config, address, server_name)
            .map_err(|error| Error::Closed(error.to_string()))?
            .await
            .map_err(|error| Error::Closed(error.to_string()))?;
        if self.hub.checking && !is_server(&connection, server_name, ABOVE) {
            connection.close(0u32.into(), b"not the relay named");
            return Err(Error::Closed("not the relay named".to_string()));
        }
        let mut options = vec![implementation_option()];
        // Named, it tells the relay above who it is, which enters it as a
        // relay below in its location feed.
        if let Some(locations) = &self.hub.locations {
            let count = moqt_location::next_connect_count(0);
            options.extend(moqt_location::relay_options(
                locations.name.as_bytes(),
                count,
            ));
        }
        let session = Session::start(connection, Role::Client, options).await?;
        let hub = &self.hub;
        let session_id = hub.state.borrow_mut().next_id();
        hub.link_sessions
            .borrow_mut()
            .insert(session_id, session.clone());
        hub.activate(session_id, &session);
        run_session(hub, session_id, &session, None, false).await;
        hub.link_lost(session_id);
        Ok(())
    }

    /// Holds several links upward, each connected again
    /// whenever it drops: the first up becomes the relay above, the others
    /// stand by, and the relay hops between them by `rules`
    /// ([`links`]). Must run inside a `tokio::task::LocalSet`.
    pub fn hold_links(&self, links: Vec<Link>, rules: HopRules) {
        let hub = &self.hub;
        hub.begin_passing();
        let rules = Rc::new(rules);
        *hub.hop_rules.borrow_mut() = rules.clone();
        for link in links {
            hub.add_link(link, None, None);
        }
        hub.keep(spawn_local(judge_links(hub.clone(), rules)));
    }

    /// Takes the links upward from the directors ([`Directed`]): asks one
    /// at start, every `every`, and at once when the path up is lost with
    /// no other route; races the relays the answer names, the first up
    /// carrying everything and the next standing by, and moves make before
    /// break to a relay shorter by `better_by` ([`links::choose`]). The
    /// links given in `fallback` are held while no director has answered
    /// and no link is up. Holds no session at a director, and reports
    /// nothing to it. Must run inside a `tokio::task::LocalSet`.
    pub fn take_links_from_directors(&self, directed: Directed, rules: HopRules) {
        let hub = &self.hub;
        hub.begin_passing();
        let rules = Rc::new(rules);
        *hub.hop_rules.borrow_mut() = rules.clone();
        hub.keep(spawn_local(judge_links(hub.clone(), rules.clone())));
        hub.keep(spawn_local(take_directed(hub.clone(), directed, rules)));
    }

    /// The links held, as the relay sees them now.
    pub fn links(&self) -> Vec<LinkStatus> {
        let active = self.hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        self.hub
            .links
            .borrow()
            .iter()
            .map(|slot| LinkStatus {
                name: slot.name.clone(),
                up: slot.session.is_some(),
                active: slot
                    .session
                    .as_ref()
                    .is_some_and(|(id, _)| Some(*id) == active),
                rtt: slot.health.rtt,
                min_rtt: slot.health.min_rtt,
                loss: slot.health.loss,
                degrading: slot.health.degrading,
                sent: slot.session.as_ref().map_or(0, |(_, session)| {
                    session.connection().stats().udp_tx.datagrams
                }),
            })
            .collect()
    }

    /// The relay above that the active link goes to: its address and the
    /// name its certificate gives, as the link was given or a director
    /// named it. `None` while no link carries. A relay below renews its
    /// certificate there, whichever it is at the time.
    pub fn linked_above(&self) -> Option<(SocketAddr, String)> {
        let active = self.hub.upstream.borrow().as_ref().map(|(id, _)| *id)?;
        self.hub
            .links
            .borrow()
            .iter()
            .find(|slot| slot.is_of(Some(active)))
            .map(|slot| slot.above.clone())
    }

    /// Hops to the link named, make before break, whatever its health, as
    /// for draining a path. Returns false if it is not up, or a hop is
    /// under way.
    pub fn hop_to(&self, name: &str) -> bool {
        let hub = &self.hub;
        let to = hub
            .links
            .borrow()
            .iter()
            .find(|slot| slot.name == name)
            // Not one closed whose link loop has not noticed yet.
            .and_then(|slot| slot.open().cloned());
        let Some(to) = to else {
            return false;
        };
        if hub.hopping.get() {
            return false;
        }
        hub.hopping.set(true);
        let settle = hub.hop_rules.borrow().settle;
        spawn_local(hub.clone().hop(to, settle));
        true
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

    /// Lets this core relay find devices elsewhere, and repeat the
    /// watches of its sessions to the other core relays.
    pub fn set_locator(&self, locator: Locator) {
        let hub = &self.hub;
        let first = hub.locator.replace(Some(Rc::new(locator))).is_none();
        if first {
            let (linked, links) = mpsc::unbounded_channel();
            *hub.peers_linked.borrow_mut() = Some(linked);
            hub.begin_passing();
            hub.keep(spawn_local(serve_peers(hub.clone(), links)));
            hub.keep(spawn_local(follow_from_silent(hub.clone())));
        }
        hub.cover_changed();
        hub.repeat_to_peers();
    }

    /// Closes the session to the relay above, as for draining or a test of
    /// a break. Tracks that wait above wait here again.
    pub fn close_upstream(&self) {
        if let Some((_, above)) = self.hub.upstream.borrow().as_ref() {
            above.close(session_error::NO_ERROR, "closed below");
        }
    }

    /// Closes the session of the link named, active or not, as for a test
    /// of a break. Returns false if the link is not up.
    pub fn close_link(&self, name: &str) -> bool {
        let links = self.hub.links.borrow();
        let session = links
            .iter()
            .find(|slot| slot.name == name)
            .and_then(|slot| slot.session.as_ref());
        match session {
            Some((_, session)) => {
                session.close(session_error::NO_ERROR, "closed below");
                true
            }
            None => false,
        }
    }

    /// Whether the session to the relay above is up.
    pub fn upstream_connected(&self) -> bool {
        self.hub.upstream.borrow().is_some()
    }

    /// Accepts sessions on the endpoint until it is closed. Must run inside
    /// a `tokio::task::LocalSet`. The endpoint's server configuration comes
    /// from `moqt_quic::server_config`, so only the MoQT ALPN is accepted.
    pub async fn serve(&self, endpoint: quinn::Endpoint) {
        self.hub.begin_passing();
        let mut stopped = self.hub.stopped.0.subscribe();
        loop {
            tokio::select! {
                incoming = endpoint.accept() => match incoming {
                    // Past the handshakes in progress, a connection is
                    // refused before any handshake work: in a storm the
                    // relay finishes what it takes, and the rest go back
                    // to their wait at once.
                    Some(incoming) if self.hub.handshakes.get() >= self.hub.limits.handshakes_max => {
                        add(&self.hub.handshakes_refused, 1);
                        incoming.refuse();
                    }
                    // So is one faster than the handshakes a second: the
                    // calls carried here keep their share of the relay's
                    // time while a storm comes in.
                    Some(incoming) if !self.hub.paced() => {
                        add(&self.hub.handshakes_paced, 1);
                        incoming.refuse();
                    }
                    Some(incoming) => {
                        // Taken before the spawn, so the session's task
                        // holds a connecting handshake, not the whole
                        // incoming connection. One that cannot be taken
                        // now ends here: nothing is spawned, nothing counted.
                        let Ok(connecting) = incoming.accept() else {
                            continue;
                        };
                        let place = Handshake::begin(&self.hub);
                        spawn_local(session(self.hub.clone(), connecting, place));
                    }
                    None => return,
                },
                _ = stopped.wait_for(|stopped| *stopped) => {
                    // Every session on the endpoint ends with it.
                    endpoint.close(
                        quinn::VarInt::from_u32(session_error::NO_ERROR as u32),
                        b"relay shutting down",
                    );
                    return;
                }
            }
        }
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

    /// Lets this core ask the directors it reports to
    /// ([`Relay::push_state`]) where to send its devices when it drains,
    /// with `config` (`director::ask::client_config`, the directors'
    /// names checked).
    pub fn ask_directors_when_draining(&self, config: quinn::ClientConfig) {
        *self.hub.drain_asking.borrow_mut() = Some(config);
    }

    /// Drains the relay, as before maintenance or after a core's fault.
    /// First it asks a director where to send its devices, if it may
    /// ([`Relay::ask_directors_when_draining`]): the relays the answer
    /// names, as a relay lives long and what it was given at its start may
    /// no longer be there; with no answer, `plan.elsewhere`; with neither,
    /// it sends no one and returns at once. Then new devices are sent
    /// there by GOAWAY, to each relay in turn; relays below are
    /// told GOAWAY too, and one with another link hops there, make before
    /// break; idle devices are sent away, at most `plan.per_second` a
    /// second, so they do not arrive elsewhere as a storm, every one of
    /// them however long it takes; a device in a call is left alone until
    /// the call is over, then sent away. Once every idle device has been
    /// told and `plan.within` is up, the asking included, the devices
    /// still in calls are sent away too, at half the pace: they move their
    /// calls make before break. A device still here past the GOAWAY
    /// timeout is closed. Returns once no device is left, and relays below
    /// that hop have had the time to; or once every idle device has been
    /// told and `plan.within` is up with no device in a call; or, with
    /// some, once they have gone or the GOAWAY timeout has passed since
    /// the last was told. The relay can then be shut down. Relays below
    /// that had no other link to go to still route through it, and
    /// devices still here, are counted.
    pub async fn drain(&self, plan: Drain) -> Drained {
        let hub = &self.hub;
        let deadline = tokio::time::Instant::now() + plan.within;
        // Said draining at once, so no director sends devices here
        // meanwhile; devices that come while it asks are taken.
        *hub.draining.borrow_mut() = Some(Rc::default());
        let mut to = tokio::time::timeout_at(deadline, ask_where_to_drain(hub))
            .await
            .unwrap_or_default();
        let named = !to.is_empty();
        if to.is_empty() && !plan.elsewhere.is_empty() {
            to = DrainTo::given(plan.elsewhere.clone());
        }
        let routing = || {
            let below: Vec<u64> = hub.relays_below.borrow().keys().copied().collect();
            below.into_iter().filter(|id| hub.carries(*id)).count()
        };
        if to.is_empty() {
            return Drained {
                devices: 0,
                in_calls: 0,
                relays_below: routing(),
                left: hub.devices.borrow().len() as u64,
                to: Vec::new(),
                named,
            };
        }
        *hub.draining.borrow_mut() = Some(Rc::new(to.clone()));
        let timeout = hub.limits.goaway_timeout;
        let timeout_ms = millis(timeout);
        let below: Vec<Session> = hub.relays_below.borrow().values().cloned().collect();
        for session in below {
            let elsewhere = hub.next_elsewhere(&session).unwrap_or_default();
            hub.send_away(session, elsewhere);
        }
        const TICK: Duration = Duration::from_millis(50);
        let per_tick = f64::from(plan.per_second.max(1)) * TICK.as_secs_f64();
        let mut credit = 0.0;
        let mut sent = 0;
        let mut in_calls_sent = 0;
        // Devices in the order they are sent away, each taken once; one in
        // a call, voice passing, waits aside until its call is over. A
        // tick costs what it sends and the calls, not every device.
        let mut queue: std::collections::VecDeque<u64> =
            hub.devices.borrow().keys().copied().collect();
        let mut aside: Vec<u64> = Vec::new();
        // Once `plan.within` is up: the devices sent away in calls, and
        // when the last was told.
        let mut evacuated: Option<Vec<u64>> = None;
        let mut last_told = None;
        loop {
            if hub.devices.borrow().is_empty() {
                break;
            }
            let now = tokio::time::Instant::now();
            let in_calls = hub.sessions_in_calls();
            if now >= deadline && evacuated.is_none() && queue.is_empty() {
                // Every idle device told and the time up: the calls go now.
                let devices = hub.devices.borrow();
                queue = aside
                    .drain(..)
                    .filter(|id| devices.contains_key(id))
                    .collect();
                evacuated = Some(queue.iter().copied().collect());
                // At the pace from their first tick: the credit saved up
                // while the calls ran would send twice as many at once.
                credit = 0.0;
            }
            if let Some(evacuated) = &evacuated {
                if queue.is_empty() {
                    let devices = hub.devices.borrow();
                    let gone = evacuated.iter().all(|id| !devices.contains_key(id));
                    if gone || last_told.is_none_or(|told| now >= told + timeout) {
                        break;
                    }
                }
            }
            // Devices in calls at half the pace: each moves its call, more
            // work where it goes than an idle device's arrival.
            let pace = if evacuated.is_some() {
                per_tick / 2.0
            } else {
                per_tick
            };
            credit = (credit + pace).min(pace.max(1.0) * 2.0);
            aside.retain(|id| {
                let calling = in_calls.contains(id);
                if !calling {
                    queue.push_front(*id);
                }
                calling
            });
            let mut picked: Vec<(u64, Session)> = Vec::new();
            while credit - picked.len() as f64 >= 1.0 {
                let Some(id) = queue.pop_front() else {
                    break;
                };
                let Some(session) = hub.devices.borrow().get(&id).cloned() else {
                    continue;
                };
                if evacuated.is_none() && in_calls.contains(&id) {
                    aside.push(id);
                    continue;
                }
                picked.push((id, session));
            }
            if evacuated.is_some() && !picked.is_empty() {
                last_told = Some(now + TICK);
                in_calls_sent += picked.len() as u64;
            }
            // Told one after another over the tick, so the relays named
            // take their handshakes as a stream: a tick's devices told at
            // once came as a burst, which cost calls voice in the tests.
            let count = picked.len() as u32;
            for (at, (_, session)) in picked.into_iter().enumerate() {
                credit -= 1.0;
                sent += 1;
                add(&hub.drained, 1);
                let elsewhere = hub.next_elsewhere(&session).unwrap_or_default();
                let after = TICK * at as u32 / count;
                hub.keep(spawn_local(async move {
                    tokio::time::sleep(after).await;
                    if session.send_goaway(&elsewhere, timeout_ms).await.is_err() {
                        return;
                    }
                    let stayed = tokio::time::timeout(timeout, session.closed()).await;
                    if stayed.is_err() {
                        session.close(session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
                    }
                }));
            }
            tokio::time::sleep(TICK).await;
        }
        // Relays below that hop away take a settle time and a drain; those
        // still carrying tracks through here after it had nowhere to go.
        let rules = hub.hop_rules.borrow().clone();
        let deadline = deadline.min(tokio::time::Instant::now() + rules.settle + rules.drain * 2);
        while routing() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(TICK).await;
        }
        Drained {
            devices: sent,
            in_calls: in_calls_sent,
            relays_below: routing(),
            left: hub.devices.borrow().len() as u64,
            to: to.all(),
            named,
        }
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

/// The bytes of a datagram to send, built in `scratch`, the core's buffer.
/// Copied out at their exact size, they take one allocation: bytes taken
/// over from a vector with room to spare would take another for their
/// count of owners.
fn rewrite(scratch: &mut Vec<u8>, object: ObjectDatagram<'_>) -> Result<Bytes, moqt::Error> {
    scratch.clear();
    object.encode(scratch)?;
    Ok(Bytes::copy_from_slice(scratch))
}

impl Hub {
    /// Passes one datagram from a publisher to the track's subscribers. An
    /// error means the datagram broke the draft's rules: the publisher's
    /// session must close, and nothing was passed on (7.7).
    fn datagram(&self, session_id: u64, datagram: &[u8]) -> Result<(), moqt::Error> {
        let object = ObjectDatagram::decode(datagram)?;
        add(&self.datagrams_in, 1);
        let mut state = self.state.borrow_mut();
        let found = state
            .uplinks
            .get(&(session_id, object.track_alias))
            .copied();
        let at = Location {
            group: object.group,
            object: object.object,
        };
        // While the track moves, the same object may come both ways. Taken
        // without the ledger's guard: an object changes nobody's load.
        let taken =
            found.and_then(|id| state.tracks.take(id, (session_id, object.track_alias), at));
        let Some((taken, track)) = taken else {
            add(&self.datagrams_dropped, 1);
            return Ok(());
        };
        if !taken {
            add(&self.duplicates_dropped, 1);
            return Ok(());
        }
        if track.largest < Some(at) {
            track.largest = Some(at);
        }
        // Voice passes: one count, and the ledger only when it begins.
        let began = match &mut track.voice {
            Some(voice) => {
                voice.heard = voice.heard.wrapping_add(1);
                false
            }
            None => true,
        };
        // Every subscriber knows the track by our ID, so one rewrite
        // serves them all.
        let out = rewrite(
            &mut self.scratch.borrow_mut(),
            ObjectDatagram {
                track_alias: found.unwrap_or_default(),
                ..object
            },
        )?;
        let now = tokio::time::Instant::now().into_std();
        for subscriber in &track.subscribers {
            if subscriber.live && !subscriber.paused {
                let wait = subscriber.datagram_wait.min(track.datagram_wait);
                let drop_after = now + Duration::from_millis(wait.into());
                let sent = subscriber
                    .session
                    .send_datagram(out.clone(), Some(drop_after));
                match sent {
                    Ok(()) => add(&self.datagrams_out, 1),
                    Err(_) => add(&self.datagrams_dropped, 1),
                }
            }
        }
        if began {
            // A call began: a mobile relay wants its standby at once if
            // it runs over its link.
            let mut over: Vec<u64> = track
                .subscribers
                .iter()
                .map(|subscriber| subscriber.session_id)
                .collect();
            over.push(session_id);
            let id = found.expect("a track was found");
            state.tracks.voice_began(id);
            drop(state);
            for session in over {
                self.call_over(session);
            }
        }
        Ok(())
    }

    /// The relay above, for a request from `requester`; never for a request
    /// that came from above, and none while the relay above has told us
    /// GOAWAY, as it refuses every new request.
    fn upstream_for(&self, requester: u64) -> Option<(u64, Session)> {
        if self.link_sessions.borrow().contains_key(&requester) {
            return None;
        }
        self.upstream
            .borrow()
            .as_ref()
            .filter(|(id, above)| *id != requester && above.goaway().is_none())
            .cloned()
    }

    /// Adds a subscriber to a track, starting the track if it is new. With
    /// a `wait`, a track nobody publishes is kept until somebody does: here,
    /// or, with a relay above, there, as the subscription goes up.
    fn join(
        self: &Rc<Self>,
        name: TrackName,
        downstream: Downstream,
        wait: Duration,
    ) -> Result<(u64, watch::Receiver<Status>), RequestError> {
        let requester = downstream.session_id;
        let mut state = self.state.borrow_mut();
        // A peer looks for the device here only because the location
        // service named us; if it has left, the peer is sent away to look
        // again, not kept waiting where the device will not appear. So is
        // another relay whose answer we wait for ourselves: neither has the
        // track, and each would wait for the other. A peer may ask over
        // another session than ours to it, or through a third.
        let peer = self.peer_sessions.borrow().contains(&requester);
        let track = state.by_name.get(&name);
        let track = track.and_then(|id| state.tracks.get(id));
        let asked = track.filter(|track| track.uplink.is_none());
        let sent_away = state.publisher_for(&name.0, None).is_none()
            && match asked.and_then(|track| track.source) {
                Some(from) if self.routes_itself(from) => peer || from == requester,
                _ => {
                    let waits = track.is_none() || state.waiting.contains(&name);
                    peer && waits && !self.holds(&name.0)
                }
            };
        if sent_away {
            return Err(going_away());
        }
        let id = match state.by_name.get(&name) {
            Some(id) => *id,
            None => {
                let asked = state.publisher_for(&name.0, None).is_some()
                    || self.upstream_for(requester).is_some();
                if !asked && wait.is_zero() {
                    return Err(refusal(
                        request_error::DOES_NOT_EXIST,
                        "no publisher for this track",
                    ));
                }
                state.waiting.insert(name.clone());
                state.add_track(name, Status::Waiting)
            }
        };
        let status = {
            let mut track = state.tracks.get_mut(&id).expect("named tracks exist");
            let twice = track
                .subscribers
                .iter()
                .any(|other| other.session_id == requester);
            if twice {
                return Err(RequestError {
                    // Milliseconds plus one.
                    retry_interval: DUPLICATE_RETRY.as_millis() as u64 + 1,
                    ..refusal(
                        request_error::UNAVAILABLE,
                        "already subscribed to this track",
                    )
                });
            }
            track.subscribers.push(downstream);
            if !wait.is_zero() {
                track.wait = track.wait.max(Some(wait));
                track.until = track.until.max(Some(Instant::now() + wait));
            }
            track.status.subscribe()
        };
        drop(state);
        self.look(id, None, None);
        Ok((id, status))
    }

    /// Removes a subscriber. When the last one leaves that the track is kept
    /// for (`is_unwanted`), the track goes and its upstream subscription is
    /// cancelled; one sent after a device is kept for it instead
    /// (`Limits::follow_hold`). One sent after a device that others take too
    /// has its follower told all the same, as the one that left may have been
    /// the way to the device.
    fn leave(&self, track_id: u64, session_id: u64) {
        let mut state = self.state.borrow_mut();
        let (unwanted, follower) = {
            let Some(mut track) = state.tracks.get_mut(&track_id) else {
                return;
            };
            let before = track.subscribers.len();
            track
                .subscribers
                .retain(|subscriber| subscriber.session_id != session_id);
            let left = track.subscribers.len() < before;
            let unwanted = self.is_unwanted(&track);
            (unwanted, left.then(|| track.follows.clone()).flatten())
        };
        if unwanted && !kept_for_device(&state, track_id) {
            if let Some(track) = state.remove_track(track_id) {
                // A subscriber sent away meanwhile, still to be told, is
                // told GOING_AWAY, never that the track ended.
                track.status.send_replace(Status::Gone);
                track.cancel.notify_one();
            }
        } else if let Some(follower) = follower.filter(|_| !unwanted) {
            follower.notify_one();
        }
    }

    /// Removes the track and tells its subscribers how it ended.
    fn end(&self, track_id: u64, status: Status) {
        let removed = self.state.borrow_mut().remove_track(track_id);
        if let Some(track) = removed {
            track.status.send_replace(status);
        }
    }

    /// The track has a publisher now, with these properties.
    fn set_published(&self, track_id: u64, properties: Vec<KeyValue>) {
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&track_id) {
            let timeouts = properties.iter().filter_map(|property| match property {
                KeyValue::Int(kind, ms) if TIMEOUT_PROPERTIES.contains(kind) => Some(*ms),
                _ => None,
            });
            track.datagram_wait = datagram_wait(Duration::MAX, timeouts);
            track.status.send_replace(Status::Live(properties));
        }
    }

    /// Sends our PUBLISH for a track to each target, each in its own task.
    fn offer(self: &Rc<Self>, track_id: u64, properties: &[KeyValue], targets: Vec<Target>) {
        let name = {
            let mut state = self.state.borrow_mut();
            let Some(mut track) = state.tracks.get_mut(&track_id) else {
                return;
            };
            track.offers += targets.len() as u32;
            track.name.clone()
        };
        for target in targets {
            let offering = offer(
                self.clone(),
                track_id,
                name.clone(),
                properties.to_vec(),
                target,
            );
            spawn_local(offering);
        }
    }

    /// One of our PUBLISH requests was answered. Accepted, its session
    /// becomes a subscriber, unless the track is gone or the session is
    /// subscribed already. With nobody left to take the track, it goes.
    fn offer_answered(
        &self,
        track_id: u64,
        accepted: Option<Downstream>,
    ) -> Option<watch::Receiver<Status>> {
        let mut state = self.state.borrow_mut();
        let mut joined = None;
        let unwanted = {
            let mut track = state.tracks.get_mut(&track_id)?;
            track.offers -= 1;
            if let Some(downstream) = accepted {
                let twice = track
                    .subscribers
                    .iter()
                    .any(|other| other.session_id == downstream.session_id);
                if !twice {
                    track.subscribers.push(downstream);
                    track.ready.notify_one();
                    joined = Some(track.status.subscribe());
                }
            }
            self.is_unwanted(&track)
        };
        if unwanted && !kept_for_device(&state, track_id) {
            if let Some(track) = state.remove_track(track_id) {
                track.cancel.notify_one();
            }
        }
        joined
    }

    /// The refusal of a track that somebody else publishes; a relay is told
    /// so in a way that it can tell from others.
    fn taken_by_another(&self, session_id: u64) -> RequestError {
        let details = match self.relays(session_id) {
            true => vec![KeyValue::Int(TAKEN_DETAIL, 1)],
            false => Vec::new(),
        };
        RequestError {
            details,
            ..refusal(
                request_error::NOT_SUPPORTED,
                "track already has a publisher",
            )
        }
    }

    /// The relay below that the device of a namespace is reached through.
    fn relay_below_to(&self, namespace: &Namespace) -> Option<(u64, Session)> {
        let device = namespace.fields().join(&b'/');
        let through = self.locations.as_ref()?.feed.reached_through(&device)?;
        let below = self.relays_below.borrow().get(&through).cloned();
        below.map(|session| (through, session))
    }

    /// The properties of a track that `session_id` publishes, with its
    /// certified name where the track is not in its own namespace, so that
    /// every relay on the way knows whose it is. What a publisher says of
    /// that itself does not count; what a relay says is passed on. A session
    /// without such a name is known by this relay's and its number here.
    fn signed(
        &self,
        session_id: u64,
        namespace: &Namespace,
        mut properties: Vec<KeyValue>,
    ) -> Vec<KeyValue> {
        if self.relays(session_id) {
            return properties;
        }
        properties.retain(|property| property.kind() != PUBLISHER_PROPERTY);
        let (devices, servers) = (self.own_names.borrow(), self.renewal_paths.borrow());
        let name = match devices.get(&session_id).or(servers.get(&session_id)) {
            Some(own) if own.is_prefix_of(namespace) => return properties,
            Some(own) => own.fields().join(&b'/'),
            None => {
                let (relay, core) = self.own_place().unwrap_or_default();
                format!("?{relay}/{}/{session_id}", core.unwrap_or_default()).into_bytes()
            }
        };
        properties.push(KeyValue::Bytes(PUBLISHER_PROPERTY, name));
        properties
    }

    /// The properties of a track as a session is told them: who publishes it
    /// is between relays.
    fn told(&self, session_id: u64, mut properties: Vec<KeyValue>) -> Vec<KeyValue> {
        if !self.relays(session_id) {
            properties.retain(|property| property.kind() != PUBLISHER_PROPERTY);
        }
        properties
    }

    /// Whether a track has a publisher now other than the one that these
    /// properties name.
    fn has_another(&self, name: &TrackName, properties: &[KeyValue]) -> bool {
        let state = self.state.borrow();
        let id = state.by_name.get(name);
        id.and_then(|id| state.tracks.get(id))
            .is_some_and(|track| other_publisher(track, properties))
    }

    /// Whether a peer that watches here wants a track that is here, not from
    /// another peer, and that it does not have from here.
    fn peer_still_wants(&self, track_id: u64, session_id: u64) -> bool {
        let state = self.state.borrow();
        state.tracks.get(&track_id).is_some_and(|track| {
            let has = |subscriber: &Downstream| subscriber.session_id == session_id;
            let own = track
                .uplink
                .is_some_and(|(from, _)| !self.routes_itself(from));
            own && !track.subscribers.iter().any(has)
                && state.track_watchers.iter().any(|watcher| {
                    watcher.routes && watcher.session_id == session_id && watcher.wants(&track.name)
                })
        })
    }

    /// Whether a track is sent after its device by the follower told
    /// through `alone`.
    fn is_followed_by(&self, track_id: u64, alone: &Rc<Notify>) -> bool {
        let state = self.state.borrow();
        let track = state.tracks.get(&track_id);
        let follower = track.and_then(|track| track.follows.as_ref());
        follower.is_some_and(|follower| Rc::ptr_eq(follower, alone))
    }

    /// Whether a track exists and nobody takes it.
    fn is_alone(&self, track_id: u64) -> bool {
        let state = self.state.borrow();
        state
            .tracks
            .get(&track_id)
            .is_some_and(|track| track.subscribers.is_empty())
    }

    /// Lets a track kept for its device go, if still nobody takes it: as
    /// when a track's last subscriber leaves.
    fn let_go(&self, track_id: u64) {
        let mut state = self.state.borrow_mut();
        let alone = state
            .tracks
            .get(&track_id)
            .is_some_and(|track| track.subscribers.is_empty());
        if alone {
            if let Some(track) = state.remove_track(track_id) {
                track.status.send_replace(Status::Gone);
                track.cancel.notify_one();
            }
        }
    }

    /// Waits until a subscription of ours that serves a track ends. The
    /// largest object its publisher tells of meanwhile is the track's, if
    /// none larger was seen (7.5). It is paused while every subscriber here
    /// has the track paused, and resumed once one has not (7.2), with one
    /// update at a time.
    async fn done(
        &self,
        track_id: u64,
        subscription: &mut moqt_quic::Subscription,
    ) -> Result<moqt_quic::Done, Error> {
        // Taken without the ledger's guard: it changes nobody's load.
        let changed = self
            .state
            .borrow_mut()
            .tracks
            .map
            .get_mut(&track_id)
            .map(|track| track.held_changed.get_or_insert_default().clone())
            .unwrap_or_default();
        loop {
            let held = {
                let state = self.state.borrow();
                let track = state.tracks.get(&track_id);
                track.map_or(subscription.paused(), |track| track.held)
            };
            if held != subscription.paused() && !subscription.updating() {
                subscription.update(Parameters {
                    paused: Some(held),
                    ..Parameters::default()
                })?;
            }
            let event = tokio::select! {
                event = subscription.next() => event?,
                () = changed.notified() => continue,
            };
            let largest = match event {
                moqt_quic::Event::Done(done) => return Ok(done),
                moqt_quic::Event::Largest(largest) => largest,
                moqt_quic::Event::Updated => continue,
            };
            if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&track_id) {
                track.largest = track.largest.max(Some(largest));
            }
        }
    }

    /// A subscriber's REQUEST_UPDATE (9.5): it pauses or resumes its
    /// subscription (3.1.1). What a subscription may not have here is
    /// refused, which ends it (9.5.1): a fill, range filters, a location
    /// filter with an end, a prefix. The rest is not looked at, as on
    /// SUBSCRIBE: priority, tokens, a new group; and its delivery timeouts,
    /// which stay as the subscription began.
    fn update(
        &self,
        track_id: u64,
        session_id: u64,
        update: &Parameters,
    ) -> Result<(), RequestError> {
        if update.fill.is_some() {
            return Err(refusal(request_error::NOT_SUPPORTED, "fill"));
        }
        if update.range_filters {
            return Err(refusal(
                request_error::INVALID_FILTER,
                "no range filters here",
            ));
        }
        if ends(update.location_filter) {
            return Err(no_end());
        }
        if update.namespace_prefix.is_some() {
            return Err(refusal(
                request_error::NOT_SUPPORTED,
                "prefix of a subscription",
            ));
        }
        let Some(paused) = update.paused else {
            return Ok(());
        };
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&track_id) {
            let subscriber = track
                .subscribers
                .iter_mut()
                .find(|subscriber| subscriber.session_id == session_id);
            if let Some(subscriber) = subscriber {
                subscriber.paused = paused;
            }
        }
        Ok(())
    }

    /// Marks a subscriber as ready for objects, and gives the largest
    /// location to report in its SUBSCRIBE_OK.
    fn largest(&self, track_id: u64) -> Option<Location> {
        let state = self.state.borrow();
        state.tracks.get(&track_id).and_then(|track| track.largest)
    }

    fn set_live(&self, track_id: u64, session_id: u64) {
        let mut state = self.state.borrow_mut();
        // Live counts in the ledger: changed through its guard.
        if let Some(mut track) = state.tracks.get_mut(&track_id) {
            let subscriber = track
                .subscribers
                .iter_mut()
                .find(|subscriber| subscriber.session_id == session_id);
            if let Some(subscriber) = subscriber {
                subscriber.live = true;
            }
            track.ready.notify_one();
        };
    }
}

impl Hub {
    /// Looks for a publisher of a track that waits here: a session here that
    /// announced its namespace (7.7), else the relay above, else, at a core
    /// relay that finds devices, where its device is. Every search begins
    /// here, and goes on for as long as a subscriber waits; one that runs
    /// is not begun again.
    ///
    /// `gone` just let the track go: it is not asked again while its
    /// announcement stands, only once it says when, or announces anew, and
    /// nor is the relay above, as the track may still come from here.
    /// `avoid` is the peer that just sent the track away. The relay above
    /// and other relays are asked for subscribers of our own only: another
    /// relay looks there itself.
    fn look(self: &Rc<Self>, id: u64, gone: Option<u64>, avoid: Option<Place>) {
        let above = self.upstream.borrow().clone();
        let (here, own, searched) = {
            let state = self.state.borrow();
            let Some(track) = state.tracks.get(&id) else {
                return;
            };
            if !state.waiting.contains(&track.name) {
                return;
            }
            let mut subscribers = track.subscribers.iter();
            (
                state.publisher_for(&track.name.0, gone),
                subscribers.any(|subscriber| !self.routes_itself(subscriber.session_id)),
                track
                    .search
                    .as_ref()
                    .is_some_and(|search| !search.0.is_finished()),
            )
        };
        // Two relays that ask each other would keep each other waiting.
        let asks_us = |above_id: u64| self.subscribes(id, above_id);
        let from = match here {
            Some(here) => Some(here).filter(|(here_id, _)| Some(*here_id) != gone),
            // Not a link that closed and is not yet replaced, nor one told
            // GOAWAY, which refuses every new request: the track goes up
            // when the next link takes over.
            None => above.filter(|(above_id, above)| {
                let open = above.goaway().is_none() && above.connection().close_reason().is_none();
                own && open && !asks_us(*above_id)
            }),
        };
        if let Some(from) = from {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            if let Some(mut track) = state.tracks.get_mut(&id) {
                state.waiting.remove(&track.name);
                self.ask(id, &mut track, from);
            }
            return;
        }
        if !own || searched || self.locator.borrow().is_none() {
            return;
        }
        let searching = spawn_local(locate(self.clone(), id, avoid));
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&id) {
            track.search = Some(Search(searching.abort_handle()));
        }
        self.keep(searching);
    }

    /// Subscribes to a track, which no longer waits here, at a session;
    /// another relay is asked to wait for a publisher as long as the track's
    /// subscribers still do.
    fn ask(self: &Rc<Self>, id: u64, track: &mut Track, from: (u64, Session)) {
        let (publisher_id, publisher) = from;
        let wait = track
            .until
            .filter(|_| self.routes_itself(publisher_id))
            .map(|until| until.saturating_duration_since(Instant::now()));
        track.source = Some(publisher_id);
        track.search = None;
        track.status.send_replace(Status::Pending);
        let upstream = Upstream {
            hub: self.clone(),
            id,
            publisher_id,
        };
        spawn_local(upstream.run(publisher, track.name.clone(), track.cancel.clone(), wait));
    }

    /// How long a publisher of a track is still looked for; none if no
    /// longer.
    fn time_left(&self, id: u64) -> Option<Duration> {
        let until = self.state.borrow().tracks.get(&id)?.until?;
        let left = until.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// Until when a subscriber that waits until `deadline` for a publisher
    /// is kept: another relay asked waits so long itself, and its answer
    /// takes a round trip more. None while a session here is asked, which has
    /// `UPSTREAM_TIMEOUT` to answer.
    fn kept_until(&self, id: u64, deadline: Instant) -> Option<Instant> {
        match self.state.borrow().tracks.get(&id)?.source {
            None => Some(deadline),
            Some(source) if self.routes_itself(source) => Some(deadline + ANSWER_MARGIN),
            Some(_) => None,
        }
    }

    /// Looks for the tracks that wait here under a namespace: it was
    /// announced, or an announcement of it ended.
    fn look_under(self: &Rc<Self>, namespace: &Namespace) {
        let found: Vec<u64> = {
            let state = self.state.borrow();
            let waiting = state.waiting.under(namespace);
            waiting
                .filter_map(|name| state.by_name.get(name).copied())
                .collect()
        };
        for id in found {
            self.look(id, None, None);
        }
    }

    /// The relay above is (back): every track that waits here is looked for
    /// there, unless a session here serves it.
    fn resume_waiting(self: &Rc<Self>) {
        let found: Vec<u64> = {
            let state = self.state.borrow();
            let waiting = state.waiting.iter();
            waiting
                .filter_map(|name| state.by_name.get(name).copied())
                .collect()
        };
        for id in found {
            self.look(id, None, None);
        }
    }
}

/// How often a track is looked for again when the location service still
/// names the relay that just sent it away, before that answer is taken:
/// the relay refuses again if the device is truly not there.
const AVOID_TRIES: u32 = 5;
/// The first wait between those lookups, doubled each time.
const AVOID_BACKOFF: Duration = Duration::from_millis(5);

impl Hub {
    /// Whether a request stays off the servers' renewal paths, other than
    /// the session's own: only for servers' ordinary sessions; others are
    /// held by their grants, or trusted.
    fn may_renew_there(&self, session_id: u64, want: Option<&Want>) -> bool {
        let paths = self.renewal_paths.borrow();
        let Some(own) = paths.get(&session_id) else {
            return true;
        };
        let namespace = match want {
            Some(Want::Publish(namespace) | Want::Subscribe(namespace)) => namespace,
            // A prefix reaches the paths if it is one of theirs or above.
            Some(Want::SubscribeUnder(prefix)) => {
                let renewals = Namespace::new([moqt_location::renewal::RELAY_NAMESPACE]);
                if prefix.is_prefix_of(&renewals) {
                    return false;
                }
                prefix
            }
            None => return true,
        };
        let renewals = moqt_location::renewal::RELAY_NAMESPACE.as_bytes();
        namespace.fields().first().map(Vec::as_slice) != Some(renewals) || namespace == own
    }

    /// Whether a session routes tracks by itself: our links to the relay
    /// above, and peer core relays. A track whose publisher went away is
    /// not looked for again on their behalf: they are told GOING_AWAY and
    /// look themselves.
    fn routes_itself(&self, session_id: u64) -> bool {
        self.link_sessions.borrow().contains_key(&session_id)
            || self.peer_sessions.borrow().contains(&session_id)
    }

    /// Whether a session is another relay's, a link, a peer or a relay
    /// below, which passes on what it has from elsewhere; not a
    /// publisher's own.
    fn relays(&self, session_id: u64) -> bool {
        self.routes_itself(session_id) || self.relay_names.borrow().get(session_id).is_some()
    }

    /// The peer core relay we linked to over `session_id`.
    fn peer_place(&self, session_id: u64) -> Option<Place> {
        self.peers
            .borrow()
            .iter()
            .find(|(_, (id, _))| *id == session_id)
            .map(|(place, _)| place.clone())
    }

    /// Whether a device is at this relay or below it, by the feed.
    fn holds(&self, namespace: &Namespace) -> bool {
        let Some(locations) = &self.locations else {
            return true;
        };
        locations.feed.holds(&namespace.fields().join(&b'/'))
    }

    /// The source of a track ended. Only the uplink it is on now counts,
    /// and not while it moves: a move finishes by itself. Gone, the track
    /// is looked for anew; ended, it ends.
    fn source_ended(self: &Rc<Self>, id: u64, uplink: (u64, u64), gone: bool) {
        // What it sent last may have come together with its end.
        let mut last = Vec::new();
        self.datagrams.take(&mut last);
        self.pass(&mut last);
        let ours = {
            let mut state = self.state.borrow_mut();
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return;
            };
            if track.uplink != Some(uplink) {
                // The one it left: what it did not bring, the new one may.
                if let Some(retired) = &mut track.retired {
                    retired.ended |= retired.uplink == uplink;
                }
                return;
            }
            let moves = track.moving.is_some() || track.incoming.is_some();
            if moves {
                // Left to the move; kept in case the move is undone.
                track.left = Some(if gone {
                    Left::Gone
                } else {
                    Left::Ended(Status::Ended)
                });
                if let Some(moving) = &track.moving {
                    moving.notify_one();
                }
            }
            !moves
        };
        if !ours {
            return;
        }
        if gone {
            self.source_gone(id);
        } else {
            self.end(id, Status::Ended);
        }
    }

    /// The publisher of a track went away without ending it: a device or a
    /// relay below that moved, or the session the track came over broke.
    /// Relays above and peers among its subscribers are
    /// told GOING_AWAY and look for it themselves. The others keep their
    /// subscription if one of them asked to wait: the track waits here again
    /// and is looked for anew, above or through the location service, which
    /// is told to avoid a peer that just sent it away. With nobody left who
    /// waits, the track ends as gone.
    fn source_gone(self: &Rc<Self>, id: u64) {
        let (told, rerouted) = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return;
            };
            let told = self.take_routers(&mut track);
            let left = track.source.take();
            track.left = None;
            // Nobody sends it after a device any more.
            if let Some(follower) = track.follows.take() {
                follower.notify_one();
            }
            let retired = track.retired.take();
            let uplink = track.uplink.take();
            let seen = retired.as_ref().and_then(|retired| retired.seen);
            for uplink in [uplink, retired.as_ref().map(|retired| retired.uplink)]
                .into_iter()
                .flatten()
            {
                state.uplinks.remove(&uplink);
            }
            // Whatever still serves the old source stops.
            std::mem::replace(&mut track.cancel, Rc::new(Notify::new())).notify_one();
            let waits = track.subscribers.iter().any(|subscriber| subscriber.waits);
            // It had a publisher until now: the wait for the next one begins.
            if uplink.is_some() {
                track.until = track.wait.map(|wait| Instant::now() + wait);
            }
            // Kept for those that wait, what passed is remembered for the
            // drain time, as when a track moves: the source found next may
            // be behind this one, another core of ours or a peer that has
            // the track over a slower path, and bring again what passed.
            let remembered = uplink.or(retired.map(|retired| retired.uplink));
            let seen = track.largest.max(seen);
            if let Some(uplink) = remembered.filter(|_| waits && seen.is_some()) {
                track.retired = Some(Retired {
                    uplink,
                    from: None,
                    seen,
                    ended: true,
                });
                let (hub, drain) = (Rc::downgrade(self), self.drain());
                spawn_local(async move {
                    tokio::time::sleep(drain).await;
                    let Some(hub) = hub.upgrade() else { return };
                    let mut state = hub.state.borrow_mut();
                    let Some(mut track) = state.tracks.get_mut(&id) else {
                        return;
                    };
                    if track
                        .retired
                        .as_ref()
                        .is_some_and(|retired| retired.uplink == uplink)
                    {
                        track.retired = None;
                    }
                });
            }
            if waits {
                track.status.send_replace(Status::Waiting);
            }
            let name = track.name.clone();
            drop(track);
            if waits {
                state.waiting.insert(name);
            } else if let Some(track) = state.remove_track(id) {
                track.status.send_replace(Status::Gone);
            }
            (told, waits.then_some(left))
        };
        for evicted in told {
            evicted.notify_one();
        }
        if let Some(left) = rerouted {
            add(&self.rerouted, 1);
            self.look(id, left, left.and_then(|left| self.peer_place(left)));
        }
    }

    /// Whether a track is to go: nobody takes it, nor was it offered to
    /// somebody who may. One that waits for a publisher, here or at a relay
    /// elsewhere, also goes when none of those that take it asked to wait.
    fn is_unwanted(&self, track: &Track) -> bool {
        let waiting = match *track.status.borrow() {
            Status::Waiting => true,
            Status::Pending => {
                track.wait.is_some() && track.source.is_some_and(|from| self.routes_itself(from))
            }
            _ => false,
        };
        if waiting {
            !track.subscribers.iter().any(|subscriber| subscriber.waits)
        } else {
            track.subscribers.is_empty() && track.offers == 0
        }
    }

    /// Takes the relays above and the peers off a track: each looks for it
    /// itself, once told through what this gives.
    fn take_routers(&self, track: &mut Track) -> Vec<Rc<Notify>> {
        let mut told = Vec::new();
        track.subscribers.retain(|subscriber| {
            let routes = self.routes_itself(subscriber.session_id);
            if routes {
                told.push(subscriber.evicted.clone());
            }
            !routes
        });
        told
    }

    /// A device left this relay and everything below it. Peers and
    /// relays above that wait here for its tracks are told GOING_AWAY at
    /// once, so they look elsewhere instead of waiting where the device
    /// will not appear. Subscribers below are given `LEFT_GRACE` first:
    /// the device's own subscriptions, which wait in its namespace too,
    /// end by then, and only the tracks others still wait for are looked
    /// for anew.
    fn device_left(self: &Rc<Self>, device: &[u8]) {
        let found: Vec<u64> = {
            let state = self.state.borrow();
            // Tracks are looked for by their namespace as the device's
            // name, so only those in exactly its namespace count.
            if !state.waiting.for_device(device) {
                return;
            }
            let Some(namespace) = moqt_location::device_namespace(device) else {
                return;
            };
            state
                .waiting
                .under(&namespace)
                .filter(|(waiting, _)| *waiting == namespace)
                .filter_map(|name| state.by_name.get(name).copied())
                .collect()
        };
        for id in found {
            let told = {
                let mut state = self.state.borrow_mut();
                let Some(mut track) = state.tracks.get_mut(&id) else {
                    continue;
                };
                let told = self.take_routers(&mut track);
                let unwanted = self.is_unwanted(&track);
                drop(track);
                if unwanted {
                    if let Some(track) = state.remove_track(id) {
                        track.status.send_replace(Status::Gone);
                        track.cancel.notify_one();
                    }
                } else if self.locator.borrow().is_some() {
                    self.keep(spawn_local(self.clone().look_again(id)));
                }
                told
            };
            for evicted in told {
                evicted.notify_one();
            }
        }
    }

    /// Looks for a track whose device left anew, after `LEFT_GRACE`, if it
    /// still waits here.
    async fn look_again(self: Rc<Self>, id: u64) {
        tokio::time::sleep(LEFT_GRACE).await;
        let waits = {
            let state = self.state.borrow();
            let track = state.tracks.get(&id);
            track.is_some_and(|track| state.waiting.contains(&track.name))
        };
        if waits {
            add(&self.rerouted, 1);
            self.look(id, None, None);
        }
    }
}

/// How long subscribers below wait for a device that left before it is
/// looked for anew: longer than its own subscriptions take to end.
const LEFT_GRACE: Duration = Duration::from_millis(500);

/// How long a subscription refused as UNAVAILABLE waits at least before it
/// is asked again: an older one of ours is still at the other relay.
const DUPLICATE_RETRY: Duration = Duration::from_millis(50);

/// How long linking to a peer at one of its addresses may take, handshake
/// and SETUP: a few round trips between core relays on a healthy path.
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long after one address of a peer the next is tried beside it.
const NEXT_ADDRESS: Duration = Duration::from_millis(200);

/// How long one try to link upward may take, handshake and SETUP: with
/// quinn's first resend after about 1 s, room for one lost Initial and a
/// few round trips.
const LINK_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a moving track that carries nothing waits for its first
/// object on the new uplink before it switches anyway.
const QUIET_SWITCH: Duration = Duration::from_millis(500);

/// How often a move that waits for the track's last move to finish looks
/// again, and how long past the drain time it waits at most.
const SETTLED_CHECK: Duration = Duration::from_millis(5);
const SETTLED_MARGIN: Duration = Duration::from_millis(100);

/// How often a link that is left is looked at for tracks still on it.
const LINK_CHECK: Duration = Duration::from_millis(5);

impl Hub {
    /// Has the datagrams of all sessions passed on. Called by whatever
    /// starts sessions, not by the sessions: those of a relay below have
    /// a task set of their own ([`turns`]), which ends with it.
    fn begin_passing(self: &Rc<Self>) {
        if !self.passing_begun.replace(true) {
            let pool = self.datagrams.clone();
            self.keep(spawn_local(pass_datagrams(Rc::downgrade(self), pool)));
        }
    }

    /// Passes on datagrams, each with the session it came from.
    fn pass(&self, came: &mut Vec<(u64, Bytes)>) {
        for (session_id, datagram) in came.drain(..) {
            if moqt_quic::is_padding(&datagram) {
                continue;
            }
            if let Err(error) = self.datagram(session_id, &datagram) {
                if let Some(session) = self.passing.borrow().get(&session_id) {
                    let close = Close::from(error);
                    session.close(close.code, close.reason);
                }
            }
        }
    }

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

    fn drain(&self) -> Duration {
        self.hop_rules.borrow().drain
    }

    /// Makes a link the relay above: announcements and track requests are
    /// repeated to it, and tracks that wait here go up to wait there.
    fn activate(self: &Rc<Self>, session_id: u64, session: &Session) {
        *self.upstream.borrow_mut() = Some((session_id, session.clone()));
        self.upstream_changes.bump();
        self.resume_waiting();
    }

    /// Takes one judgement of the path up: broken for how long, if
    /// at all, and whether another link offers a route. Tells those below
    /// that we are cut off once the path has been broken for
    /// `cut_off_after` with no route, and that we are connected again
    /// once it has been good for `steady_for`; what we tell changes at
    /// most once per `steady_for`.
    fn judge_reach(
        &self,
        broken_for: Option<Duration>,
        route: bool,
        now: tokio::time::Instant,
        rules: &HopRules,
    ) {
        let news = {
            let mut reach = self.reach.borrow_mut();
            match broken_for {
                Some(broken) => {
                    reach.good_since = None;
                    if reach.broken_since.is_none() {
                        reach.broken_since = Some(now.checked_sub(broken).unwrap_or(now));
                    }
                }
                None => {
                    reach.broken_since = None;
                    reach.good_since.get_or_insert(now);
                }
            }
            let may_change = reach
                .told_at
                .is_none_or(|told| now.duration_since(told) >= rules.steady_for);
            let cut_for = reach.broken_since.map(|since| now.duration_since(since));
            let good_for = reach.good_since.map(|since| now.duration_since(since));
            if !reach.told_cut
                && may_change
                && !route
                && !self.hopping.get()
                && cut_for.is_some_and(|cut| cut >= rules.cut_off_after)
            {
                reach.told_cut = true;
                reach.told_at = Some(now);
                Some(Reach {
                    core: false,
                    cut_off_ms: millis(cut_for.unwrap_or_default()),
                })
            } else if reach.told_cut
                && may_change
                && good_for.is_some_and(|good| good >= rules.steady_for)
            {
                reach.told_cut = false;
                reach.told_at = Some(now);
                Some(Reach {
                    core: true,
                    cut_off_ms: 0,
                })
            } else {
                None
            }
        };
        let Some(news) = news else {
            return;
        };
        let below: Vec<Session> = self.reach_below.borrow().values().cloned().collect();
        add(&self.reach_sent, below.len() as u64);
        for session in below {
            spawn_local(async move {
                let _ = session.send_reach(news.core, news.cut_off_ms).await;
            });
        }
    }

    /// What a session below that just came should hear: that we are cut
    /// off and since when, or nothing while we reach the core.
    fn cut_off_now(&self) -> Option<Reach> {
        let reach = self.reach.borrow();
        reach.told_cut.then(|| Reach {
            core: false,
            cut_off_ms: reach
                .broken_since
                .map_or(0, |since| millis(since.elapsed())),
        })
    }

    /// Runs `with` on the link `id`, if it is still held.
    fn with_link<R>(&self, id: u64, with: impl FnOnce(&mut LinkSlot) -> R) -> Option<R> {
        self.links
            .borrow_mut()
            .iter_mut()
            .find(|slot| slot.id == id)
            .map(with)
    }

    /// Holds `link`, connected again whenever it drops, until it is let
    /// go: `named` for one a director's answer named, `first` its session
    /// if already up, which becomes the relay above if there is none.
    /// Returns the link's number.
    fn add_link(
        self: &Rc<Self>,
        link: Link,
        named: Option<Named>,
        first: Option<(u64, Session)>,
    ) -> u64 {
        let id = self.next_link.get();
        self.next_link.set(id + 1);
        self.links.borrow_mut().push(LinkSlot {
            id,
            name: link.name.clone(),
            above: (link.address, link.server_name.clone()),
            session: first.clone(),
            health: Health::default(),
            named,
            retired: false,
            task: None,
        });
        // Taken as ours, and as the relay above, before its task runs, so
        // that another link up meanwhile does not take its place.
        if let Some((session_id, session)) = &first {
            self.link_sessions
                .borrow_mut()
                .insert(*session_id, session.clone());
            if self.upstream.borrow().is_none() {
                self.activate(*session_id, session);
            }
        }
        let rules = self.hop_rules.borrow().clone();
        let task = spawn_local(hold_link(self.clone(), id, link, rules, first));
        self.with_link(id, |slot| slot.task = Some(task.abort_handle()));
        self.keep(task);
        id
    }

    /// Lets the link `id` go: closed at once, unless it carries
    /// everything, which a hop away closes; then it is not connected
    /// again.
    fn retire_link(self: &Rc<Self>, id: u64) {
        let active = self.upstream.borrow().as_ref().map(|(id, _)| *id);
        let slot = {
            let mut links = self.links.borrow_mut();
            let Some(at) = links.iter().position(|slot| slot.id == id) else {
                return;
            };
            let carries = links[at]
                .session
                .as_ref()
                .is_some_and(|(session_id, _)| Some(*session_id) == active);
            if carries {
                links[at].retired = true;
                return;
            }
            links.remove(at)
        };
        if let Some(task) = slot.task {
            task.abort();
        }
        if let Some((session_id, session)) = slot.session {
            session.close(session_error::NO_ERROR, "link no longer needed");
            self.link_lost(session_id);
        }
    }

    /// The link to take in place of `left`: the healthy one with the
    /// shortest round-trip time. One told GOAWAY only if there is no other:
    /// it refuses what is new, but what it carries goes on. So does a
    /// session that was linked again and is in no slot any more, if the one
    /// that took its place is lost before all moved there.
    fn next_link(&self, left: u64) -> Option<(u64, Session)> {
        let links = self.links.borrow();
        let up = links.iter().filter_map(|slot| {
            let session = slot.session.as_ref()?;
            let open = session.1.connection().close_reason().is_none() && session.0 != left;
            let told = session.1.goaway().is_some();
            open.then_some(((told, slot.health.degrading, slot.health.rtt), session))
        });
        let best = up
            .min_by_key(|(order, _)| *order)
            .map(|(_, session)| session.clone());
        best.or_else(|| {
            let sessions = self.link_sessions.borrow();
            let open = sessions.iter().filter(|(id, session)| {
                **id != left && session.connection().close_reason().is_none()
            });
            let latest = open.max_by_key(|(id, _)| **id);
            latest.map(|(id, session)| (*id, session.clone()))
        })
    }

    /// Whether the link of this session is the relay above.
    fn is_above(&self, session_id: u64) -> bool {
        let upstream = self.upstream.borrow();
        upstream.as_ref().is_some_and(|(id, _)| *id == session_id)
    }

    /// Resolves once a link is not the relay above and nothing is on it
    /// any more, its last voice in.
    async fn link_unused(&self, session_id: u64) {
        let used = || self.is_above(session_id) || self.carries(session_id);
        loop {
            while used() {
                tokio::time::sleep(LINK_CHECK).await;
            }
            tokio::time::sleep(self.drain()).await;
            if !used() {
                return;
            }
        }
    }

    /// A link is gone. If it was the relay above, another link that is up
    /// takes its place at once, without a handshake ([`Hub::next_link`]).
    fn link_lost(self: &Rc<Self>, session_id: u64) {
        self.link_sessions.borrow_mut().remove(&session_id);
        let active = {
            let mut upstream = self.upstream.borrow_mut();
            let active = upstream.as_ref().is_some_and(|(id, _)| *id == session_id);
            if active {
                *upstream = None;
            }
            active
        };
        if !active {
            return;
        }
        self.upstream_changes.bump();
        if let Some((id, session)) = self.next_link(session_id) {
            self.activate(id, &session);
        }
    }

    /// Hops from the active link to `to`, make before break: the
    /// new link becomes the relay above, so announcements and track
    /// requests are repeated there; every track this relay gets over
    /// another link is subscribed again over the new one and switches at its
    /// first object; every track it sends up is offered over the new one.
    /// The old link is closed once nothing is left on it, or after
    /// `settle`.
    ///
    /// It is kept if the new one is lost meanwhile and it is the relay
    /// above again, or if the new one is told GOAWAY, and refuses what is
    /// still on the old one. If the new one is lost and a third link is the
    /// relay above, the hop goes on to that one.
    ///
    /// No hop begins to a session that is closed: it stays in its
    /// slot until its link loop notices, and its loss may be handled
    /// before the hop's first step; made the relay above after that, it
    /// would stay so for good.
    async fn hop(self: Rc<Self>, mut to: (u64, Session), settle: Duration) {
        if to.1.connection().close_reason().is_some() {
            self.hopping.set(false);
            return self.hop_on();
        }
        let from = self.upstream.borrow().clone();
        let Some(from) = from.filter(|from| from.0 != to.0) else {
            if self.upstream.borrow().is_none() {
                self.activate(to.0, &to.1);
            }
            return self.hopping.set(false);
        };
        self.hopping.set(true);
        self.link_left(from.0);
        *self.upstream.borrow_mut() = Some(to.clone());
        self.upstream_changes.bump();
        loop {
            // A hop that moved nothing may have left tracks on other links.
            let mut others: Vec<u64> = self.link_sessions.borrow().keys().copied().collect();
            others.retain(|id| *id != to.0);
            let on_others =
                |track: &Track| track.source.is_some_and(|source| others.contains(&source));
            let moved = self.move_from(&others, on_others, &to);
            self.offer_over(&others, &to);
            // Tracks that waited here, as the old link was told GOAWAY, go up.
            self.resume_waiting();
            let started = tokio::time::Instant::now();
            for switched in moved {
                let left = settle.saturating_sub(started.elapsed());
                let _ = tokio::time::timeout(left, switched).await;
            }
            // The relay above moves what it gets from us when it sees us on
            // the new link; then nothing is left on the old one.
            while self.carries(from.0) && self.is_above(to.0) && started.elapsed() < settle {
                tokio::time::sleep(LINK_CHECK).await;
            }
            tokio::time::sleep(self.drain()).await;
            let above = self.upstream.borrow().clone();
            match above.filter(|(id, _)| *id != to.0 && *id != from.0) {
                Some(third) => to = third,
                None => break,
            }
        }
        let carries = self.carries(from.0);
        if carries {
            add(&self.hops_unsettled, 1);
        }
        let kept = self.is_above(from.0) || carries && to.1.goaway().is_some();
        if !kept {
            from.1
                .close(session_error::NO_ERROR, "moved to another link");
            add(&self.hops, 1);
        }
        self.hopping.set(false);
        self.hop_on();
    }

    /// Takes a new sample of a link's health, and asks one that went quiet
    /// whether it is there. Whether it degraded for long enough to hop.
    fn judge(&self, id: u64, session: &Session, health: &mut Health, rules: &HopRules) -> bool {
        let connection = session.connection();
        let for_long = health.judge(Sample::of(connection), rules);
        if health.asks(self.calls_over(id), rules) {
            connection.ping();
        }
        for_long
    }

    /// Notes that the link of this session is left: it is not taken again
    /// for the hold-down.
    fn link_left(&self, session_id: u64) {
        let links = self.links.borrow();
        let of_it = |slot: &&LinkSlot| {
            let session = slot.session.as_ref();
            session.is_some_and(|(id, _)| *id == session_id)
        };
        if let Some(slot) = links.iter().find(of_it) {
            let now = tokio::time::Instant::now();
            let hold_down = self.hop_rules.borrow().hold_down;
            let mut left = self.links_left.borrow_mut();
            left.retain(|_, at| now.duration_since(*at) < hold_down);
            left.insert(slot.name.clone(), now);
        }
    }

    /// Whether the link of this name was left so short a time ago that it is
    /// not taken again.
    fn just_left(&self, name: &str) -> bool {
        let hold_down = self.hop_rules.borrow().hold_down;
        let left = self.links_left.borrow();
        left.get(name).is_some_and(|at| at.elapsed() < hold_down)
    }

    /// If the active link was told GOAWAY and another can take over, hops
    /// there. Looked at when it is told, and after every hop, as neither a
    /// GOAWAY nor a session that comes up during a hop starts another.
    fn hop_on(self: &Rc<Self>) {
        let Some((active, above)) = self.upstream.borrow().clone() else {
            return;
        };
        if above.goaway().is_none() || self.hopping.get() || self.stopped() {
            return;
        }
        let next = self.next_link(active);
        if let Some(next) = next.filter(|(_, session)| session.goaway().is_none()) {
            self.hopping.set(true);
            let settle = self.hop_rules.borrow().settle;
            spawn_local(self.clone().hop(next, settle));
        }
    }

    /// Voice began to pass over a session: if it is a mobile relay's
    /// active link, its standby is wanted at once, not at the next sample.
    fn call_over(&self, session_id: u64) {
        if self.hop_rules.borrow().on_demand.is_none() {
            return;
        }
        let active = self.upstream.borrow().as_ref().map(|(id, _)| *id);
        if active == Some(session_id) {
            self.standby_wanted
                .0
                .send_if_modified(|wanted| !std::mem::replace(wanted, true));
        }
    }

    /// Resolves once a session has carried no call for a second
    /// (`CALL_QUIET` checks), no voice for `VOICE_QUIET` before that, or
    /// at `until`.
    async fn call_ended(&self, session_id: u64, until: Instant) {
        let mut quiet = 0;
        while quiet < CALL_QUIET && Instant::now() < until {
            quiet = if self.calls_over(session_id) {
                0
            } else {
                quiet + 1
            };
            tokio::time::sleep(CALL_CHECK).await;
        }
    }

    /// The next number of the relay's own random sequence.
    fn next_random(&self) -> u64 {
        let mut x = self.random.get();
        if x == 0 {
            x = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |time| time.as_nanos() as u64)
                | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.random.set(x);
        x
    }

    /// While the relay drains, where to send `session`: the next place in
    /// turn of the list for its address ([`DrainTo::for_peer`]). `None`
    /// while it asks where.
    fn next_elsewhere(&self, session: &Session) -> Option<Vec<u8>> {
        let draining = self.draining.borrow();
        let list = draining
            .as_ref()?
            .for_peer(session.connection().remote_address().ip());
        if list.is_empty() {
            return None;
        }
        let v6 = global_ipv6(session.connection().remote_address().ip());
        let mut turns = self.drain_turns.get();
        let turn = &mut turns[usize::from(v6)];
        let uri = list[*turn % list.len()].clone();
        *turn = turn.wrapping_add(1);
        self.drain_turns.set(turns);
        Some(uri)
    }

    /// Tells a relay below, while this one drains, to move `elsewhere`.
    fn send_away(&self, session: Session, elsewhere: Vec<u8>) {
        let timeout = millis(self.limits.goaway_timeout);
        self.keep(spawn_local(async move {
            let _ = session.send_goaway(&elsewhere, timeout).await;
        }));
    }

    /// A number below `count`, picked at random; 0 for none.
    fn random_below(&self, count: usize) -> usize {
        match u64::try_from(count) {
            Ok(count) if count > 0 => (self.next_random() % count) as usize,
            _ => 0,
        }
    }

    /// A moment picked at random between `first` and `last`, evenly; now
    /// if both are past.
    fn between(&self, first: Instant, last: Instant) -> Instant {
        let x = self.next_random();
        let first = first.max(Instant::now());
        let span = last.saturating_duration_since(first);
        first + span.mul_f64((x % 1_000_000) as f64 / 1_000_000.0)
    }

    /// Whether voice passes over a session, either way: calls, as
    /// opposed to tracks that only wait or carry signals.
    fn calls_over(&self, session_id: u64) -> bool {
        let mut state = self.state.borrow_mut();
        state.tracks.voice_stopped(Instant::now());
        state.tracks.ledger.in_call(session_id)
    }

    /// The connections from below, grouped by network ([`Relay::network_times`]).
    fn network_times(
        &self,
        grouping: director::times::Grouping,
    ) -> Vec<director::times::NetworkTime> {
        let devices = self.devices.borrow();
        let relays = self.relays_below.borrow();
        let connections = devices.values().chain(relays.values()).map(|session| {
            let connection = session.connection();
            (connection.remote_address().ip(), connection.rtt())
        });
        director::times::group(connections, grouping)
    }

    /// The sessions voice passes over now, either way: calls, as
    /// opposed to tracks that only wait or carry signals: from the ledger,
    /// as many as the calls, whatever the number of tracks.
    fn sessions_in_calls(&self) -> HashSet<u64> {
        let mut state = self.state.borrow_mut();
        state.tracks.voice_stopped(Instant::now());
        state.tracks.ledger.in_calls.clone()
    }

    /// A link was told GOAWAY by the relay above, which drains: if
    /// it is the active link and another is up and was not told so too, the
    /// relay hops there, make before break; the link is not taken again for
    /// the hold-down.
    fn link_told_away(self: &Rc<Self>, session_id: u64) {
        self.link_left(session_id);
        if self.is_above(session_id) {
            self.hop_on();
        }
    }

    /// Whether any track still goes to, or comes from, a session.
    fn carries(&self, session_id: u64) -> bool {
        self.state.borrow().tracks.ledger.carries(session_id)
    }

    /// Moves every track `from` picks, of those we subscribed to elsewhere,
    /// to the session `to`.
    /// A track that waits there for a publisher simply waits at the new
    /// one; a live one moves make before break. Returns, per live track,
    /// what tells when it switched.
    /// The tracks looked at are those the sessions `over` carry, from the
    /// ledger, not every track.
    fn move_from(
        self: &Rc<Self>,
        over: &[u64],
        from: impl Fn(&Track) -> bool,
        to: &(u64, Session),
    ) -> Vec<oneshot::Receiver<()>> {
        let mut switched = Vec::new();
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let mut ids: Vec<u64> = over
            .iter()
            .flat_map(|session| state.tracks.ledger.tracks_of(*session))
            .filter(|id| {
                state.tracks.get(id).is_some_and(|track| {
                    track.incoming.is_none()
                        && track.moving.is_none()
                        && track.source.is_some_and(|source| source != to.0)
                        && from(track)
                })
            })
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            let mut track = state.tracks.get_mut(&id).expect("just found");
            if track.uplink.is_none() {
                // Not answered yet: asked again over the new session; the
                // old answer, when it comes, is no longer wanted.
                let old = std::mem::replace(&mut track.cancel, Rc::new(Notify::new()));
                old.notify_one();
                self.ask(id, &mut track, to.clone());
                continue;
            }
            let (done, receiver) = oneshot::channel();
            switched.push(receiver);
            spawn_local(relink(self.clone(), id, to.clone(), track.wait, done));
        }
        switched
    }

    /// Waits until the uplink a track left last is dropped, so its next
    /// move may start: at most the drain time and a little, as
    /// `Move::finish` drops it then.
    async fn settled(&self, id: u64) {
        let until = Instant::now() + self.drain() + SETTLED_MARGIN;
        while Instant::now() < until {
            let retired = self
                .state
                .borrow()
                .tracks
                .get(&id)
                .is_some_and(|track| track.retired.is_some());
            if !retired {
                return;
            }
            tokio::time::sleep(SETTLED_CHECK).await;
        }
    }

    /// A track offered from below: a source that stands by for it elsewhere
    /// (`Move::stand_by`) makes way, as the track is here now.
    async fn make_way(&self, name: &TrackName) {
        let moving = || {
            let state = self.state.borrow();
            let track = state.tracks.get(state.by_name.get(name)?)?;
            track.moving.clone().filter(|_| track.incoming.is_none())
        };
        let Some(standing) = moving() else { return };
        standing.notify_one();
        let until = Instant::now() + SETTLED_MARGIN;
        while moving().is_some() && Instant::now() < until {
            tokio::time::sleep(SETTLED_CHECK).await;
        }
    }

    /// Notes how a moving track's uplink ended, for a move that is undone.
    fn left(&self, id: u64, left: Left) {
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&id) {
            track.left = Some(left);
        }
    }

    /// Whether a track is on its way to another uplink: its old one ending
    /// meanwhile does not end it.
    fn moving(&self, id: u64) -> bool {
        self.state
            .borrow()
            .tracks
            .get(&id)
            .is_some_and(|track| track.moving.is_some())
    }

    /// The other sessions of the relay below that holds `session_id`, if
    /// it gave its name: its other links.
    fn siblings(&self, session_id: u64) -> HashSet<u64> {
        if let Some(links) = self.relay_names.borrow().siblings(session_id) {
            return links;
        }
        // The sessions of a verified device that moves.
        self.device_names
            .borrow()
            .siblings(session_id)
            .unwrap_or_default()
    }

    /// A relay below announced a namespace over another of its links: the
    /// tracks under it that we get over its other links move to this one,
    /// make before break.
    /// A session below announced it: tracks under it that we get from a
    /// peer core relay or the relay above move to it the same way, as the
    /// device is here now.
    fn take_over(self: &Rc<Self>, session_id: u64, session: &Session, namespace: &Namespace) {
        let siblings = self.siblings(session_id);
        let below = !self.routes_itself(session_id);
        if siblings.is_empty() && !below {
            return;
        }
        let picked = |track: &Track| {
            namespace.is_prefix_of(&track.name.0)
                && track.source.is_some_and(|source| {
                    siblings.contains(&source) || (below && self.routes_itself(source))
                })
        };
        // The sessions such tracks can come from: the relay's other links,
        // and for a device that came here, our links and peers.
        let mut over: Vec<u64> = siblings.iter().copied().collect();
        if below {
            over.extend(self.link_sessions.borrow().keys().copied());
            over.extend(self.peer_sessions.borrow().iter().copied());
        }
        let _ = self.move_from(&over, picked, &(session_id, session.clone()));
    }

    /// Offers `to` every track we send up over the sessions `over`.
    fn offer_over(self: &Rc<Self>, over: &[u64], to: &(u64, Session)) {
        let offered: Vec<(u64, Vec<KeyValue>)> = {
            let state = self.state.borrow();
            let tracks_of = |session: &u64| state.tracks.ledger.tracks_of(*session);
            let mut ids: Vec<u64> = over.iter().flat_map(tracks_of).collect();
            ids.sort_unstable();
            ids.dedup();
            ids.into_iter()
                .filter_map(|id| state.tracks.get(&id).map(|track| (id, track)))
                .filter(|(_, track)| {
                    let sends = track
                        .subscribers
                        .iter()
                        .any(|s| over.contains(&s.session_id));
                    let has = track.subscribers.iter().any(|s| s.session_id == to.0);
                    sends && !has
                })
                .filter_map(|(id, track)| match &*track.status.borrow() {
                    Status::Live(properties) => Some((id, properties.clone())),
                    _ => None,
                })
                .collect()
        };
        for (id, properties) in offered {
            let target = Target {
                session_id: to.0,
                session: to.1.clone(),
                asked: Rc::default(),
                skips: None,
                grants: None,
                answered: None,
            };
            self.offer(id, &properties, vec![target]);
        }
    }

    /// Prepares a live track to move: the switch it tells, the old
    /// cancel, which ends the old uplink's task, and the new one. None
    /// while the track moves, and while the uplink it left last is still
    /// taken: a track knows one retired uplink, and a second move would
    /// let what the first one still brings pass unchecked. One only
    /// remembered after its source went away brings nothing.
    fn begin_move(&self, id: u64) -> Option<Move> {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let mut track = state.tracks.get_mut(&id)?;
        let taken = track
            .retired
            .as_ref()
            .is_some_and(|retired| state.uplinks.contains_key(&retired.uplink));
        // Nor one that lost its source while its move waited: it is looked
        // for anew.
        let sourced = track.uplink.is_some();
        if !sourced || track.incoming.is_some() || track.moving.is_some() || taken {
            return None;
        }
        let switch = Rc::new(Notify::new());
        track.moving = Some(switch.clone());
        track.left = None;
        let old_cancel = std::mem::replace(&mut track.cancel, Rc::new(Notify::new()));
        Some(Move {
            id,
            name: track.name.clone(),
            switch,
            old_cancel,
            cancel: track.cancel.clone(),
        })
    }
}

/// A live track on its way from one uplink to another.
struct Move {
    id: u64,
    name: TrackName,
    switch: Rc<Notify>,
    /// Ends the task of the old uplink.
    old_cancel: Rc<Notify>,
    /// The track's cancel from now on.
    cancel: Rc<Notify>,
}

impl Move {
    /// The move did not happen: the track stays with its old uplink. If
    /// that one ended meanwhile, which was left to the move, the track
    /// now goes the way it would have gone then.
    fn undo(&self, hub: &Rc<Hub>) {
        let left = {
            let mut state = hub.state.borrow_mut();
            let state = &mut *state;
            let Some(mut track) = state.tracks.get_mut(&self.id) else {
                return self.old_cancel.notify_one();
            };
            let incoming = track.incoming.take();
            track.moving = None;
            track.cancel = self.old_cancel.clone();
            let left = track.left.take();
            if let Some(incoming) = incoming {
                state.uplinks.remove(&incoming);
            }
            left
        };
        match left {
            Some(Left::Gone) => hub.source_gone(self.id),
            Some(Left::Ended(status)) => hub.end(self.id, status),
            None => {}
        }
    }

    /// Takes objects on `uplink`; the first switches the track to it.
    fn expect(&self, hub: &Hub, uplink: (u64, u64)) -> bool {
        let mut state = hub.state.borrow_mut();
        let state = &mut *state;
        let Some(mut track) = state.tracks.get_mut(&self.id) else {
            self.old_cancel.notify_one();
            return false;
        };
        track.incoming = Some(uplink);
        state.uplinks.insert(uplink, self.id);
        true
    }

    /// Keeps a second source of a track beside the one it has, until that one
    /// ends, or brings nothing any more while this one does: a relay that
    /// hops sends over both its links for a while, and its offers come in
    /// either order, so the one that came last may be the one it leaves.
    /// What the second one brings meanwhile is not taken. False if the track
    /// stays where it is.
    async fn stand_by(
        &self,
        hub: &Rc<Hub>,
        uplink: (u64, u64),
        subscription: &mut moqt_quic::Subscription,
    ) -> bool {
        let old = {
            let state = hub.state.borrow();
            state.tracks.get(&self.id).and_then(|track| track.uplink)
        };
        let brought = || {
            let counts = hub.arrivals.borrow();
            [old, Some(uplink)].map(|from| Some(*counts.get(&from?)?.borrow()))
        };
        let mut before = brought();
        let mut ahead = false;
        loop {
            tokio::select! {
                _ = self.switch.notified() => {
                    let ended = {
                        let state = hub.state.borrow();
                        let track = state.tracks.get(&self.id);
                        track.is_some_and(|track| track.left.is_some())
                    };
                    if ended {
                        // `finish` switches at once.
                        self.switch.notify_one();
                        break;
                    }
                    // Told to make way.
                    self.undo(hub);
                    return false;
                }
                _ = tokio::time::sleep(QUIET_SWITCH) => {
                    let now = brought();
                    let silent = now[0] == before[0];
                    if silent && ahead {
                        break;
                    }
                    ahead = silent && now[1] != before[1];
                    before = now;
                }
                _ = self.cancel.notified() => {
                    self.old_cancel.notify_one();
                    return false;
                }
                _ = hub.done(self.id, subscription) => {
                    self.undo(hub);
                    return false;
                }
            }
        }
        // From now on it comes from a relay that others can ask themselves.
        let told = match hub.state.borrow_mut().tracks.get_mut(&self.id) {
            Some(mut track) => hub.take_routers(&mut track),
            None => Vec::new(),
        };
        for evicted in told {
            evicted.notify_one();
        }
        self.expect(hub, uplink)
    }

    /// Waits for the switch, lets the old uplink drain and ends it, then
    /// serves the track from the new subscription for as long as it lasts.
    /// `switched` is told at the switch.
    async fn finish(
        self,
        hub: Rc<Hub>,
        uplink: (u64, u64),
        mut subscription: moqt_quic::Subscription,
        mut arrivals: Arrivals,
        switched: Option<oneshot::Sender<()>>,
    ) {
        tokio::select! {
            _ = self.switch.notified() => {}
            _ = tokio::time::sleep(QUIET_SWITCH) => {}
            _ = self.cancel.notified() => return self.old_cancel.notify_one(),
            _ = hub.done(self.id, &mut subscription) => return self.undo(&hub),
        }
        // A track that carries nothing, or whose old uplink has ended,
        // switches anyway.
        if let Some(mut track) = hub.state.borrow_mut().tracks.get_mut(&self.id) {
            track.switch(None);
        }
        if let Some(switched) = switched {
            let _ = switched.send(());
        }
        // The new uplink is served while the old one drains: paused and
        // resumed as the subscribers are, and its end kept for after.
        let drained = tokio::time::sleep(hub.drain());
        tokio::pin!(drained);
        let mut ended = None;
        loop {
            tokio::select! {
                () = &mut drained => break,
                _ = self.cancel.notified() => return self.old_cancel.notify_one(),
                done = hub.done(self.id, &mut subscription), if ended.is_none() => {
                    ended = Some(done);
                }
            }
        }
        self.old_cancel.notify_one();
        {
            let mut state = hub.state.borrow_mut();
            let retired = state
                .tracks
                .get_mut(&self.id)
                .and_then(|mut track| track.retired.take());
            if let Some(retired) = retired {
                state.uplinks.remove(&retired.uplink);
            }
        }
        let done = match ended {
            Some(done) => done,
            None => tokio::select! {
                done = hub.done(self.id, &mut subscription) => done,
                // Dropping the subscription cancels it at the publisher.
                _ = self.cancel.notified() => return,
            },
        };
        if let Ok(done) = &done {
            arrivals.all_in(done.stream_count).await;
        }
        let gone = went_away(&done);
        hub.source_ended(self.id, uplink, gone);
    }
}

/// Moves a live track to the session `to`: subscribes there, switches at
/// the first object, then drops the old subscription.
async fn relink(
    hub: Rc<Hub>,
    id: u64,
    to: (u64, Session),
    wait: Option<Duration>,
    switched: oneshot::Sender<()>,
) {
    hub.settled(id).await;
    let Some(moving) = hub.begin_move(id) else {
        return;
    };
    // A track whose subscribers wait is asked to wait over the new link
    // too, as over the old one: one sent after a device there is not
    // there yet, while its sender follows. No longer than an answer is
    // waited for: the old uplink carries meanwhile.
    let parameters = Parameters {
        rendezvous_timeout: wait.map(|wait| {
            let wait = wait.min(UPSTREAM_TIMEOUT);
            u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
        }),
        ..Parameters::default()
    };
    let unanswered = Unanswered::new(&hub, to.0);
    let subscribing = tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        to.1.subscribe(moving.name.0.clone(), moving.name.1.clone(), parameters),
    );
    let answer = tokio::select! {
        answer = subscribing => answer,
        _ = moving.cancel.notified() => return moving.old_cancel.notify_one(),
    };
    let Ok(Ok(subscription)) = answer else {
        return moving.undo(&hub);
    };
    // Somebody else publishes it there: it stays with who has it.
    let properties = hub.signed(to.0, &moving.name.0, subscription.properties.clone());
    if hub.has_another(&moving.name, &properties) {
        return moving.undo(&hub);
    }
    let uplink = (to.0, subscription.track_alias);
    let arrivals = Arrivals::count(&hub, uplink);
    if !moving.expect(&hub, uplink) {
        return;
    }
    drop(unanswered);
    moving
        .finish(hub, uplink, subscription, arrivals, Some(switched))
        .await;
}

/// One track's subscription to its publisher.
struct Upstream {
    hub: Rc<Hub>,
    id: u64,
    publisher_id: u64,
}

impl Upstream {
    fn end(&self, status: Status) {
        if !self.still_ours() {
            return;
        }
        if self.hub.moving(self.id) {
            self.hub.left(self.id, Left::Ended(status));
        } else {
            self.hub.end(self.id, status);
        }
    }

    /// Whether the track still waits on this subscription, not taken over
    /// by a local publisher.
    fn still_ours(&self) -> bool {
        self.hub
            .state
            .borrow()
            .tracks
            .get(&self.id)
            .is_some_and(|track| track.source == Some(self.publisher_id))
    }

    /// `wait` is set when the subscription goes to the relay above and
    /// should wait there for a publisher (9.19.6).
    async fn run(
        self,
        publisher: Session,
        name: TrackName,
        cancel: Rc<Notify>,
        wait: Option<Duration>,
    ) {
        // Not paused, whatever the subscribers asked: paused later if they
        // all are ([`Hub::done`]).
        let parameters = Parameters {
            rendezvous_timeout: wait
                .map(|wait| u64::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(u64::MAX)),
            ..Parameters::default()
        };
        // Another relay waited as long as it was asked to, or for a good
        // while, and a subscriber that waits longer came meanwhile.
        let asked = Instant::now();
        let waits_on = || {
            let waited = wait.map(|wait| wait.min(Duration::from_secs(1)));
            waited.is_some_and(|waited| asked.elapsed() >= waited)
                && self.hub.time_left(self.id).is_some()
        };
        let unanswered = Unanswered::new(&self.hub, self.publisher_id);
        let subscribing = tokio::time::timeout(
            UPSTREAM_TIMEOUT.max(wait.unwrap_or_default()),
            publisher.subscribe(name.0.clone(), name.1, parameters),
        );
        let answer = tokio::select! {
            answer = subscribing => answer,
            // The last subscriber left, and took the track with it.
            _ = cancel.notified() => return,
        };
        let mut subscription = match answer {
            Ok(Ok(subscription)) => subscription,
            // The publisher went away and sent us elsewhere.
            Ok(Err(Error::Refused(error))) if error.code == request_error::GOING_AWAY => {
                return self.gone();
            }
            // It cannot take it now, as when an older subscription of ours
            // is still there, and says when to ask again; subscribers that
            // wait keep waiting. One that says never, or not for long, is
            // left to them.
            Ok(Err(Error::Refused(error)))
                if error.code == request_error::UNAVAILABLE
                    && (1..=BUSY_MAX).contains(&error.retry_interval) =>
            {
                let again = Duration::from_millis(error.retry_interval - 1).max(DUPLICATE_RETRY);
                // Another relay: by then the track may be elsewhere.
                if self.hub.routes_itself(self.publisher_id) {
                    tokio::select! {
                        _ = tokio::time::sleep(again) => {}
                        _ = cancel.notified() => return,
                    }
                    return self.gone();
                }
                // A session here: the track waits, for another one too.
                self.gone();
                tokio::time::sleep(again).await;
                return self.hub.look(self.id, None, None);
            }
            Ok(Err(Error::Refused(error)))
                if error.code == request_error::TIMEOUT && waits_on() =>
            {
                return self.gone();
            }
            Err(_) if waits_on() => return self.gone(),
            Ok(Err(Error::Refused(error))) => return self.end(Status::Failed(error)),
            // The publisher's session went away before it answered, or
            // the relay above while the subscription waited there: looked
            // for anew, so subscribers that wait keep waiting.
            Ok(Err(_)) if wait.is_some() || publisher.connection().close_reason().is_some() => {
                return self.gone();
            }
            Ok(Err(_)) => {
                let gone = refusal(request_error::DOES_NOT_EXIST, "publisher is gone");
                return self.end(Status::Failed(gone));
            }
            Err(_) => {
                let late = refusal(request_error::TIMEOUT, "publisher did not answer");
                return self.end(Status::Failed(late));
            }
        };
        if let Some(unknown) = not_understood(&subscription.properties) {
            return self.end(Status::Failed(unknown));
        }
        {
            let mut state = self.hub.state.borrow_mut();
            let state = &mut *state;
            let uplink = (self.publisher_id, subscription.track_alias);
            let Some(mut track) = state.tracks.get_mut(&self.id) else {
                return;
            };
            // A local publisher took the track over meanwhile: the answer
            // from above is not wanted, and dropping it cancels there.
            if track.source != Some(self.publisher_id) {
                return;
            }
            let relayed = self.hub.relays(self.publisher_id);
            track.answered(uplink, subscription.parameters.largest_object, relayed);
            state.uplinks.insert(uplink, self.id);
        }
        let uplink = (self.publisher_id, subscription.track_alias);
        let mut arrivals = Arrivals::count(&self.hub, uplink);
        drop(unanswered);
        let properties = subscription.properties.clone();
        let properties = self.hub.signed(self.publisher_id, &name.0, properties);
        self.hub.set_published(self.id, properties);
        tokio::select! {
            done = self.hub.done(self.id, &mut subscription) => {
                if let Ok(done) = &done {
                    arrivals.all_in(done.stream_count).await;
                }
                let gone = went_away(&done);
                self.hub.source_ended(self.id, uplink, gone);
            }
            // Dropping the subscription cancels it at the publisher.
            _ = cancel.notified() => {}
        }
    }

    /// The publisher went away before it served the track: looked for anew.
    fn gone(&self) {
        if !self.still_ours() {
            return;
        }
        if self.hub.moving(self.id) {
            self.hub.left(self.id, Left::Gone);
        } else {
            self.hub.source_gone(self.id);
        }
    }
}

/// Whether a subscription ended without its track: the publisher went away,
/// GOING_AWAY from a relay or a session that closed, or it let the track go
/// without a word. Only PUBLISH_DONE ends a track.
fn went_away(done: &Result<moqt_quic::Done, Error>) -> bool {
    done.as_ref()
        .map_or(true, |done| done.status == publish_done::GOING_AWAY)
}

/// A SUBSCRIBE of ours without an answer, until this is dropped: once the
/// answer's Track Alias is known here, or there is none to come.
struct Unanswered {
    hub: Rc<Hub>,
    session_id: u64,
}

impl Hub {
    /// Whether streams with this Track Alias of a session are taken here.
    fn knows(&self, uplink: (u64, u64)) -> bool {
        self.intakes.borrow().contains_key(&uplink)
            || self.state.borrow().uplinks.contains_key(&uplink)
    }

    /// Waits until a Track Alias is known, while the session still owes us
    /// an answer that may bring it: QUIC keeps no order between streams, so
    /// a track's first stream may come before its SUBSCRIBE_OK.
    async fn learn(&self, uplink: (u64, u64)) {
        let asking = self
            .unanswered
            .borrow()
            .get(&uplink.0)
            .map(|count| count.subscribe());
        let Some(mut asking) = asking else { return };
        let learning = async { while !self.knows(uplink) && asking.changed().await.is_ok() {} };
        let _ = tokio::time::timeout(UPSTREAM_TIMEOUT, learning).await;
    }
}

impl Unanswered {
    fn new(hub: &Rc<Hub>, session_id: u64) -> Unanswered {
        hub.unanswered
            .borrow_mut()
            .entry(session_id)
            .or_insert_with(|| watch::channel(0).0)
            // Only an answer is news to a stream that waits for one.
            .send_if_modified(|count| {
                *count += 1;
                false
            });
        Unanswered {
            hub: hub.clone(),
            session_id,
        }
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        let mut unanswered = self.hub.unanswered.borrow_mut();
        if let Some(count) = unanswered.get(&self.session_id) {
            count.send_modify(|count| *count -= 1);
            if *count.borrow() == 0 {
                unanswered.remove(&self.session_id);
            }
        }
    }
}

/// Asks a relay below for its location feed over the link it opened, and
/// merges its lines into ours, keeping the relay each device is at.
/// When the feed or the link ends, its lines go. A long list comes and goes
/// in portions, and the rest of the core has its turn after each.
async fn take_feed_below(
    hub: Rc<Hub>,
    child: u64,
    session: Session,
    name: Vec<u8>,
    limited: Option<watch::Receiver<Rc<Limited>>>,
) {
    let Some(locations) = hub.locations.as_ref() else {
        return;
    };
    let feed = locations.feed.clone();
    let namespace = moqt_location::track_namespace(&String::from_utf8_lossy(&name));
    let unanswered = Unanswered::new(&hub, child);
    let subscribing = session.subscribe(
        namespace,
        moqt_location::TRACK_NAME.to_vec(),
        Parameters::default(),
    );
    let Ok(Ok(mut subscription)) = tokio::time::timeout(UPSTREAM_TIMEOUT, subscribing).await else {
        return;
    };
    let key = (child, subscription.track_alias);
    let (intake, mut streams) = mpsc::channel(16);
    hub.intakes.borrow_mut().insert(key, intake);
    drop(unanswered);
    let entry = moqt_location::relay_entry(&name);
    let mut current: Option<u64> = None;
    // Lines taken since the rest of the core had its turn.
    let mut taken = 0;
    'streams: loop {
        let stream = tokio::select! {
            stream = streams.recv() => stream,
            _ = subscription.done() => None,
        };
        let Some(mut stream) = stream else { break };
        let group = stream.header.group;
        if current.is_some_and(|current| group <= current) {
            // An old group that arrived late.
            stream.stop(reset::CANCELLED);
            continue;
        }
        current = Some(group);
        // The feed comes over the relay's active link: it is reached here,
        // since the moment this group is numbered by. Where it is known under
        // a later one, from another link of it, once that one is gone.
        hub.entered
            .borrow_mut()
            .insert(child, (entry.clone(), group));
        if feed.connect_count(&entry).is_none_or(|known| known < group) {
            feed.arrived(&entry, group, child);
        }
        feed.below_started(child);
        loop {
            let next = tokio::select! {
                next = stream.next() => next,
                _ = subscription.done() => break 'streams,
            };
            let received = match next {
                Ok(Some(received)) => received,
                // The group ended or was given up: a new one follows.
                Ok(None) | Err(_) => break,
            };
            let moqt::ObjectContent::Payload(payload) = received.object.content else {
                continue;
            };
            let Ok((kind, changes)) = moqt_location::read_payload(payload) else {
                session.close(session_error::PROTOCOL_VIOLATION, "bad location update");
                break 'streams;
            };
            for change in &changes {
                taken += 1;
                if taken > moqt_location::PORTION {
                    taken = 1;
                    tokio::task::yield_now().await;
                }
                // An arrival outside what the relay may serve is dropped; a
                // departure only ever removes a line it gave.
                let outside = change.here
                    && limited
                        .as_ref()
                        .is_some_and(|limited| !line_allowed(&limited.borrow(), &name, change));
                if outside {
                    add(&hub.relay_lines_outside, 1);
                    continue;
                }
                feed.below(child, &name, change);
            }
            if kind == moqt_location::Kind::SnapshotEnd {
                feed.below_snapshot_ended(child).await;
            }
        }
    }
    hub.intakes.borrow_mut().remove(&key);
    feed.below_lost(child).await;
    feed.departed(&entry, child);
    let mut entered = hub.entered.borrow_mut();
    entered.remove(&child);
    if feed.connect_count(&entry).is_none() {
        let links = entered.iter().filter(|(_, (name, _))| *name == entry);
        if let Some((link, (_, group))) = links.max_by_key(|(_, (_, group))| *group) {
            feed.arrived(&entry, *group, *link);
        }
    }
}

/// Whether a line of a relay below's feed is within what it may serve:
/// a device it may serve, or a relay it may carry, at itself
/// or at a relay it may carry.
fn line_allowed(limited: &Limited, relay: &[u8], change: &moqt_location::Change) -> bool {
    let at = change
        .at
        .as_deref()
        .is_none_or(|at| at == relay || limited.carries(at));
    let what = match change.device.strip_prefix(RELAY_ENTRY) {
        Some(below) => limited.carries(below),
        None => limited.serves(&change.device),
    };
    at && what
}

/// How a relay's own line in a location feed starts (`relay_entry`).
const RELAY_ENTRY: &[u8] = b"relay:";

/// Looks for the device of a waiting track elsewhere and, found at
/// another core relay, subscribes there, for as long as the track's
/// subscribers wait: a later one that waits longer keeps the search going.
/// Found here, the track keeps waiting for it below. Begun by [`Hub::look`],
/// and ended with the track or once it has a source.
///
/// An answer it cannot use is asked again after a wait that doubles up to
/// a second: none, as no location server
/// could be reached or it holds too many waiting lookups; one naming this relay while
/// the device is not here, or a relay it has no address of, as the location
/// service has not yet heard of a move or sees a chain broken for a
/// moment; or a peer it cannot reach now. One naming `avoid`, the peer
/// that just sent the track away, is asked again a few times, then taken:
/// that peer sends it away again if the device is not there.
async fn locate(hub: Rc<Hub>, id: u64, avoid: Option<Place>) {
    let Some(locator) = hub.locator.borrow().clone() else {
        return;
    };
    let namespace = match hub.state.borrow().tracks.get(&id) {
        Some(track) => track.name.0.clone(),
        None => return,
    };
    let own = hub
        .locations
        .as_ref()
        .map(|locations| locations.name.clone());
    let device = namespace.fields().join(&b'/');
    let mut backoff = AVOID_BACKOFF;
    let mut avoided = 0;
    while let Some(left) = hub.time_left(id) {
        let answer = locator.lookups.lookup(&device, left).await;
        let (relay, core) = match answer {
            Ok(moqt_location::lookup::Answer::Found {
                relay,
                core,
                addresses,
                ..
            }) => {
                hub.reached_at(&relay, addresses);
                (relay, core)
            }
            // Not found within that wait, no location server reachable, or
            // too many lookups waiting there: asked again, as below.
            Ok(moqt_location::lookup::Answer::NotFound | moqt_location::lookup::Answer::Busy)
            | Err(moqt_location::lookup::LookupError::Unavailable) => (String::new(), None),
            Err(moqt_location::lookup::LookupError::TooLong) => return,
        };
        // On a server with a relay per core, a device on another core of
        // this one is reached as at a peer, on its core.
        let own_core = hub
            .register
            .borrow()
            .as_ref()
            .map(cores::CoreRegister::core);
        let here = core.is_none() || core == own_core;
        let place = (relay, core);
        let relay = &place.0;
        if relay.is_empty() {
        } else if own.as_ref() == Some(relay) && here {
            if hub.holds(&namespace) {
                // Here: the track will come from below.
                return;
            }
        } else if avoid.as_ref() == Some(&place) && avoided < AVOID_TRIES {
            avoided += 1;
        } else if let Some(found) = hub.peer(&locator, relay, core, own.clone()).await {
            let mut state = hub.state.borrow_mut();
            let state = &mut *state;
            if let Some(mut track) = state.tracks.get_mut(&id) {
                state.waiting.remove(&track.name);
                hub.ask(id, &mut track, found);
            }
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(1));
    }
}

impl Hub {
    /// The location service said where a core relay takes connections.
    fn reached_at(&self, relay: &str, addresses: Arc<Addresses>) {
        let mut servers = self.servers.borrow_mut();
        match servers.get_mut(relay) {
            Some(known) => *known = addresses,
            None => {
                servers.insert(relay.to_string(), addresses);
            }
        }
    }

    /// The session to a peer core relay by name, linking to it first if
    /// there is none: at the first of its addresses to answer, each tried a
    /// moment after the one before. Served like every session, so what it
    /// sends back arrives.
    async fn peer(
        self: &Rc<Self>,
        locator: &Locator,
        name: &str,
        core: Option<u8>,
        own: Option<String>,
    ) -> Option<(u64, Session)> {
        let key: Place = (name.to_string(), core);
        let lock = self
            .peer_connecting
            .borrow_mut()
            .entry(key.clone())
            .or_default()
            .clone();
        let asked = Instant::now();
        let mut in_vain = lock.lock().await;
        if self.stopped() {
            return None;
        }
        // A peer that told us GOAWAY, as before its certificate ends,
        // is linked to anew.
        if let Some(found) = self.peers.borrow().get(&key) {
            if found.1.goaway().is_none() && found.1.connection().close_reason().is_none() {
                return Some(found.clone());
            }
        }
        // Tried while this one waited for its turn: many that want the same
        // silent peer do not wait for it one after the other.
        if in_vain.is_some_and(|at| at >= asked) {
            return None;
        }
        let itself = locator.own.filter(|_| own.as_deref() == Some(name));
        let mut addresses: Vec<SocketAddr> = itself.into_iter().collect();
        {
            // With a device found there, then in the lists of core relays.
            let (servers, named) = (self.servers.borrow(), self.named.borrow());
            let listed = named.values().flatten();
            let listed = listed.filter(|relay| relay.name == name);
            let listed = listed.map(|relay| &relay.addresses);
            for address in servers
                .get(name)
                .into_iter()
                .chain(listed)
                .flat_map(|at| at.each())
            {
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        // A peer's core is named in the link's first connection ID, so the
        // kernel there delivers it to that core.
        let mut config = locator.config.clone();
        if let Some(core) = core {
            moqt_quic::shared_port::to_core(&mut config, usize::from(core));
        }
        let server_name = if self.checking {
            device_auth::server_name(device_auth::ServerRole::CoreRelay, name)
        } else {
            locator.server_name.clone()
        };
        let mut options = vec![implementation_option()];
        if let Some(own) = own {
            options.push(KeyValue::Bytes(
                moqt_location::PEER_OPTION,
                own.into_bytes(),
            ));
        }
        let mut tries = tokio::task::JoinSet::new();
        // When the one tried last has had its time, too.
        let mut limit = PEER_CONNECT_TIMEOUT;
        for (n, address) in (0..).zip(addresses) {
            let after = NEXT_ADDRESS * n;
            limit = PEER_CONNECT_TIMEOUT + after;
            let (endpoint, checking) = (locator.endpoint.clone(), self.checking);
            let (config, server_name) = (config.clone(), server_name.clone());
            let options = options.clone();
            tries.spawn_local(async move {
                tokio::time::sleep(after).await;
                let connection = endpoint
                    .connect_with(config, address, &server_name)
                    .ok()?
                    .await
                    .ok()?;
                if checking && !is_server(&connection, &server_name, PEER) {
                    connection.close(0u32.into(), b"not the peer named");
                    return None;
                }
                Session::start(connection, Role::Client, options).await.ok()
            });
        }
        let linking = async {
            while let Some(tried) = tries.join_next().await {
                if let Ok(Some(session)) = tried {
                    return Some(session);
                }
            }
            None
        };
        // A peer that does not answer is given up soon, and asked again
        // later by the search that wanted it.
        let linked = tokio::time::timeout(limit, linking).await;
        let Ok(Some(session)) = linked else {
            *in_vain = Some(Instant::now());
            return None;
        };
        session.connection().set_probe_every(Some(PROBE_EVERY));
        let session_id = self.state.borrow_mut().next_id();
        self.peers
            .borrow_mut()
            .insert(key.clone(), (session_id, session.clone()));
        self.peer_sessions.borrow_mut().insert(session_id);
        if let Some(linked) = &*self.peers_linked.borrow() {
            let _ = linked.send((key, session_id, session.clone()));
        }
        Some((session_id, session))
    }
}

/// Serves the sessions we open to peers, each in a task of its own beside
/// this one. A peer is linked to from wherever it is first needed, as from a
/// request of a relay below, and those share one turn on the thread
/// ([`turns`]): served there, every call to the peer would share it too.
async fn serve_peers(hub: Rc<Hub>, mut links: mpsc::UnboundedReceiver<(Place, u64, Session)>) {
    while let Some((place, session_id, session)) = links.recv().await {
        let hub = hub.clone();
        spawn_local(async move {
            run_session(&hub, session_id, &session, None, false).await;
            let mut peers = hub.peers.borrow_mut();
            if peers.get(&place).is_some_and(|(id, _)| *id == session_id) {
                peers.remove(&place);
            }
            hub.peer_sessions.borrow_mut().remove(&session_id);
        });
    }
}

/// The longest a datagram may wait to be sent, in milliseconds: the
/// shortest of `own` and what is asked, where 0 asks for nothing (8). For
/// a datagram the timeouts of objects and of subgroups are the same.
fn datagram_wait(own: Duration, asked: impl Iterator<Item = u64>) -> u32 {
    let own = u64::try_from(own.as_millis()).unwrap_or(u64::MAX);
    let shortest = asked.filter(|ms| *ms > 0).fold(own, u64::min);
    u32::try_from(shortest).unwrap_or(u32::MAX)
}

/// [`datagram_wait`] for a subscriber, as its message asks.
fn asked_wait(limits: &Limits, asked: &Parameters) -> u32 {
    let timeouts = [
        asked.object_delivery_timeout,
        asked.subgroup_delivery_timeout,
    ];
    datagram_wait(limits.datagram_wait, timeouts.into_iter().flatten())
}

/// The first wait before a watch refused or ended at a relay elsewhere is
/// asked again, and before a peer that could not be reached is tried
/// again; each wait doubles up to `ASK_AGAIN_MAX`.
const ASK_AGAIN: Duration = Duration::from_millis(50);
const ASK_AGAIN_MAX: Duration = Duration::from_secs(1);

impl Hub {
    /// The watches here changed: what is asked of others follows. The
    /// asking starts with the first watch, so a relay nobody watches at
    /// links to no peer for it.
    fn cover_changed(self: &Rc<Self>) {
        let cover = self.state.borrow().cover();
        let wanted = !cover.is_empty();
        let across = match &*self.locator.borrow() {
            Some(locator) => crossing(&cover, &locator.across),
            None => Cover::new(),
        };
        for (covered, now) in [(&self.cover, cover), (&self.cover_across, across)] {
            covered.0.send_if_modified(|held| {
                let changed = **held != now;
                if changed {
                    *held = Rc::new(now);
                }
                changed
            });
        }
        if wanted && !self.repeating.replace(true) {
            self.keep(spawn_local(repeat_up(self.clone())));
            self.repeat_to_peers();
        }
    }

    /// Asks every core relay of this region and every other core of this
    /// server for what the watches here want, and those of other regions for
    /// what of it crosses. One asked on some of its cores already is asked
    /// again as a whole: the search for another core ends where no location
    /// server names the relay for a while.
    fn repeat_to_peers(self: &Rc<Self>) {
        let across = match &*self.locator.borrow() {
            Some(locator) if self.repeating.get() => !locator.across.is_empty(),
            _ => return,
        };
        let own = self.locations.as_ref().map(|locations| &locations.name);
        for relay in self.named.borrow().values().flatten() {
            if own != Some(&relay.name) && (across || !relay.elsewhere) {
                // Over the link there is, if any: it tells on which cores.
                self.repeat_to(&relay.name, relay.elsewhere, None);
            }
        }
        if let (Some(own), Some(register)) = (own, self.register.borrow().as_ref()) {
            let others = (0..register.cores())
                .filter_map(|core| u8::try_from(core).ok())
                .filter(|core| *core != register.core());
            for core in others {
                self.repeat_to(own, false, Some(core));
            }
        }
    }

    /// Asks one peer, of another region or of this one, on one core of it or
    /// on whichever it gives, unless it is asked there already.
    fn repeat_to(self: &Rc<Self>, name: &str, elsewhere: bool, core: Option<u8>) {
        let mut asked = self.asked.borrow_mut();
        if !asked.entry(name.to_string()).or_default().insert(core) {
            return;
        }
        let (hub, name) = (self.clone(), name.to_string());
        self.keep(spawn_local(async move {
            repeat_to_peer(&hub, &name, elsewhere, core).await;
            let mut asked = hub.asked.borrow_mut();
            if let Some(cores) = asked.get_mut(&name) {
                cores.remove(&core);
                if cores.is_empty() {
                    asked.remove(&name);
                }
            }
        }));
    }

    /// A relay elsewhere could not send us a PUBLISH for a track: the
    /// sessions here that want it are told so, and subscribe by
    /// themselves (3.6.3).
    fn skipped_elsewhere(&self, name: &TrackName) {
        let state = self.state.borrow();
        let wanting = state
            .track_watchers
            .iter()
            .filter(|watcher| !watcher.routes && watcher.wants(name));
        for watcher in wanting {
            watcher.skips.tell(name.clone());
        }
    }
}

/// Holds what the watches here want at the relay above, whichever it is
/// now: asked anew over a new one, and let go over the old one once the
/// new has answered.
async fn repeat_up(hub: Rc<Hub>) {
    let mut cover = hub.cover.0.subscribe();
    let mut changes = hub.upstream_changes.0.subscribe();
    let mut previous = None;
    loop {
        changes.borrow_and_update();
        let above = hub
            .upstream
            .borrow()
            .clone()
            .filter(|(_, above)| above.goaway().is_none());
        let Some((_, above)) = above else {
            previous = None;
            if changes.changed().await.is_err() {
                return;
            }
            continue;
        };
        let changed = async {
            let _ = changes.changed().await;
        };
        previous = Some(hold_cover(&hub, &above, &mut cover, changed, previous.take()).await);
    }
}

/// Holds what the watches here want at one peer core relay, or what of it
/// crosses at one of another region: on one core of it, or on whichever core
/// its kernel gives. Linked to anew after a break or a GOAWAY, the old link
/// let go once the new has answered; tried again while it cannot be reached,
/// as long as a location server says it is there. A peer that says it runs a
/// relay per core is asked on each, over a link of its own.
async fn repeat_to_peer(hub: &Rc<Hub>, name: &str, elsewhere: bool, core: Option<u8>) {
    let mut cover = match elsewhere {
        true => hub.cover_across.0.subscribe(),
        false => hub.cover.0.subscribe(),
    };
    let mut wait = ASK_AGAIN;
    let mut previous = None;
    loop {
        if cover.borrow_and_update().is_empty() {
            previous = None;
            if cover.changed().await.is_err() {
                return;
            }
            continue;
        }
        let Some(locator) = hub.locator.borrow().clone() else {
            return;
        };
        let own = hub
            .locations
            .as_ref()
            .map(|locations| locations.name.clone());
        let here = own.as_deref() == Some(name);
        let Some((_, session)) = hub.peer(&locator, name, core, own).await else {
            let is_named = |relays: &Vec<moqt_location::NamedRelay>| {
                relays.iter().any(|relay| relay.name == name)
            };
            if hub.stopped() || !(here || hub.named.borrow().values().any(is_named)) {
                return;
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(ASK_AGAIN_MAX);
            continue;
        };
        let linked = Instant::now();
        // It may run on more cores, or fewer, than before it started again:
        // each is asked, or the peer as a whole if it has only one.
        let cores = moqt_location::cores_of(session.peer_setup()).unwrap_or(1);
        if !here {
            if cores > 1 {
                for other in (0..cores).filter_map(|core| u8::try_from(core).ok()) {
                    hub.repeat_to(name, elsewhere, Some(other));
                }
            } else {
                hub.repeat_to(name, elsewhere, None);
            }
            if core.is_some() != (cores > 1) {
                return;
            }
        }
        if core.is_some_and(|core| u64::from(core) >= cores) {
            return;
        }
        let gone = async {
            let _ = session.goaway_received().await;
        };
        previous = Some(hold_cover(hub, &session, &mut cover, gone, previous.take()).await);
        // One that takes every link and closes it at once, as it stops, is
        // not linked to as fast as links come up.
        if linked.elapsed() < ASK_AGAIN_MAX {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(ASK_AGAIN_MAX);
        } else {
            wait = ASK_AGAIN;
        }
    }
}

/// The watches held at one session, by what each asks: its number, and
/// the handle that ends it when dropped.
type Held = HashMap<Wanted, (u64, oneshot::Sender<()>)>;

/// Holds the cover at `session` until `ends`: each prefix asked once, one
/// refused or ended there asked again after a wait, one no longer wanted
/// let go. `previous`, the watches held where we asked before, are let go
/// once every first ask here is answered, make before break.
async fn hold_cover(
    hub: &Rc<Hub>,
    session: &Session,
    cover: &mut watch::Receiver<Rc<Cover>>,
    ends: impl std::future::Future<Output = ()>,
    mut previous: Option<Held>,
) -> Held {
    let (answers, mut answered) = mpsc::unbounded_channel();
    let mut held = Held::new();
    let mut number = 0;
    let mut first: Option<HashSet<u64>> = None;
    let mut again: Option<Instant> = None;
    let mut wait = ASK_AGAIN;
    // Whether to go through all that is wanted: at first, when it changed,
    // and when one is to be asked again; not at each answer.
    let mut due = true;
    tokio::pin!(ends);
    loop {
        if std::mem::take(&mut due) {
            again = None;
            let wanted = cover.borrow_and_update().clone();
            // Sorted, as `cover_of` makes it.
            held.retain(|asked, _| wanted.binary_search(asked).is_ok());
            let mut asked = HashSet::new();
            for what in wanted.iter() {
                if held.contains_key(what) {
                    continue;
                }
                number += 1;
                let (cancel, cancelled) = oneshot::channel();
                held.insert(what.clone(), (number, cancel));
                asked.insert(number);
                spawn_local(hold_watch(
                    hub.clone(),
                    session.clone(),
                    what.clone(),
                    number,
                    cancelled,
                    answers.clone(),
                ));
            }
            first.get_or_insert(asked);
        }
        if first.as_ref().is_some_and(HashSet::is_empty) {
            drop(previous.take());
        }
        tokio::select! {
            () = &mut ends => return held,
            changed = cover.changed() => {
                if changed.is_err() {
                    return held;
                }
                due = true;
                wait = ASK_AGAIN;
            }
            Some((what, asked, standing)) = answered.recv() => {
                if let Some(first) = first.as_mut() {
                    first.remove(&asked);
                }
                if standing {
                    wait = ASK_AGAIN;
                } else if held.get(&what).is_some_and(|(number, _)| *number == asked) {
                    held.remove(&what);
                    let at = Instant::now() + wait;
                    again = Some(again.map_or(at, |again| again.min(at)));
                    wait = (wait * 2).min(ASK_AGAIN_MAX);
                }
            }
            () = tokio::time::sleep_until(again.unwrap_or_else(Instant::now)), if again.is_some() => {
                due = true;
            }
        }
    }
}

/// One watch held at a session that routes tracks, until `cancelled` or
/// until it ends there; answers whether it stands, then that it ended.
/// Tracks the relay there could not send us a PUBLISH for go to the
/// sessions here that want them.
async fn hold_watch(
    hub: Rc<Hub>,
    session: Session,
    what: Wanted,
    number: u64,
    mut cancelled: oneshot::Receiver<()>,
    answers: mpsc::UnboundedSender<(Wanted, u64, bool)>,
) {
    let (prefix, name) = what.clone();
    let parameters = Parameters {
        track_name: name,
        ..Parameters::default()
    };
    let asking = tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        session.subscribe_tracks(prefix, parameters),
    );
    let asked = tokio::select! {
        asked = asking => asked,
        _ = &mut cancelled => return,
    };
    let Ok(Ok(mut watch)) = asked else {
        let _ = answers.send((what, number, false));
        return;
    };
    let _ = answers.send((what.clone(), number, true));
    loop {
        tokio::select! {
            skipped = watch.skipped() => match skipped {
                Ok(name) => hub.skipped_elsewhere(&name),
                Err(_) => break,
            },
            _ = &mut cancelled => return,
        }
    }
    let _ = answers.send((what, number, false));
}

/// What a relay above may be: a core relay, or a relay with relays below.
const ABOVE: &[device_auth::ServerRole] = &[
    device_auth::ServerRole::CoreRelay,
    device_auth::ServerRole::Relay,
];
/// What a peer must be.
const PEER: &[device_auth::ServerRole] = &[device_auth::ServerRole::CoreRelay];

/// Whether the server on a connection we opened is the one we meant:
/// its certificate names a server of one of `roles` whose own
/// name, `<name>.<role>.<network>`, is the one we connected to. TLS has
/// checked the certificate against the issuer and that name as a host
/// already; this checks the role and name the certificate itself carries.
fn is_server(
    connection: &quinn::Connection,
    server_name: &str,
    roles: &[device_auth::ServerRole],
) -> bool {
    matches!(
        device_auth::peer_identity(connection),
        Some(device_auth::Identity::Server { role, name })
            if roles.contains(&role) && device_auth::server_name(role, &name) == server_name
    )
}

/// How many streams of one kind a session holds open, and how many it may.
struct Allowance {
    open: Rc<Cell<u32>>,
    limit: u32,
    max: u32,
}

impl Allowance {
    fn new(start: u32, max: u32) -> Allowance {
        Allowance {
            open: Rc::new(Cell::new(0)),
            limit: start.max(1),
            max: max.max(start).max(1),
        }
    }

    /// Counts a stream the peer opened, until the `Open` returned is
    /// dropped. Returns the new limit too when half of the old one is in
    /// use, so the peer never waits for more.
    fn opened(&mut self) -> (Open, Option<u32>) {
        self.open.set(self.open.get() + 1);
        let open = Open(self.open.clone());
        if self.open.get() < self.limit / 2 || self.limit >= self.max {
            return (open, None);
        }
        self.limit = self.limit.saturating_mul(2).min(self.max);
        (open, Some(self.limit))
    }
}

/// A stream counted in an allowance while it is served: the task serving
/// it holds this, and the count goes down when the task ends.
struct Open(Rc<Cell<u32>>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// New connections taken at a rate: the connections that may start now,
/// up to a tenth of a second's worth, and when they were last counted.
#[derive(Default)]
struct Pace {
    room: f64,
    counted: Option<Instant>,
}

impl Pace {
    /// Whether one more connection may start now, at `per_second`; it is
    /// counted if so.
    fn admit(&mut self, per_second: u64, now: Instant) -> bool {
        let rate = per_second as f64;
        let most = (rate / 10.0).max(1.0);
        self.room = match self.counted {
            Some(counted) => {
                (self.room + now.duration_since(counted).as_secs_f64() * rate).min(most)
            }
            None => most,
        };
        self.counted = Some(now);
        if self.room < 1.0 {
            return false;
        }
        self.room -= 1.0;
        true
    }
}

impl Hub {
    /// Whether a new connection may start now under
    /// `Limits::handshakes_per_second`; counted if so.
    fn paced(&self) -> bool {
        let per_second = self.limits.handshakes_per_second;
        per_second == 0 || self.pace.borrow_mut().admit(per_second, Instant::now())
    }
}

/// A place among the handshakes in progress, given back when dropped.
struct Handshake(Rc<Hub>);

impl Handshake {
    fn begin(hub: &Rc<Hub>) -> Handshake {
        add(&hub.handshakes, 1);
        Handshake(hub.clone())
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.handshakes.set(self.0.handshakes.get() - 1);
    }
}

/// One session, from its handshake to its end.
async fn session(hub: Rc<Hub>, connecting: quinn::Connecting, place: Handshake) {
    // The QUIC handshake and the SETUP within one time: a device that
    // gave up its try holds no place.
    let deadline = tokio::time::Instant::now() + hub.limits.handshake_within;
    let connection = match tokio::time::timeout_at(deadline, connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(_)) => return,
        Err(_) => {
            add(&hub.handshakes_late, 1);
            return;
        }
    };
    match moqt_quic::key_exchange(&connection) {
        Some(KeyExchange::Hybrid) => add(&hub.handshakes_hybrid, 1),
        Some(KeyExchange::P256) => add(&hub.handshakes_p256, 1),
        _ => {}
    }
    // A NAT probe on the same port, told apart by its ALPN: no session.
    if moqt_quic::probe::is_probe(&connection) {
        drop(place);
        return probe::serve(hub, connection).await;
    }
    let mut options = vec![implementation_option()];
    // On a server with a relay per core, how many.
    if let Some(register) = hub.register.borrow().as_ref() {
        options.push(KeyValue::Int(moqt_location::CORES_OPTION, register.cores()));
    }
    // Our time, before anything is checked, so a device refused for a
    // count ahead of our clock has it.
    if hub.limits.clock.synchronised() {
        options.push(KeyValue::Int(
            moqt_location::TIME_OPTION,
            moqt_location::now_ms(),
        ));
    }
    let starting = Session::start(connection.clone(), Role::Server, options);
    let session = match tokio::time::timeout_at(deadline, starting).await {
        Ok(Ok(session)) => session,
        Ok(Err(_)) => return,
        Err(_) => {
            add(&hub.handshakes_late, 1);
            connection.close(
                quinn::VarInt::from_u32(session_error::CONTROL_MESSAGE_TIMEOUT as u32),
                b"no session in time",
            );
            return;
        }
    };
    drop(place);
    let who = match identify(&hub, &session) {
        Ok(who) => who,
        Err(why) => {
            add(&hub.devices_refused, 1);
            session.close(session_error::UNAUTHORIZED, why);
            return;
        }
    };
    // The soft limit is for devices: peer core relays, relays below
    // and servers whose certificate says what they are are always taken,
    // as calls across the network need them.
    let limited = match who {
        Who::Peer | Who::RelayBelow { .. } | Who::Renewing(_) => false,
        Who::Server(_) => !hub.checking,
        Who::Device(_) => true,
    };
    if limited && hub.sessions.get() >= hub.limits.sessions_max {
        add(&hub.redirected, 1);
        // The rare redirect keeps its state on the heap, so the task of
        // every session is not sized for it.
        Box::pin(send_elsewhere(&hub, &session, &hub.limits.elsewhere)).await;
        return;
    }
    // A draining relay takes no new devices.
    let elsewhere = match &who {
        Who::Device(_) => hub.next_elsewhere(&session),
        _ => None,
    };
    if let Some(elsewhere) = elsewhere {
        add(&hub.drained, 1);
        Box::pin(send_elsewhere(&hub, &session, &elsewhere)).await;
        return;
    }
    let counted = match &who {
        Who::Device(device) | Who::Renewing(device) => Some(device.connect_count),
        Who::RelayBelow { connect_count, .. } => Some(*connect_count),
        _ => None,
    };
    // A count far ahead of our clock would win every comparison for good.
    if let (Some(_), Some(count)) = (&hub.locations, counted) {
        if count > moqt_location::count_limit(hub.limits.count_ahead_max) {
            add(&hub.devices_ahead, 1);
            session.close(
                session_error::UNAUTHORIZED,
                "connect count ahead of the clock",
            );
            return;
        }
    }
    // The name a verified device is checked under; none for sessions
    // that are not checked.
    let scope = match &who {
        Who::Device(device) | Who::Renewing(device) => device.verified.clone().map(Rc::new),
        _ => None,
    };
    if matches!(who, Who::Device(_)) && scope.is_some() {
        add(&hub.devices_verified, 1);
    }
    // One session per verified device. A device that connects
    // again after a crash would otherwise find its old session holding
    // its tracks until the idle timeout; the higher connect count is the
    // newer session, and the older one is ended at once. A connect older
    // than the session here is refused. Only names from certificates
    // count, so nobody can end another device's session.
    let connect_count = counted.unwrap_or(0);
    if let Some(name) = &scope {
        let here = hub
            .ruled
            .borrow()
            .get(&**name)
            .map(|older| (older.connect_count, older.session_id, older.session.clone()));
        if here
            .as_ref()
            .is_some_and(|(known, _, _)| *known >= connect_count)
        {
            add(&hub.devices_older, 1);
            session.close(
                session_error::UNAUTHORIZED,
                "a newer session of this device is here",
            );
            return;
        }
        let moves = session
            .peer_setup()
            .iter()
            .any(|option| option.kind() == moqt_location::MOVE_OPTION);
        // Its session on another core of this server, asked before
        // the older session here is touched: a connect the register
        // refuses, as a newer session is on another core, ends nothing
        // here.
        let taken = hub
            .register
            .borrow()
            .as_ref()
            .is_none_or(|register| register.arrive(name, connect_count, moves));
        if !taken {
            add(&hub.devices_older, 1);
            session.close(
                session_error::UNAUTHORIZED,
                "a newer session of this device is here",
            );
            return;
        }
        // The older session here, a renewing server's as a device's.
        if let Some((_, older_id, older)) = here {
            if moves {
                // Make before break: the new session takes
                // over what the older one publishes, the device closes
                // the older one; we end it once it carries no call.
                add(&hub.devices_moved, 1);
                spawn_local(leave_when_idle(hub.clone(), older_id, older));
            } else {
                add(&hub.devices_replaced, 1);
                older.close(session_error::NO_ERROR, "the device connected again");
            }
        }
    }
    let session_id = hub.state.borrow_mut().next_id();
    add(&hub.sessions, 1);
    let peer = matches!(who, Who::Peer);
    let is_device = matches!(who, Who::Device(_));
    let is_relay_below = matches!(who, Who::RelayBelow { .. });
    let probe_every = if peer || is_relay_below {
        PROBE_EVERY
    } else {
        PROBE_CLIENTS_EVERY
    };
    session.connection().set_probe_every(Some(probe_every));
    if peer {
        hub.peer_sessions.borrow_mut().insert(session_id);
    }
    // A relay below: its feed is merged into ours. Its relay entry
    // is entered once the feed starts over this link, as a standby link of
    // it is no way to reach it.
    // What a relay below may serve, from its certificate narrowed by the
    // file: its requests are checked against it, and the
    // lines of its feed.
    // A server's ordinary session may renew on its own path alone; the
    // issuer service watches them all.
    if let Who::Server(Some((role, name))) = &who {
        if *role != device_auth::ServerRole::Enroll {
            let own = moqt_location::renewal::server_namespace(*role, name);
            hub.renewal_paths.borrow_mut().insert(session_id, own);
        }
    }
    let mut relay_grants = None;
    if let Who::RelayBelow { name, scope, .. } = &who {
        hub.relay_names
            .borrow_mut()
            .insert(session_id, name.clone());
        let limited = scope.as_ref().map(|scope| {
            let name = String::from_utf8_lossy(name).into_owned();
            let certificate = Serving::of(scope);
            let limited = hub.relay_scopes.borrow().limit(&name, certificate.clone());
            let (grants, granted) = watch::channel(Rc::new(limited.grants()));
            let (limits, limited) = watch::channel(Rc::new(limited));
            hub.scoped.borrow_mut().insert(
                session_id,
                Scoped {
                    name,
                    session: session.clone(),
                    certificate,
                    limited: limits,
                    grants,
                },
            );
            relay_grants = Some(granted);
            limited
        });
        if hub.locations.is_some() {
            spawn_local(take_feed_below(
                hub.clone(),
                session_id,
                session.clone(),
                name.clone(),
                limited,
            ));
        }
    }
    let claimed = match who {
        Who::Device(device) => Some((device.name, device.connect_count)),
        _ => None,
    };
    if let Some(own) = claimed
        .as_ref()
        .and_then(|(name, _)| moqt_location::device_namespace(name))
    {
        hub.own_names.borrow_mut().insert(session_id, own);
    }
    let grants = scope
        .clone()
        .map(|name| {
            let granted = Rc::new(hub.rules.borrow().grants(&name));
            let (sender, grants) = watch::channel(granted);
            let ruled = Ruled {
                session_id,
                session: session.clone(),
                connect_count,
                grants: sender,
            };
            hub.ruled.borrow_mut().insert(name, ruled);
            grants
        })
        .or(relay_grants);
    let device = hub.locations.as_ref().zip(claimed);
    if let Some((locations, (device, connect_count))) = &device {
        locations.feed.arrived(device, *connect_count, session_id);
    }
    if is_device {
        hub.devices.borrow_mut().insert(session_id, session.clone());
        if let Some(name) = &scope {
            hub.device_names
                .borrow_mut()
                .insert(session_id, name.clone());
        }
    }
    if is_relay_below {
        hub.relays_below
            .borrow_mut()
            .insert(session_id, session.clone());
        // One that comes while we drain is served, and told like those that
        // were here, so it moves nothing to us. Not without a place to go
        // to: it would link to us again at once.
        let elsewhere = hub.next_elsewhere(&session);
        if let Some(elsewhere) = elsewhere.filter(|uri| !uri.is_empty()) {
            hub.send_away(session.clone(), elsewhere);
        }
    }
    // A session that asked hears whether we reach the core, now if we are
    // cut off, and whenever that changes.
    let wants_reach = session
        .peer_setup()
        .iter()
        .any(|option| option.kind() == REACH_OPTION);
    if wants_reach {
        hub.reach_below
            .borrow_mut()
            .insert(session_id, session.clone());
        if let Some(cut) = hub.cut_off_now() {
            add(&hub.reach_sent, 1);
            let below = session.clone();
            spawn_local(async move {
                let _ = below.send_reach(cut.core, cut.cut_off_ms).await;
            });
        }
    }
    let winding = spawn_local(wind_down(
        hub.clone(),
        session_id,
        session.clone(),
        is_relay_below,
    ));
    if is_relay_below {
        // Its requests, thousands, share one turn on the thread; those its
        // end wakes run on after it. Boxed, so that a device's task has no
        // room for it.
        let requests = tokio::task::LocalSet::new();
        Box::pin(turns::in_turns(requests.run_until(run_session(
            &hub, session_id, &session, grants, is_device,
        ))))
        .await;
        spawn_local(turns::in_turns(requests));
    } else {
        run_session(&hub, session_id, &session, grants, is_device).await;
    }
    winding.abort();
    hub.reach_below.borrow_mut().remove(&session_id);
    hub.devices.borrow_mut().remove(&session_id);
    hub.device_names.borrow_mut().remove(session_id);
    hub.own_names.borrow_mut().remove(&session_id);
    hub.relays_below.borrow_mut().remove(&session_id);
    // Each request's task removes what it registered once it sees the
    // session end.
    hub.sessions.set(hub.sessions.get() - 1);
    // A newer session of the device may have taken its place.
    if let Some(name) = &scope {
        let mut ruled = hub.ruled.borrow_mut();
        if ruled
            .get(&**name)
            .is_some_and(|ours| ours.session_id == session_id)
        {
            ruled.remove(&**name);
        }
        if let Some(register) = hub.register.borrow().as_ref() {
            register.left(name, connect_count);
        }
    }
    hub.scoped.borrow_mut().remove(&session_id);
    hub.relay_names.borrow_mut().remove(session_id);
    hub.renewal_paths.borrow_mut().remove(&session_id);
    if peer {
        hub.peer_sessions.borrow_mut().remove(&session_id);
    }
    if let Some((locations, (device, _))) = &device {
        locations.feed.departed(device, session_id);
    }
}

/// How often a session waiting for its call to end, to be asked to
/// reconnect, looks again; its call is over once it has carried no call
/// (no voice for `VOICE_QUIET`) for `CALL_QUIET` checks in a row (a
/// second), not in a moment while the call's track is moved, as after a
/// fault upstream.
const CALL_CHECK: Duration = Duration::from_millis(200);
const CALL_QUIET: u32 = 5;

/// Keeps a session within the certificates it was opened with, as TLS checks them only at the handshake. A session whose
/// peer's certificate is about to end is asked to reconnect (GOAWAY to the
/// same relay) at random within `wind_down` before it ends; once this
/// relay has a newer certificate, a session opened with the old one is
/// asked at random over the time the old one has left, so the sessions of
/// a relay do not all come back at once. Each is asked no later than
/// `expiry_margin` before the end. A device or server in a call is asked
/// once the call is over, a second after its voice stopped for
/// `VOICE_QUIET`; a relay below at its time, as it moves its
/// tracks make before break. One that stays is closed: a device or server
/// after the GOAWAY timeout, any session when the certificate ends.
async fn wind_down(hub: Rc<Hub>, session_id: u64, session: Session, relay_below: bool) {
    let own = hub.credentials.borrow().clone();
    let peer_ends = device_auth::peer_not_after(session.connection());
    // A device or server is asked only after its quiet second, which
    // must fit before the margin too.
    let margin = if relay_below {
        hub.limits.expiry_margin
    } else {
        hub.limits.expiry_margin + CALL_CHECK * CALL_QUIET
    };
    let Some(going) = moqt_quic::time_to_go(
        own.as_ref(),
        peer_ends,
        margin,
        hub.limits.wind_down,
        |first, last| hub.between(first, last),
    )
    .await
    else {
        return;
    };
    let ends_at = going.ends;
    if !relay_below {
        hub.call_ended(session_id, ends_at).await;
    }
    let left = ends_at.saturating_duration_since(Instant::now());
    if !left.is_zero() && going.asked {
        add(&hub.sent_to_reconnect, 1);
        let stay = if relay_below {
            left
        } else {
            hub.limits.goaway_timeout.min(left)
        };
        if session.send_goaway(b"", millis(stay)).await.is_ok()
            && tokio::time::timeout(stay, session.closed()).await.is_ok()
        {
            return;
        }
        if stay < left {
            // Not while a call runs on it, as one may have come since.
            if !relay_below {
                hub.call_ended(session_id, ends_at).await;
            }
            if Instant::now() < ends_at {
                session.close(session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
                return;
            }
        }
    }
    tokio::time::sleep_until(ends_at).await;
    // A call is never cut by a certificate's end: it ends
    // first, within the longest call.
    if !relay_below {
        hub.call_ended(session_id, ends_at + hub.limits.longest_call)
            .await;
    }
    if session.connection().close_reason().is_none() {
        add(&hub.closed_at_expiry, 1);
        session.close(session_error::UNAUTHORIZED, "certificate expired");
    }
}

/// Ends this core's sessions of devices that connected again on another
/// core of the server: at once after a crash, once the
/// call is over for a device that moves.
async fn end_for_other_cores(
    hub: Rc<Hub>,
    mut endings: tokio::sync::mpsc::UnboundedReceiver<cores::Ending>,
) {
    while let Some(ending) = endings.recv().await {
        let older = hub
            .ruled
            .borrow()
            .get(&ending.name)
            .filter(|ours| ours.connect_count <= ending.connect_count)
            .map(|ours| (ours.session_id, ours.session.clone()));
        let Some((older_id, older)) = older else {
            continue;
        };
        if ending.moves {
            add(&hub.devices_moved, 1);
            spawn_local(leave_when_idle(hub.clone(), older_id, older));
        } else {
            add(&hub.devices_replaced, 1);
            older.close(session_error::NO_ERROR, "the device connected again");
        }
    }
}

/// An older session of a device that moved make before break:
/// the device closes it once its new session has taken over; if it
/// does not, it is ended once it carries no call, within the longest call.
async fn leave_when_idle(hub: Rc<Hub>, session_id: u64, session: Session) {
    let until = Instant::now() + hub.limits.longest_call;
    tokio::select! {
        _ = session.closed() => {}
        _ = hub.call_ended(session_id, until) => {
            session.close(session_error::NO_ERROR, "a newer session of the device took over");
        }
    }
}

/// A namespace the draft reserves (2.4.3), other than the one our own
/// extension defines: `.relay/<role>/<name>`, where servers renew their
/// certificates. A renewing session is held to its own
/// path, a server's ordinary session may use only its own
/// (`Hub::renewal_paths`), the issuer service watches them all, and no
/// device ever has one.
fn reserved(namespace: &Namespace) -> bool {
    is_reserved(namespace)
        && namespace.fields().first().map(Vec::as_slice)
            != Some(moqt_location::renewal::RELAY_NAMESPACE.as_bytes())
}

/// Serves one session until it ends: its requests and its subgroup
/// streams. Its datagrams go to the hub's pool meanwhile ([`Passing`]).
/// Every session runs here, the link to the relay above
/// included. A device's limits rise only to the device maximums.
async fn run_session(
    hub: &Rc<Hub>,
    session_id: u64,
    session: &Session,
    grants: Option<GrantsWatch>,
    device: bool,
) {
    let connection = session.connection().clone();
    let limits = &hub.limits;
    let (requests_max, streams_max) = if device {
        (
            limits.requests_max.min(limits.device_requests_max),
            limits.streams_max.min(limits.device_streams_max),
        )
    } else {
        (limits.requests_max, limits.streams_max)
    };
    let mut requests = Allowance::new(limits.requests_start, requests_max);
    connection.set_max_concurrent_bi_streams(requests.limit.into());
    let mut streams = Allowance::new(limits.streams_start, streams_max);
    connection.set_max_concurrent_uni_streams(streams.limit.into());
    let _passing = Passing::begin(hub, session_id, session);
    loop {
        tokio::select! {
            // Each task is spawned as it is: a future wrapped in another
            // is held twice in the task.
            incoming = session.accept_request() => {
                let Ok(incoming) = incoming else { break };
                let (open, limit) = requests.opened();
                if let Some(limit) = limit {
                    connection.set_max_concurrent_bi_streams(limit.into());
                }
                spawn_local(request(
                    hub.clone(),
                    session_id,
                    session.clone(),
                    incoming,
                    grants.clone(),
                    open,
                ));
            }
            stream = session.accept_subgroup() => {
                let Ok(stream) = stream else { break };
                let (open, limit) = streams.opened();
                if let Some(limit) = limit {
                    connection.set_max_concurrent_uni_streams(limit.into());
                }
                spawn_local(subgroup(hub.clone(), session_id, stream, open));
            }
        }
    }
}

/// A session whose datagrams are passed on, while it is held.
struct Passing<'a> {
    hub: &'a Hub,
    session_id: u64,
}

impl<'a> Passing<'a> {
    /// The datagrams of all sessions go to one pool, read by one task: a
    /// session's own is not woken for them.
    fn begin(hub: &'a Hub, session_id: u64, session: &Session) -> Self {
        debug_assert!(hub.passing_begun.get(), "nobody reads the pool");
        hub.passing.borrow_mut().insert(session_id, session.clone());
        session
            .connection()
            .pool_datagrams(&hub.datagrams, session_id);
        Self { hub, session_id }
    }
}

impl Drop for Passing<'_> {
    fn drop(&mut self) {
        self.hub.passing.borrow_mut().remove(&self.session_id);
    }
}

/// Passes on the datagrams of all sessions, as many as came at a time.
async fn pass_datagrams(hub: Weak<Hub>, pool: quinn::DatagramPool) {
    let mut came = Vec::new();
    loop {
        pool.read(&mut came).await;
        let Some(hub) = hub.upgrade() else { return };
        hub.pass(&mut came);
    }
}

/// Who a session is, as far as devices go.
struct Identity {
    name: Vec<u8>,
    connect_count: u64,
    /// The namespace of a device that showed a certificate.
    verified: Option<Namespace>,
}

/// Who a session is.
enum Who {
    /// A device: verified by its certificate, or only named in its SETUP
    /// where devices are not checked.
    Device(Identity),
    /// A relay below, by its name, linking up to us.
    RelayBelow {
        name: Vec<u8>,
        connect_count: u64,
        /// What its certificate lets it serve, where certificates are
        /// checked; without checks, anything.
        scope: Option<device_auth::Scope>,
    },
    /// A peer core relay: its requests are never passed on.
    Peer,
    /// A relay or location server renewing its own certificate: it shows its certificate and claims nothing, and is held to
    /// `.relay/<role>/<name>` as a device is to its namespace, with one
    /// session per name. Not a device: it is in no location feed.
    Renewing(Identity),
    /// Any other server, by its certificate's role and name: telesto, a
    /// director, the issuer service; without checks, anything at all.
    Server(Option<(device_auth::ServerRole, String)>),
}

/// Finds out who a session is. Where certificates are checked, the certificate decides, which TLS has verified against the
/// issuer: a device's name is its namespace; a server's name carries its
/// role, and what a server claims in its SETUP must match it. A relay may
/// link up only with a relay certificate of the name it gives, and only a
/// core relay may be a peer; telesto and directors may connect; a
/// session without a certificate may not. Without checks, the SETUP alone
/// says who a session is. `Err` says why it must be closed.
fn identify(hub: &Hub, session: &Session) -> Result<Who, &'static str> {
    use device_auth::{Identity as Certified, ServerRole};
    let setup = session.peer_setup();
    let relay_claim = moqt_location::relay_name_of(setup);
    let peer_claim = moqt_location::peer_name_of(setup);
    let device_claim = moqt_location::device_name_of(setup);
    let connect_count = moqt_location::connect_count_of(setup);
    if !hub.checking {
        if let Some(name) = relay_claim {
            let connect_count = connect_count.ok_or("no connect count")?;
            return Ok(Who::RelayBelow {
                name,
                connect_count,
                scope: None,
            });
        }
        if peer_claim.is_some() {
            return Ok(Who::Peer);
        }
        return Ok(match (device_claim, connect_count) {
            (Some(name), Some(connect_count)) => Who::Device(Identity {
                name,
                connect_count,
                verified: None,
            }),
            _ => Who::Server(None),
        });
    }
    match device_auth::peer_identity(session.connection()) {
        None => Err("no certificate"),
        Some(Certified::Device(name)) => {
            if relay_claim.is_some() || peer_claim.is_some() {
                return Err("a device is no relay");
            }
            if device_claim.is_some_and(|claimed| claimed != name.as_bytes()) {
                return Err("name other than the certificate's");
            }
            let namespace =
                moqt_location::device_namespace(name.as_bytes()).ok_or("name is no namespace")?;
            Ok(Who::Device(Identity {
                name: name.into_bytes(),
                connect_count: connect_count.ok_or("no connect count")?,
                verified: Some(namespace),
            }))
        }
        Some(Certified::Server { role, name }) => {
            if device_claim.is_some() {
                return Err("a server is no device");
            }
            if let Some(claimed) = relay_claim {
                if role != ServerRole::Relay || claimed != name.as_bytes() {
                    return Err("relay name other than the certificate's");
                }
                let connect_count = connect_count.ok_or("no connect count")?;
                let scope = device_auth::peer_scope(session.connection()).unwrap_or_default();
                return Ok(Who::RelayBelow {
                    name: claimed,
                    connect_count,
                    scope: Some(scope),
                });
            }
            if let Some(claimed) = peer_claim {
                if role != ServerRole::CoreRelay || claimed != name.as_bytes() {
                    return Err("peer name other than the certificate's");
                }
                return Ok(Who::Peer);
            }
            if matches!(
                role,
                ServerRole::Relay | ServerRole::CoreRelay | ServerRole::LocationServer
            ) {
                let namespace = moqt_location::renewal::server_namespace(role, &name);
                return Ok(Who::Renewing(Identity {
                    name: namespace.fields().join(&b'/'),
                    connect_count: connect_count.ok_or("no connect count")?,
                    verified: Some(namespace),
                }));
            }
            match role {
                // The issuer service hears certificate requests and answers
                // them in devices' namespaces.
                ServerRole::CallServer | ServerRole::Director | ServerRole::Enroll => {
                    Ok(Who::Server(Some((role, name))))
                }
                _ => Err("role not taken here"),
            }
        }
    }
}

/// The soft limit: tells a new session where to go instead, refuses
/// whatever it asks meanwhile (with GOING_AWAY, 9.2), and closes it if it
/// stays past the timeout.
async fn send_elsewhere(hub: &Hub, session: &Session, elsewhere: &[u8]) {
    let timeout = hub.limits.goaway_timeout;
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    if session.send_goaway(elsewhere, timeout_ms).await.is_err() {
        return;
    }
    let refusing = async {
        while let Ok(incoming) = session.accept_request().await {
            // Refused by the session, as a GOAWAY has been sent.
            let _ = incoming.request().await;
        }
    };
    if tokio::time::timeout(timeout, refusing).await.is_err() {
        session.close(session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
    }
}

async fn request(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    incoming: Incoming,
    grants: Option<GrantsWatch>,
    _open: Open,
) {
    let Ok(Some(request)) = incoming.request().await else {
        return;
    };
    // A device asks for the directors this relay holds: served here,
    // without a rule, and never passed on.
    if let Message::Subscribe {
        namespace, name, ..
    } = &request.message
    {
        if namespace.fields() == [moqt_location::renewal::RELAY_NAMESPACE.as_bytes()]
            && name == DIRECTORS_TRACK
        {
            return serve_directors(hub, session_id, &session, request).await;
        }
    }
    let want = Want::of(&request.message);
    if !hub.may_renew_there(session_id, want.as_ref()) {
        add(&hub.requests_outside, 1);
        let outside = refusal(request_error::UNAUTHORIZED, "another server's renewal path");
        let _ = request.reject(outside).await;
        return;
    }
    let guard = Guard::new(grants, want);
    if !guard.allowed_now() {
        add(&hub.requests_outside, 1);
        let outside = refusal(request_error::UNAUTHORIZED, "not allowed by the rules");
        let _ = request.reject(outside).await;
        return;
    }
    // The relay above asks for our location feed over our link;
    // nobody else may read it.
    if let (
        Some(locations),
        Message::Subscribe {
            namespace, name, ..
        },
    ) = (&hub.locations, &request.message)
    {
        if *namespace == moqt_location::track_namespace(&locations.name)
            && name == moqt_location::TRACK_NAME
        {
            // Over a standby link the feed starts once the link is active,
            // so the relays above report us under one of them only.
            let from_above = hub.link_sessions.borrow().contains_key(&session_id)
                || hub
                    .upstream
                    .borrow()
                    .as_ref()
                    .is_some_and(|(id, _)| *id == session_id);
            if from_above {
                let track_alias = hub.state.borrow_mut().next_id();
                let active = || active_link(hub.clone(), session_id);
                // Our own clock is the one that counts while it is
                // synchronised, whatever a relay above says.
                let told = if hub.limits.clock.synchronised() {
                    None
                } else {
                    moqt_location::time_of(session.peer_setup())
                };
                return locations
                    .feed
                    .serve(request, &session, track_alias, told, active)
                    .await;
            }
            let refused = refusal(request_error::UNAUTHORIZED, "only the relay above");
            let _ = request.reject(refused).await;
            return;
        }
    }
    // A request's task is as large as the largest kind of request it
    // serves inline. The kinds larger than a SUBSCRIBE, which devices hold
    // for their whole session, are kept on the heap for as long as they
    // last.
    match request.kind() {
        RequestKind::Subscribe => subscribe(hub, session_id, session, request, guard).await,
        RequestKind::PublishNamespace => {
            Box::pin(announce(hub, session_id, session, request, guard)).await
        }
        RequestKind::SubscribeNamespace => Box::pin(watch_namespaces(hub, request, guard)).await,
        RequestKind::Publish => Box::pin(publish(hub, session_id, request, guard)).await,
        RequestKind::SubscribeTracks => {
            watch_tracks(hub, session_id, session, request, guard).await
        }
        RequestKind::Fetch => Box::pin(fetch::fetch(hub, session_id, request, guard)).await,
    }
}

/// The track of `.relay` a device subscribes to for the directors.
const DIRECTORS_TRACK: &[u8] = b"directors";

/// Serves the directors this core holds to a device that subscribed to
/// `.relay/directors`, until it ends the subscription: the whole list at
/// once and again on every change, one object a group, in the form of a
/// director's answer (`director::directors_json`); an empty list when every
/// director has gone. A relay that holds none when asked refuses.
async fn serve_directors(hub: Rc<Hub>, session_id: u64, session: &Session, request: Request) {
    if !hub.devices.borrow().contains_key(&session_id) {
        let refused = refusal(request_error::UNAUTHORIZED, "for devices");
        let _ = request.reject(refused).await;
        return;
    }
    let held = hub.directors.borrow().clone();
    let Some(mut held) = held.filter(|held| !held.borrow().is_empty()) else {
        let refused = refusal(request_error::DOES_NOT_EXIST, "no directors known");
        let _ = request.reject(refused).await;
        return;
    };
    let track_alias = hub.state.borrow_mut().next_id();
    let accepted = Message::SubscribeOk {
        track_alias,
        parameters: Parameters::default(),
        properties: Vec::new(),
    };
    let Ok(mut responder) = request.accept(accepted).await else {
        return;
    };
    let mut group = 0;
    loop {
        let list = held.borrow_and_update().clone();
        let payload = director::directors_json(&list);
        let header = SubgroupHeader {
            track_alias,
            group,
            subgroup: moqt::SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: true,
            first_object: true,
        };
        let Ok(mut writer) = session.open_subgroup(header).await else {
            return;
        };
        let object = moqt::SubgroupObject {
            object: 0,
            properties: None,
            content: moqt::ObjectContent::Payload(payload.as_bytes()),
        };
        if writer.write(&object).await.is_err() {
            return;
        }
        writer.finish();
        group += 1;
        tokio::select! {
            changed = held.changed() => if changed.is_err() { return },
            _ = responder.ended() => return,
        }
    }
}

/// Whether a location filter has an end, which no subscription here may
/// have: nothing on the way of an object looks at where it is.
fn ends(filter: Option<Filter>) -> bool {
    matches!(filter, Some(Filter::ToGroup(..) | Filter::To(..)))
}

fn no_end() -> RequestError {
    refusal(request_error::NOT_SUPPORTED, "location filter with an end")
}

/// A subscriber's SUBSCRIBE, for as long as the subscription lasts.
async fn subscribe(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    mut request: Request,
    mut guard: Guard,
) {
    let Message::Subscribe {
        namespace,
        name,
        parameters,
        ..
    } = &request.message
    else {
        return;
    };
    if reserved(namespace) {
        let reserved = refusal(request_error::DOES_NOT_EXIST, "reserved namespace");
        let _ = request.reject(reserved).await;
        return;
    }
    if ends(parameters.location_filter) {
        let _ = request.reject(no_end()).await;
        return;
    }
    // How long this subscriber waits for a publisher (9.19.6).
    let wait = Duration::from_millis(parameters.rendezvous_timeout.unwrap_or(0));
    let wait = wait.min(hub.limits.wait_max).min(LONGEST_WAIT);
    let streams = Rc::new(Cell::new(0));
    let evicted = Rc::new(Notify::new());
    let downstream = Downstream {
        session_id,
        session,
        live: false,
        paused: parameters.paused == Some(true),
        waits: !wait.is_zero(),
        datagram_wait: asked_wait(&hub.limits, parameters),
        streams: streams.clone(),
        evicted: evicted.clone(),
    };
    let joined = hub.join((namespace.clone(), name.clone()), downstream, wait);
    let (track_id, mut status) = match joined {
        Ok(joined) => joined,
        Err(error) => {
            let _ = request.reject(error).await;
            return;
        }
    };

    // The draft wants the upstream subscription established before
    // SUBSCRIBE_OK goes downstream (7.5). Until then the subscriber may
    // give up, and a track without a publisher is waited for only so long:
    // as this subscriber asked, whatever others that take the track did.
    // Another relay that waits for one answers that it found none itself.
    let deadline = Instant::now() + wait;
    let properties = loop {
        let current = status.borrow_and_update().clone();
        let refused = match current {
            Status::Live(properties) => break properties,
            Status::Failed(error) => Some(error),
            Status::Ended => Some(refusal(request_error::DOES_NOT_EXIST, "track ended")),
            Status::Gone => Some(going_away()),
            Status::Waiting if wait.is_zero() => Some(refusal(
                request_error::DOES_NOT_EXIST,
                "no publisher for this track",
            )),
            Status::Waiting | Status::Pending => {
                let until = hub
                    .kept_until(track_id, deadline)
                    .filter(|_| !wait.is_zero());
                tokio::select! {
                    // Gone without a word: only a publisher ends a track.
                    changed = status.changed() => match changed {
                        Ok(()) => continue,
                        Err(_) => Some(going_away()),
                    },
                    () = tokio::time::sleep_until(until.unwrap_or(deadline)), if until.is_some() => {
                        Some(refusal(request_error::TIMEOUT, "no publisher appeared"))
                    }
                    _ = request.cancelled() => None,
                    _ = guard.lost() => {
                        add(&hub.requests_revoked, 1);
                        Some(refusal(request_error::UNAUTHORIZED, "no longer allowed"))
                    }
                    _ = evicted.notified() => Some(going_away()),
                }
            }
        };
        hub.leave(track_id, session_id);
        if let Some(error) = refused {
            let _ = request.reject(error).await;
        }
        return;
    };
    let accepted = Message::SubscribeOk {
        track_alias: track_id,
        parameters: Parameters {
            largest_object: hub.largest(track_id),
            ..Parameters::default()
        },
        properties: hub.told(session_id, properties),
    };
    let Ok(mut responder) = request.accept(accepted).await else {
        hub.leave(track_id, session_id);
        return;
    };
    hub.set_live(track_id, session_id);

    let end = tokio::select! {
        end = responder.serve(|update| hub.update(track_id, session_id, update)) => {
            Ending::Peer(end)
        }
        over = track_over(&mut status, wait) => over,
        _ = guard.lost() => Ending::Revoked,
        _ = evicted.notified() => Ending::Gone,
    };
    hub.leave(track_id, session_id);
    let _ = match end {
        Ending::Peer(RequestEnd::Cancelled) => return,
        Ending::Peer(RequestEnd::UpdateRefused) => {
            let status = publish_done::UPDATE_FAILED;
            responder
                .done(status, streams.get(), "update refused")
                .await
        }
        Ending::TrackOver => {
            let status = publish_done::TRACK_ENDED;
            responder.done(status, streams.get(), "track ended").await
        }
        Ending::Gone => {
            let status = publish_done::GOING_AWAY;
            responder
                .done(status, streams.get(), "publisher went away")
                .await
        }
        Ending::Revoked => {
            add(&hub.requests_revoked, 1);
            let status = publish_done::UNAUTHORIZED;
            responder
                .done(status, streams.get(), "no longer allowed")
                .await
        }
    };
}

/// How a subscription we serve ended.
enum Ending {
    /// The subscriber ended it, or asked for an update we refuse.
    Peer(RequestEnd),
    /// The publisher ended the track.
    TrackOver,
    /// The publisher went away: the subscriber, a relay, looks for the
    /// track elsewhere.
    Gone,
    /// Changed rules no longer allow it.
    Revoked,
}

/// A device a track published here is sent after: its name, where it
/// is reached, with an empty name if that is not known yet, and the session
/// to the peer core relay there, unless that is here or not reached now.
struct Following {
    device: Vec<u8>,
    place: Place,
    peer: Option<(u64, Session)>,
}

/// Where a device is reached: the core relay at the top of its chain, and
/// that relay's core on a server with a relay per core.
type Place = (String, Option<u8>);

/// How long a lookup that follows a device waits before it is asked
/// again; a device that moves answers it at once.
const FOLLOW_WAIT: Duration = Duration::from_secs(10);

impl Hub {
    /// This core relay as the location service names a place.
    fn own_place(&self) -> Option<Place> {
        let name = self.locations.as_ref()?.name.clone();
        let core = self
            .register
            .borrow()
            .as_ref()
            .map(cores::CoreRegister::core);
        Some((name, core))
    }

    /// Where a PUBLISH into `namespace` from `session_id` is sent besides
    /// the sessions here, at a core relay that finds devices: after the
    /// device of the namespace, from where it is reached now. None for the
    /// device itself, and for a device reached through the publisher's own
    /// link (the relay below delivers there, and its devices' own tracks
    /// come that way). A device found nowhere now, and one at a relay that is
    /// not reached now, may be a moment later: the track, if others take it,
    /// is sent after it then.
    async fn where_to_send(
        self: &Rc<Self>,
        session_id: u64,
        namespace: &Namespace,
    ) -> Option<Following> {
        let locator = self.locator.borrow().clone()?;
        let own = self.own_place()?;
        let mine = self
            .own_names
            .borrow()
            .get(&session_id)
            .is_some_and(|name| name.is_prefix_of(namespace));
        if mine {
            return None;
        }
        let device = namespace.fields().join(&b'/');
        let through = self
            .locations
            .as_ref()
            .and_then(|locations| locations.feed.reached_through(&device));
        if let Some(through) = through {
            if through == session_id || self.siblings(session_id).contains(&through) {
                return None;
            }
            return Some(Following {
                device,
                place: own,
                peer: None,
            });
        }
        let answer = locator.lookups.lookup(&device, Duration::ZERO).await;
        let (relay, core, addresses) = match answer {
            Ok(moqt_location::lookup::Answer::Found {
                relay,
                core,
                addresses,
                ..
            }) => (relay, core, addresses),
            Err(moqt_location::lookup::LookupError::TooLong) => return None,
            Ok(_) | Err(moqt_location::lookup::LookupError::Unavailable) => {
                return Some(Following {
                    device,
                    place: Place::default(),
                    peer: None,
                });
            }
        };
        self.reached_at(&relay, addresses);
        let place = (relay, core);
        if place == own {
            return Some(Following {
                device,
                place,
                peer: None,
            });
        }
        let peer = self
            .peer(&locator, &place.0, place.1, Some(own.0.clone()))
            .await;
        Some(Following {
            device,
            place,
            peer,
        })
    }

    /// Offers a live track to the peer core relay at `place`, and waits
    /// for its answer: whether it takes the track, or has it already.
    async fn offer_to_peer(
        self: &Rc<Self>,
        locator: &Locator,
        track_id: u64,
        place: &Place,
    ) -> bool {
        let own = self
            .locations
            .as_ref()
            .map(|locations| locations.name.clone());
        let Some((peer_id, peer)) = self.peer(locator, &place.0, place.1, own).await else {
            return false;
        };
        let properties = {
            let state = self.state.borrow();
            let Some(track) = state.tracks.get(&track_id) else {
                return false;
            };
            if track.subscribers.iter().any(|s| s.session_id == peer_id) {
                return true;
            }
            let live = match &*track.status.borrow() {
                Status::Live(properties) => properties.clone(),
                _ => return false,
            };
            live
        };
        let (answered, mut answer) = watch::channel(None);
        let target = Target {
            session_id: peer_id,
            session: peer,
            asked: Rc::default(),
            skips: None,
            grants: None,
            answered: Some(answered),
        };
        self.offer(track_id, &properties, vec![target]);
        said(&mut answer).await != Said::NotNow
    }

    /// Whether a track sent after a device still goes to its place: here,
    /// where the device or the relay below takes it by itself; at a peer
    /// core relay, while our link to it takes it.
    fn reaches(&self, track_id: u64, place: &Place) -> bool {
        if self.own_place().as_ref() == Some(place) {
            return true;
        }
        let peer = self.peers.borrow().get(place).map(|(peer_id, _)| *peer_id);
        peer.is_some_and(|peer_id| self.subscribes(track_id, peer_id))
    }

    /// Whether a session subscribes to a track.
    fn subscribes(&self, track_id: u64, session_id: u64) -> bool {
        let state = self.state.borrow();
        state.tracks.get(&track_id).is_some_and(|track| {
            track
                .subscribers
                .iter()
                .any(|subscriber| subscriber.session_id == session_id)
        })
    }
}

/// Whether a track comes from a publisher other than the one that these
/// properties name.
fn other_publisher(track: &Track, properties: &[KeyValue]) -> bool {
    track.uplink.is_some()
        && matches!(&*track.status.borrow(), Status::Live(theirs)
            if publisher_of(theirs) != publisher_of(properties))
}

/// Whether a track left with nobody is kept for the device it is sent
/// after: its follower is told, and the track stays.
fn kept_for_device(state: &State, track_id: u64) -> bool {
    let follower = state
        .tracks
        .get(&track_id)
        .and_then(|track| track.follows.clone());
    if let Some(alone) = &follower {
        alone.notify_one();
    }
    follower.is_some()
}

/// Sends a track published here into a device's namespace after the
/// device, for as long as the track lasts. Where the device is reached,
/// the track is offered until taken there, again after 50 ms doubling to
/// 1 s while the device has not asked for it; `placed` is the answer to
/// the first offer, if one was made. While its place is not known, a lookup
/// waits for the device to appear. Taken, a lookup waits for the device to be reached
/// elsewhere, as when it moves or its relay below moves, and the track is
/// offered there. The place before lets it go once the device's session
/// there ends; a device that comes here takes it as any subscriber does.
/// Left with nobody, as when the device's session or relay was lost
/// without a move, the track is kept for `Limits::follow_hold`: the
/// device is looked up anew and the track offered where it is found,
/// until taken; past the hold with nobody, it goes. Left by the link to
/// the device's place while others take it, as when the network to that
/// peer failed, it is offered there again the same way. Once its publisher
/// went away it is sent after the device no more: another publisher's is
/// followed anew.
async fn follow_device(
    hub: Rc<Hub>,
    track_id: u64,
    device: Vec<u8>,
    mut place: Place,
    placed: Option<Answer>,
) {
    let Some(locator) = hub.locator.borrow().clone() else {
        return;
    };
    let alone = Rc::new(Notify::new());
    let status = {
        let mut state = hub.state.borrow_mut();
        let Some(mut track) = state.tracks.get_mut(&track_id) else {
            return;
        };
        // Its publisher may have gone before this began.
        if track.uplink.is_none() {
            return;
        }
        track.follows = Some(alone.clone());
        track.status.subscribe()
    };
    let mut status = status;
    // Whether the lookup has said where the device is since the last offer:
    // only there is the track offered again, and only after the wait.
    let mut confirmed = placed.is_none();
    let mut taken = match placed {
        Some(mut answer) => tokio::select! {
            said = said(&mut answer) => said != Said::NotNow,
            _ = track_over(&mut status, Duration::ZERO) => return,
        },
        None => place.0.is_empty() || hub.own_place().as_ref() == Some(&place),
    };
    let mut wait = ASK_AGAIN;
    let mut last_offer = tokio::time::Instant::now();
    // Since when nobody takes the track, while it is kept.
    let mut alone_since: Option<tokio::time::Instant> = None;
    loop {
        if alone_since.is_some() && !hub.is_alone(track_id) {
            alone_since = None;
        }
        if !taken && confirmed {
            taken = hub.own_place().as_ref() == Some(&place) || {
                add(&hub.offered_after, 1);
                last_offer = tokio::time::Instant::now();
                hub.offer_to_peer(&locator, track_id, &place).await
            };
            confirmed = false;
        }
        // Taken, the lookup waits long for a move; not yet, it looks
        // again soon, and the track is offered again.
        let lasting = if taken { FOLLOW_WAIT } else { wait };
        let asking = locator
            .lookups
            .lookup_away(&device, lasting, (&place.0, place.1));
        let held = alone_since.map(|since| since + hub.limits.follow_hold);
        let answer = tokio::select! {
            answer = asking => answer,
            _ = track_over(&mut status, Duration::ZERO) => return,
            () = alone.notified() => {
                if !hub.is_followed_by(track_id, &alone) {
                    return;
                }
                let alone_now = hub.is_alone(track_id);
                if alone_now && alone_since.is_none() {
                    alone_since = Some(tokio::time::Instant::now());
                }
                if taken && (alone_now || !hub.reaches(track_id, &place)) {
                    taken = false;
                    confirmed = false;
                    // Refused just now, it was not taken: the wait goes on.
                    if last_offer.elapsed() > ASK_AGAIN_MAX {
                        wait = ASK_AGAIN;
                    }
                }
                continue;
            }
            () = tokio::time::sleep_until(held.unwrap_or_else(tokio::time::Instant::now)), if held.is_some() => {
                if hub.is_alone(track_id) {
                    hub.let_go(track_id);
                    return;
                }
                alone_since = None;
                continue;
            }
        };
        match answer {
            Ok(moqt_location::lookup::Answer::Found {
                relay,
                core,
                addresses,
                ..
            }) => {
                hub.reached_at(&relay, addresses);
                let found = (relay, core);
                if found != place {
                    place = found;
                    taken = false;
                    wait = ASK_AGAIN;
                } else if !taken {
                    wait = (wait * 2).min(ASK_AGAIN_MAX);
                }
                confirmed = true;
            }
            // Nowhere, or no answer: asked again after a wait.
            _ => {
                if paused(&mut status, &mut wait).await {
                    return;
                }
            }
        }
    }
}

/// Waits `wait`, then doubles it up to `ASK_AGAIN_MAX`. True if the track
/// ended meanwhile.
async fn paused(status: &mut watch::Receiver<Status>, wait: &mut Duration) -> bool {
    let over = tokio::select! {
        () = tokio::time::sleep(*wait) => false,
        _ = track_over(status, Duration::ZERO) => true,
    };
    *wait = (*wait * 2).min(ASK_AGAIN_MAX);
    over
}

/// A relay that tracks come from, as [`follow_from_silent`] sees it.
struct Source {
    /// Where the location service places the devices reached over it.
    place: Place,
    /// Below this relay, not a peer.
    below: bool,
    /// The look at all of them that saw it last.
    look: u64,
    health: Health,
    /// While it is silent: its tracks that are followed, and the tasks.
    followed: HashSet<u64>,
    following: tokio::task::JoinSet<()>,
}

/// At a core relay that finds devices: takes tracks away from relays that
/// fell silent, below it or peers it linked to, if their devices are found
/// elsewhere meanwhile.
///
/// A line that breaks for some seconds ends nothing, and nothing moves for
/// that alone: the link is most often back before anything else could be
/// set up. But a device may have left over a line of its own, or its relay
/// by another link, and the relay it left cannot say so while it is silent;
/// its session here would end only at its idle timeout. So the location
/// service is asked, for each track that comes from a silent relay, and
/// only as long as it is silent: while all is well nothing is asked.
///
/// A track a peer sends us after a device here needs none of this: its
/// sender follows the device (`follow_device`), over the peer's own link.
async fn follow_from_silent(hub: Rc<Hub>) {
    let rules = hub.hop_rules.borrow().clone();
    let mut sources: HashMap<u64, Source> = HashMap::new();
    let mut ticks = tokio::time::interval(rules.sample);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for look in 1.. {
        ticks.tick().await;
        let mut any_silent = false;
        {
            let (peers, below) = (hub.peers.borrow(), hub.relays_below.borrow());
            let peers = peers
                .iter()
                .map(|(place, (id, session))| (Some(place), *id, session));
            let below = below.iter().map(|(id, session)| (None, *id, session));
            for (peer, id, session) in peers.chain(below) {
                let source = sources.entry(id).or_insert_with(|| Source {
                    place: peer
                        .cloned()
                        .or_else(|| hub.own_place())
                        .unwrap_or_default(),
                    below: peer.is_none(),
                    look,
                    health: Health::default(),
                    followed: HashSet::new(),
                    following: tokio::task::JoinSet::new(),
                });
                source.look = look;
                hub.judge(id, session, &mut source.health, &rules);
                if source.health.silent {
                    any_silent = true;
                } else if !source.followed.is_empty() {
                    source.followed.clear();
                    source.following = tokio::task::JoinSet::new();
                }
            }
        }
        // A session that ended: its tracks are looked for anew as they are.
        sources.retain(|_, source| source.look == look);
        if !any_silent {
            continue;
        }
        // The tracks that come from each, and those asked for there.
        let state = hub.state.borrow();
        let come = state
            .uplinks
            .iter()
            .map(|((from, _), track)| (*from, *track));
        let mut tracks: Vec<(u64, u64)> = come
            .filter(|(from, _)| sources.get(from).is_some_and(|from| from.health.silent))
            .collect();
        for (from, source) in &sources {
            if source.health.silent {
                let asked = state.tracks.ledger.tracks_of(*from);
                tracks.extend(asked.into_iter().map(|track| (*from, track)));
            }
        }
        for (from, track) in tracks {
            let Some(source) = sources.get_mut(&from) else {
                continue;
            };
            if !source.followed.contains(&track) && hub.may_leave(track, from, source.below) {
                source.followed.insert(track);
                let follow = follow_away(hub.clone(), track, from, source.place.clone());
                source.following.spawn_local(follow);
            }
        }
    }
}

/// Waits until the location service names another place than `place` for the
/// device of a track; then `source`, silent there, counts as gone.
async fn follow_away(hub: Rc<Hub>, id: u64, source: u64, place: Place) {
    let Some(locator) = hub.locator.borrow().clone() else {
        return;
    };
    let found = {
        let state = hub.state.borrow();
        state.tracks.get(&id).map(|track| {
            let device = track.name.0.fields().join(&b'/');
            (device, track.status.subscribe())
        })
    };
    let Some((device, mut status)) = found else {
        return;
    };
    let mut wait = ASK_AGAIN;
    loop {
        let asking = locator
            .lookups
            .lookup_away(&device, FOLLOW_WAIT, (&place.0, place.1));
        let answer = tokio::select! {
            answer = asking => answer,
            _ = track_over(&mut status, Duration::ZERO) => return,
        };
        if let Ok(moqt_location::lookup::Answer::Found {
            relay,
            core,
            addresses,
            ..
        }) = answer
        {
            hub.reached_at(&relay, addresses);
            let found = (relay, core);
            // Here, it comes from below by itself.
            if found != place && hub.own_place().as_ref() != Some(&found) {
                return hub.source_left(id, source);
            }
        }
        if paused(&mut status, &mut wait).await {
            return;
        }
    }
}

impl Hub {
    /// Whether a track comes from the session `source`, or is asked for
    /// there, and is the device's own: one sent into a device is not where
    /// the device is, and follows it. From a relay below, where the device
    /// is `below`, only such tracks count.
    fn may_leave(&self, id: u64, source: u64, below: bool) -> bool {
        let state = self.state.borrow();
        state.tracks.get(&id).is_some_and(|track| {
            let from = track.uplink.map(|(from, _)| from).or(track.source);
            from == Some(source) && track.follows.is_none() && (!below || self.holds(&track.name.0))
        })
    }

    /// The device of a track left `source`, which is silent and cannot say
    /// so: the track is looked for anew, and not there.
    fn source_left(self: &Rc<Self>, id: u64, source: u64) {
        let uplink = {
            let mut state = self.state.borrow_mut();
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return;
            };
            let from = track.uplink.map(|(from, _)| from).or(track.source);
            if from != Some(source) {
                return;
            }
            // Also if it was published to us: looked for, it is not taken
            // from there again, as its session is still open.
            track.source = Some(source);
            track.uplink
        };
        match uplink {
            Some(uplink) => self.source_ended(id, uplink, true),
            None => self.source_gone(id),
        }
    }
}

/// Resolves once the track is over for its subscribers: ended by its
/// publisher, or gone with it. For one that asked to wait `wait` for a
/// publisher, if at all, also once the track lost its publisher and has had
/// none for so long.
async fn track_over(status: &mut watch::Receiver<Status>, wait: Duration) -> Ending {
    let mut until = None;
    loop {
        match &*status.borrow_and_update() {
            Status::Ended | Status::Failed(_) => return Ending::TrackOver,
            Status::Gone => return Ending::Gone,
            Status::Live(_) => until = None,
            Status::Waiting | Status::Pending => {
                let from_now = (!wait.is_zero()).then(|| Instant::now() + wait);
                until = until.or(from_now);
            }
        }
        tokio::select! {
            // Gone without a word: only a publisher ends a track.
            changed = status.changed() => if changed.is_err() {
                return Ending::Gone;
            },
            () = tokio::time::sleep_until(until.unwrap_or_else(Instant::now)), if until.is_some() => {
                return Ending::Gone;
            }
        }
    }
}

fn going_away() -> RequestError {
    refusal(request_error::GOING_AWAY, "publisher went away")
}

/// A publisher's PUBLISH, for as long as the track lasts (9.8).
async fn publish(hub: Rc<Hub>, session_id: u64, mut request: Request, mut guard: Guard) {
    let Message::Publish {
        namespace,
        name,
        track_alias,
        parameters,
        properties,
        ..
    } = &request.message
    else {
        return;
    };
    let refused = if reserved(namespace) {
        Some(refusal(request_error::DOES_NOT_EXIST, "reserved namespace"))
    } else {
        not_understood(properties)
    };
    if let Some(error) = refused {
        let _ = request.reject(error).await;
        return;
    }
    let key = (namespace.clone(), name.clone());
    let uplink = (session_id, *track_alias);
    let properties = hub.signed(session_id, namespace, properties.clone());
    // Who publishes a track has it until it ends: whoever comes second is
    // refused, wherever the two are. The same one may come another way.
    // Asked again after each wait below, as another may have come meanwhile.
    if hub.has_another(&key, &properties) {
        let _ = request.reject(hub.taken_by_another(session_id)).await;
        return;
    }

    // The relay below offers again, over another of its links, a track it
    // sends us: the track moves to the new link. A track we get
    // from a peer core relay or the relay above, published below us now,
    // moves the same way: the device came here.
    let below = !hub.routes_itself(session_id);
    // A track we subscribed to at a peer core relay, looking for a device
    // that the location service still placed there, moves the same way to
    // a peer that sends it after the device, which is here now: the
    // device's old place lets the track go once the device has left it.
    let after_device = hub.locations.is_some()
        && hub.peer_sessions.borrow().contains(&session_id)
        && hub.holds(namespace);
    let looked_up_elsewhere = |source: Option<u64>| {
        after_device
            && source.is_some_and(|source| {
                source != session_id && hub.peer_sessions.borrow().contains(&source)
            })
    };
    // A track another relay sends us stays where we get it from for now:
    // the other one stands by, as for a publisher that moved between two
    // other relays.
    let routed = hub.routes_itself(session_id);
    if below {
        hub.make_way(&key).await;
    }
    let moving = {
        let siblings = hub.siblings(session_id);
        let state = hub.state.borrow();
        state.by_name.get(&key).copied().and_then(|id| {
            let track = state.tracks.get(&id)?;
            let (publisher, _) = track.uplink.filter(|_| track.moving.is_none())?;
            if other_publisher(track, &properties) {
                return None;
            }
            let at_once = siblings.contains(&publisher)
                || (below && hub.routes_itself(publisher))
                || looked_up_elsewhere(track.source);
            let stands_by = routed && publisher != session_id;
            (at_once || stands_by).then_some((id, !at_once))
        })
    };
    if let Some((id, stands_by)) = moving {
        hub.settled(id).await;
        // Not one that lost its source meanwhile: it is looked for, and
        // taken below like any other.
        let moving = match hub.has_another(&key, &properties) {
            true => None,
            false => hub.begin_move(id),
        };
        if let Some(moving) = moving {
            if !stands_by && (below && hub.siblings(session_id).is_empty() || after_device) {
                add(&hub.taken_over, 1);
            }
            return take_over_publish(hub, moving, uplink, stands_by, request).await;
        }
    }

    // Into the namespace of a device other than the publisher: also to
    // the core relay where the device is, and after it when it moves.
    let following = if below {
        hub.where_to_send(session_id, namespace).await
    } else {
        None
    };

    // The track is ours to fill if subscribers wait for it, or if it is
    // new and somebody asked for the tracks of its namespace.
    let above = hub.upstream_for(session_id);
    // A track in somebody else's namespace may have another publisher that
    // is not known here. Relays that would know are offered it, and their
    // answers waited for: the one above, the core relay of the device whose
    // namespace it is, or the relay below that the device is at.
    let foreign = publisher_of(&properties).is_some();
    let below_to = foreign.then(|| hub.relay_below_to(namespace)).flatten();
    let below_to =
        below_to.filter(|(id, _)| *id != session_id && !hub.siblings(session_id).contains(id));
    let mut answers: Vec<Answer> = Vec::new();
    let started = {
        let mut state = hub.state.borrow_mut();
        let known = state.by_name.get(&key).copied();
        // A subscription that went up, or to a peer core relay, and still
        // waits for its answer is taken over by a publisher below: a call
        // between two devices of this relay stays here, and a device
        // that moved here is served from here. So is one that looked for
        // a device at its old place, by a peer that sends the track after
        // the device. The subscription elsewhere is cancelled; a late
        // answer is ignored.
        let taken_over = known.is_some_and(|id| {
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return false;
            };
            let elsewhere = track.source.is_some_and(|source| hub.routes_itself(source));
            let takes = below && elsewhere || looked_up_elsewhere(track.source);
            if track.uplink.is_some() || !takes {
                return false;
            }
            track.cancel.notify_one();
            track.cancel = Rc::new(Notify::new());
            track.source = None;
            add(&hub.taken_over, 1);
            true
        });
        let track_id = match known {
            Some(id) if taken_over => Ok(id),
            Some(id) if state.waiting.remove(&key) => Ok(id),
            Some(id)
                if state
                    .tracks
                    .get(&id)
                    .is_some_and(|track| other_publisher(track, &properties)) =>
            {
                Err(hub.taken_by_another(session_id))
            }
            Some(_) => Err(refusal(
                request_error::NOT_SUPPORTED,
                "track already has a publisher",
            )),
            None => Ok(state.add_track(key, Status::Pending)),
        };
        track_id.and_then(|id| {
            let mut targets = state.targets(id, session_id, !below);
            let waits = {
                let mut track = state.tracks.get_mut(&id).expect("found or just added");
                // The relay above is offered the track like a session that
                // asked for tracks, unless it subscribes to it already.
                // So is the device's core relay, for a track sent after
                // a device.
                let to_device = following
                    .as_ref()
                    .and_then(|following| following.peer.as_ref());
                for (route_id, route) in above.iter().chain(to_device).chain(&below_to) {
                    let answered = foreign.then(|| {
                        let (answered, answer) = watch::channel(None);
                        answers.push(answer);
                        answered
                    });
                    // Already a subscriber: the answer dropped counts as
                    // taken.
                    if !track.subscribers.iter().any(|s| s.session_id == *route_id) {
                        targets.push(Target {
                            session_id: *route_id,
                            session: route.clone(),
                            asked: Rc::default(),
                            skips: None,
                            grants: None,
                            answered,
                        });
                    }
                }
                if track.subscribers.is_empty() && targets.is_empty() {
                    None
                } else {
                    track.answered(uplink, parameters.largest_object, hub.relays(session_id));
                    // A subscriber that was live with the publisher before,
                    // and kept waiting when it left, takes objects at once.
                    let live = track.subscribers.iter().any(|subscriber| subscriber.live);
                    Some((track.cancel.clone(), track.ready.clone(), live))
                }
            };
            let Some(waits) = waits else {
                state.remove_track(id);
                return Err(nobody_listens());
            };
            state.uplinks.insert(uplink, id);
            Ok((id, targets, waits))
        })
    };
    let (track_id, targets, (cancel, ready, live)) = match started {
        Ok(started) => started,
        Err(error) => {
            let _ = request.reject(error).await;
            return;
        }
    };
    // The subscribers that waited now get their SUBSCRIBE_OK, and the
    // sessions that asked for tracks get our PUBLISH.
    hub.set_published(track_id, properties.clone());
    hub.offer(track_id, &properties, targets);

    // The publisher may send as soon as it has our answer, so the answer
    // waits until one subscriber can take objects, and until the relays that
    // would know of another publisher have answered, if they do soon.
    let ready = async {
        if !live {
            let ready = tokio::time::timeout(UPSTREAM_TIMEOUT, ready.notified());
            ready.await.map_err(|_| nobody_listens())?;
        }
        let answered = async {
            for answer in &mut answers {
                said(answer).await;
            }
        };
        let _ = tokio::time::timeout(ASK_AGAIN_MAX, answered).await;
        Ok(())
    };
    let taken = tokio::select! {
        ready = ready => ready,
        // Everybody left, or refused.
        _ = cancel.notified() => Err(nobody_listens()),
        // It took its offer back, or left: no end of the track, and the
        // next one to offer it finds it free.
        () = request.cancelled() => return hub.source_ended(track_id, uplink, true),
        _ = guard.lost() => {
            add(&hub.requests_revoked, 1);
            Err(refusal(request_error::UNAUTHORIZED, "no longer allowed"))
        }
    };
    // Given up by the offer that heard of it (`offer`).
    let another = |answer: &Answer| *answer.borrow() == Some(Said::Another);
    if answers.iter().any(another) {
        let _ = request.reject(hub.taken_by_another(session_id)).await;
        return;
    }
    if let Err(refused) = taken {
        if refused.code == request_error::UNAUTHORIZED {
            // Not ended by its publisher: as below.
            hub.source_ended(track_id, uplink, true);
        } else {
            // Not one that has another source by now.
            hub.source_ended(track_id, uplink, false);
        }
        let _ = request.reject(refused).await;
        return;
    }
    // Counted before the answer: the publisher may send right after it.
    let mut arrivals = Arrivals::count(&hub, uplink);
    let Ok(mut subscription) = request.accept_publish().await else {
        // It took its offer back, or left: no end of the track.
        return hub.source_ended(track_id, uplink, true);
    };
    if let Some(following) = following {
        spawn_local(follow_device(
            hub.clone(),
            track_id,
            following.device,
            following.place,
            following.peer.and(answers.pop()),
        ));
    }
    tokio::select! {
        done = hub.done(track_id, &mut subscription) => {
            if let Ok(done) = &done {
                arrivals.all_in(done.stream_count).await;
            }
            let gone = went_away(&done);
            hub.source_ended(track_id, uplink, gone);
        }
        // Dropping the subscription cancels it at the publisher.
        _ = cancel.notified() => {}
        // Only its publisher ends a track: one that may no longer
        // publish it is gone, and subscribers that asked to wait wait on
        // for another.
        _ = guard.lost() => {
            add(&hub.requests_revoked, 1);
            hub.source_ended(track_id, uplink, true);
        }
    }
}

/// Our PUBLISH of one track to one session that asked for tracks, and the
/// subscription it starts.
async fn offer(
    hub: Rc<Hub>,
    track_id: u64,
    name: TrackName,
    properties: Vec<KeyValue>,
    target: Target,
) {
    // Offered under a prefix the session may hear, so allowed now; it
    // ends if the rules change.
    let mut guard = Guard::new(target.grants.clone(), Some(Want::Subscribe(name.0.clone())));
    let mut refused = Said::NotNow;
    let mut wait = ASK_AGAIN;
    let paused = target.asked.paused == Some(true);
    let told = match target.asked.include_properties {
        Some(false) => Vec::new(),
        _ => hub.told(target.session_id, properties.clone()),
    };
    let publication = loop {
        let parameters = Parameters {
            largest_object: hub.largest(track_id),
            include_properties: None,
            ..Parameters::clone(&target.asked)
        };
        let publishing = target.session.publish(
            name.0.clone(),
            name.1.clone(),
            track_id,
            parameters,
            told.clone(),
        );
        match tokio::time::timeout(UPSTREAM_TIMEOUT, publishing).await {
            Ok(Ok(publication)) => break Some(publication),
            // A peer that still has it from where the device was until now:
            // offered again until that one lets go.
            Ok(Err(Error::Refused(refused)))
                if refused.code == request_error::NOT_SUPPORTED
                    && target.answered.is_none()
                    && hub.peer_still_wants(track_id, target.session_id) =>
            {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(ASK_AGAIN_MAX);
                if !hub.peer_still_wants(track_id, target.session_id) {
                    break None;
                }
            }
            Ok(Err(error)) => {
                refused = Said::by(&error);
                break None;
            }
            Err(_) => {
                // No stream to send it on, or no answer: the session can
                // subscribe by itself (3.6.3).
                if let Some(skips) = &target.skips {
                    skips.tell(name.clone());
                }
                break None;
            }
        }
    };
    let streams = Rc::new(Cell::new(0));
    let evicted = Rc::new(Notify::new());
    let accepted = publication.as_ref().map(|_| Downstream {
        session_id: target.session_id,
        session: target.session.clone(),
        live: true,
        paused,
        waits: false,
        datagram_wait: asked_wait(&hub.limits, &target.asked),
        streams: streams.clone(),
        evicted: evicted.clone(),
    });
    let joined = hub.offer_answered(track_id, accepted);
    if let Some(answered) = target.answered {
        let has = joined.is_some()
            || publication.is_some() && hub.subscribes(track_id, target.session_id);
        let said = if has { Said::Has } else { refused };
        answered.send_replace(Some(said));
        // Its publisher here loses it, unless that is another one by now, and
        // who waits for it here gets it from where the other one is.
        if said == Said::Another && !hub.has_another(&name, &properties) {
            hub.source_gone(track_id);
        }
    }
    let Some(mut publication) = publication else {
        return;
    };
    // Gone here meanwhile, or the session gets it another way already:
    // not ended by its publisher, so not TRACK_ENDED.
    let Some(mut status) = joined else {
        let gone = publish_done::GOING_AWAY;
        let _ = publication.done(gone, 0, "track not here").await;
        return;
    };
    let session_id = target.session_id;
    let end = tokio::select! {
        end = publication.serve(|update| hub.update(track_id, session_id, update)) => {
            Ending::Peer(end)
        }
        over = track_over(&mut status, Duration::ZERO) => over,
        _ = guard.lost() => Ending::Revoked,
        _ = evicted.notified() => Ending::Gone,
    };
    hub.leave(track_id, session_id);
    let _ = match end {
        Ending::Peer(RequestEnd::Cancelled) => return,
        Ending::Peer(RequestEnd::UpdateRefused) => {
            let status = publish_done::UPDATE_FAILED;
            publication
                .done(status, streams.get(), "update refused")
                .await
        }
        Ending::TrackOver => {
            let status = publish_done::TRACK_ENDED;
            publication.done(status, streams.get(), "track ended").await
        }
        Ending::Gone => {
            let status = publish_done::GOING_AWAY;
            publication
                .done(status, streams.get(), "publisher went away")
                .await
        }
        Ending::Revoked => {
            add(&hub.requests_revoked, 1);
            let status = publish_done::UNAUTHORIZED;
            publication
                .done(status, streams.get(), "no longer allowed")
                .await
        }
    };
}

/// A SUBSCRIBE_TRACKS, for as long as it lasts (9.17).
async fn watch_tracks(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    request: Request,
    mut guard: Guard,
) {
    let Message::SubscribeTracks {
        request_id,
        prefix,
        parameters,
    } = &request.message
    else {
        return;
    };
    if ends(parameters.location_filter) {
        let _ = request.reject(no_end()).await;
        return;
    }
    let prefix = prefix.clone();
    let only = parameters.track_name.clone();
    let asked = Rc::new(offering(*request_id, parameters));
    let routes = hub.routes_itself(session_id);
    let (names, mut skipped) = mpsc::channel(WATCH_BACKLOG);
    let lost = Rc::new(Cell::new(false));
    let skips = Skips {
        names,
        lost: lost.clone(),
    };
    let watcher_id = {
        let mut state = hub.state.borrow_mut();
        let overlaps = state.track_watchers.iter().any(|watcher| {
            watcher.session_id == session_id
                && (watcher.prefix.is_prefix_of(&prefix) || prefix.is_prefix_of(&watcher.prefix))
        });
        let id = state.next_id();
        state.track_watchers.push(TrackWatcher {
            id,
            session_id,
            session: session.clone(),
            prefix: prefix.clone(),
            name: only,
            asked: asked.clone(),
            skips: skips.clone(),
            overlaps,
            grants: guard.grants.clone(),
            routes,
        });
        id
    };
    let unregister = || {
        hub.state
            .borrow_mut()
            .track_watchers
            .retain(|watcher| watcher.id != watcher_id);
        hub.cover_changed();
    };
    let Ok(mut responder) = request.accept(request_ok()).await else {
        return unregister();
    };
    // Asked of the relay above and the peers too, merged with the other
    // watches here, for as long as it stands.
    hub.cover_changed();
    // The tracks that exist now; later ones are offered as they appear.
    // Those another watch of the session has got it already are named
    // first.
    let mut had: VecDeque<TrackName> = VecDeque::new();
    let existing: Vec<(u64, Vec<KeyValue>)> = {
        let state = hub.state.borrow();
        let watcher = state
            .track_watchers
            .iter()
            .find(|watcher| watcher.id == watcher_id)
            .expect("registered above");
        let elsewhere = |track: &Track| {
            track.uplink.is_some_and(|(publisher, _)| {
                publisher != session_id && !(routes && hub.routes_itself(publisher))
            })
        };
        let mut existing = Vec::new();
        for (id, track) in state.tracks.iter() {
            let Status::Live(properties) = &*track.status.borrow() else {
                continue;
            };
            if !watcher.wants(&track.name) || !elsewhere(track) {
                continue;
            }
            if state.has_earlier_watch(watcher, &track.name) {
                had.push_back(track.name.clone());
            } else if !track
                .subscribers
                .iter()
                .any(|subscriber| subscriber.session_id == session_id)
            {
                existing.push((*id, properties.clone()));
            }
        }
        existing
    };
    for (track_id, properties) in existing {
        let target = Target {
            session_id,
            session: session.clone(),
            asked: asked.clone(),
            skips: Some(skips.clone()),
            grants: guard.grants.clone(),
            answered: None,
        };
        hub.offer(track_id, &properties, vec![target]);
    }
    drop(skips);
    loop {
        let name = tokio::select! {
            biased;
            name = std::future::ready(had.pop_front()), if !had.is_empty() => name,
            name = skipped.recv() => name,
            _ = responder.ended() => None,
            _ = guard.lost() => {
                add(&hub.requests_revoked, 1);
                None
            }
        };
        let Some((namespace, name)) = name else { break };
        if lost.get() {
            break;
        }
        let Some(suffix) = namespace.suffix_after(&prefix) else {
            continue;
        };
        let message = Message::PublishSkipped { suffix, name };
        let sent = tokio::time::timeout(WATCH_WRITE_TIMEOUT, responder.send(&message)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    unregister();
}

/// One subgroup stream from a publisher, passed to the track's subscribers.
async fn subgroup(hub: Rc<Hub>, session_id: u64, mut stream: SubgroupStream, _open: Open) {
    add(&hub.streams_in, 1);
    let uplink = (session_id, stream.header.track_alias);
    if !hub.knows(uplink) {
        // Boxed: few streams wait, and every stream's task is this one.
        Box::pin(hub.learn(uplink)).await;
    }
    // Counted for the track's end. Nothing below waits before the stream
    // is passed on, so a task waiting for this count sees it passed on.
    if let Some(counter) = hub
        .arrivals
        .borrow()
        .get(&(session_id, stream.header.track_alias))
    {
        counter.send_modify(|count| *count += 1);
    }
    let intake = hub
        .intakes
        .borrow()
        .get(&(session_id, stream.header.track_alias))
        .cloned();
    if let Some(intake) = intake {
        let _ = intake.send(stream).await;
        return;
    }
    let found = {
        let mut state = hub.state.borrow_mut();
        let uplink = (session_id, stream.header.track_alias);
        let id = state.uplinks.get(&uplink).copied();
        let start = Location {
            group: stream.header.group,
            object: 0,
        };
        // While the track moves, the same group may come both ways. Taken
        // without the ledger's guard: a stream changes nobody's load.
        let taken = id.and_then(|id| state.tracks.take(id, uplink, start));
        if let Some((false, _)) = taken {
            add(&hub.duplicates_dropped, 1);
            stream.stop(reset::CANCELLED);
            return;
        }
        id.and_then(|id| state.tracks.get(&id)).map(|track| {
            let targets: Vec<(Session, Rc<Cell<u64>>)> = track
                .subscribers
                .iter()
                .filter(|subscriber| subscriber.live && !subscriber.paused)
                .map(|subscriber| (subscriber.session.clone(), subscriber.streams.clone()))
                .collect();
            (id.unwrap_or_default(), targets)
        })
    };
    let Some((track_id, targets)) = found else {
        stream.stop(reset::CANCELLED);
        return;
    };
    let header = SubgroupHeader {
        track_alias: track_id,
        ..stream.header
    };
    let mut writers: Vec<SubgroupWriter> = Vec::with_capacity(targets.len());
    let mut late: Vec<LateStream> = Vec::new();
    for (session, streams) in targets {
        match session.try_open_subgroup(header) {
            Ok(Some(writer)) => {
                streams.set(streams.get() + 1);
                add(&hub.streams_out, 1);
                writers.push(writer);
            }
            Ok(None) => match hub.open_late(session, header, streams) {
                Some(stream) => late.push(stream),
                None => add(&hub.streams_dropped, 1),
            },
            Err(_) => add(&hub.streams_dropped, 1),
        }
    }
    let group = stream.header.group;
    loop {
        if writers.is_empty() && late.is_empty() {
            // Nobody is left to take this subgroup.
            stream.stop(reset::CANCELLED);
            return;
        }
        match stream.next().await {
            Ok(Some(received)) => {
                {
                    let at = Some(Location {
                        group,
                        object: received.object.object,
                    });
                    if let Some(at) = at {
                        hub.state.borrow_mut().tracks.saw(track_id, at);
                    }
                }
                // The object as sent: nothing in it depends on the session.
                let mut index = 0;
                while index < writers.len() {
                    if let Ok(true) = writers[index].try_write_raw(received.raw) {
                        index += 1;
                    } else {
                        // Too far behind, or gone: this subscriber loses
                        // the stream and the others go on.
                        let writer = writers.swap_remove(index);
                        writer.reset(u64::from(reset::TOO_FAR_BEHIND));
                        add(&hub.streams_dropped, 1);
                    }
                }
                late.retain(|stream| hub.keep_late(stream, received.raw));
            }
            Ok(None) => {
                for writer in writers {
                    writer.finish();
                }
                for stream in late {
                    stream.late.end.set(Some(LateEnd::Whole));
                }
                return;
            }
            Err(error) => {
                let code = match error {
                    Error::Reset(code) => code,
                    _ => u64::from(reset::INTERNAL_ERROR),
                };
                for writer in writers {
                    writer.reset(code);
                }
                for stream in late {
                    stream.late.end.set(Some(LateEnd::Reset(code)));
                }
                return;
            }
        }
    }
}

/// How long a subgroup waits for a free stream to a subscriber. A session
/// starts with few, and the other end allows twice as many each round trip
/// while they are in use: a burst is through long before.
const STREAM_WAIT: Duration = Duration::from_secs(2);
/// How many subgroups may wait so for one session, and how many bytes of
/// their objects: one of the largest, or a thousand small ones.
const STREAMS_LATE: u32 = 1024;
const LATE_BYTES: usize = moqt_quic::MAX_OBJECT_BYTES;

/// What waits for free streams to one session.
#[derive(Default)]
struct LateLoad {
    subgroups: u32,
    bytes: usize,
}

/// A subgroup for a subscriber whose session had no free stream when it came.
#[derive(Default)]
struct Late {
    /// What came of it and is not sent yet.
    objects: RefCell<Vec<u8>>,
    end: Cell<Option<LateEnd>>,
    changed: Notify,
}

/// How a late subgroup ended.
#[derive(Clone, Copy)]
enum LateEnd {
    /// Every object of it was kept or sent.
    Whole,
    /// Its publisher reset it, with a code.
    Reset(u64),
    /// Not all of it was kept.
    GivenUp,
}

/// Where the objects of a late subgroup go. Dropped without an end, as when
/// it is given up, its stream is reset.
struct LateStream {
    late: Rc<Late>,
    /// The connection, in `Hub::streams_late`.
    connection: usize,
}

impl Drop for LateStream {
    fn drop(&mut self) {
        let end = self.late.end.get().unwrap_or(LateEnd::GivenUp);
        self.late.end.set(Some(end));
        self.late.changed.notify_one();
    }
}

impl Hub {
    /// Sends a subgroup to a subscriber whose session has no free stream
    /// now, once one is free, and counts it in `streams`. None if too many
    /// wait there already.
    fn open_late(
        self: &Rc<Self>,
        session: Session,
        header: SubgroupHeader,
        streams: Rc<Cell<u64>>,
    ) -> Option<LateStream> {
        let connection = session.connection().stable_id();
        {
            let mut loads = self.streams_late.borrow_mut();
            let load = loads.entry(connection).or_default();
            if load.subgroups >= STREAMS_LATE {
                return None;
            }
            load.subgroups += 1;
        }
        streams.set(streams.get() + 1);
        let late = Rc::new(Late::default());
        let stream = LateStream {
            late: late.clone(),
            connection,
        };
        let hub = self.clone();
        spawn_local(async move {
            let nothing_to_send = async {
                while !matches!(late.end.get(), Some(LateEnd::Reset(_) | LateEnd::GivenUp)) {
                    late.changed.notified().await;
                }
            };
            let opening = tokio::time::timeout(STREAM_WAIT, session.open_subgroup(header));
            let opened = tokio::select! {
                opened = opening => opened.ok().and_then(Result::ok),
                () = nothing_to_send => None,
            };
            let sent = match opened {
                Some(writer) => {
                    add(&hub.streams_out, 1);
                    hub.send_late(writer, &late, connection).await
                }
                None => {
                    streams.set(streams.get() - 1);
                    matches!(late.end.get(), Some(LateEnd::Reset(_)))
                }
            };
            if !sent {
                add(&hub.streams_dropped, 1);
                late.end.set(Some(LateEnd::GivenUp));
            }
            let mut loads = hub.streams_late.borrow_mut();
            if let Some(load) = loads.get_mut(&connection) {
                load.bytes -= late.objects.borrow().len();
                load.subgroups -= 1;
                if load.subgroups == 0 {
                    loads.remove(&connection);
                }
            }
        });
        Some(stream)
    }

    /// Keeps an object of a late subgroup until its stream is there. False
    /// if the stream did not come, or too much waits for this session: what
    /// was kept of it goes too.
    fn keep_late(&self, stream: &LateStream, object: &[u8]) -> bool {
        if stream.late.end.get().is_some() {
            return false;
        }
        let mut loads = self.streams_late.borrow_mut();
        let Some(load) = loads.get_mut(&stream.connection) else {
            return false;
        };
        if load.bytes + object.len() > LATE_BYTES {
            load.bytes -= stream.late.objects.take().len();
            return false;
        }
        load.bytes += object.len();
        stream.late.objects.borrow_mut().extend_from_slice(object);
        stream.late.changed.notify_one();
        true
    }

    /// Writes a late subgroup to its stream. False if not all of it was
    /// kept, or the subscriber takes it too slowly or is gone.
    async fn send_late(&self, mut writer: SubgroupWriter, late: &Late, connection: usize) -> bool {
        loop {
            let objects = late.objects.take();
            if !objects.is_empty() {
                if let Some(load) = self.streams_late.borrow_mut().get_mut(&connection) {
                    load.bytes -= objects.len();
                }
                if !matches!(writer.try_write_raw(&objects), Ok(true)) {
                    writer.reset(u64::from(reset::TOO_FAR_BEHIND));
                    return false;
                }
            }
            match late.end.get() {
                None => late.changed.notified().await,
                Some(LateEnd::Whole) => {
                    writer.finish();
                    return true;
                }
                Some(LateEnd::Reset(code)) => {
                    writer.reset(code);
                    return true;
                }
                Some(LateEnd::GivenUp) => {
                    writer.reset(u64::from(reset::TOO_FAR_BEHIND));
                    return false;
                }
            }
        }
    }
}

fn request_ok() -> Message {
    Message::RequestOk {
        parameters: Parameters::default(),
        properties: Vec::new(),
    }
}

/// A publisher's PUBLISH_NAMESPACE, for as long as it stands.
async fn announce(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    request: Request,
    mut guard: Guard,
) {
    let Message::PublishNamespace { namespace, .. } = &request.message else {
        return;
    };
    // An empty namespace would match every track: the whole relay's
    // subscriptions would go to one session.
    if namespace.fields().is_empty() {
        let empty = refusal(request_error::UNAUTHORIZED, "namespace without a field");
        let _ = request.reject(empty).await;
        return;
    }
    if reserved(namespace) {
        let reserved = refusal(request_error::DOES_NOT_EXIST, "reserved namespace");
        let _ = request.reject(reserved).await;
        return;
    }
    let namespace = namespace.clone();
    {
        let mut state = hub.state.borrow_mut();
        let publishers = state.published.entry(namespace.clone()).or_default();
        let first = publishers.is_empty();
        publishers.push(Publisher {
            session_id,
            session: session.clone(),
        });
        if first {
            state.notify(&namespace, true);
        }
    }
    if let Ok(mut responder) = request.accept(request_ok()).await {
        hub.look_under(&namespace);
        hub.take_over(session_id, &session, &namespace);
        // Announced above too, for as long as it stands here, so that
        // subscriptions there for this namespace come down to us; again
        // to a new session above after a break.
        let mut changes = hub.upstream_changes.0.subscribe();
        loop {
            let above = hub.upstream_for(session_id);
            let announcing = async {
                match &above {
                    Some((_, above)) => above
                        .publish_namespace(namespace.clone(), Parameters::default())
                        .await
                        .ok(),
                    None => None,
                }
            };
            // However the request ends, the announcement ends with it,
            // also while the relay above has not answered; a
            // refused update closes the stream as the draft asks (9.5.1).
            let _above = tokio::select! {
                above = announcing => above,
                _ = responder.ended() => break,
                _ = guard.lost() => {
                    add(&hub.requests_revoked, 1);
                    break;
                }
            };
            tokio::select! {
                _ = responder.ended() => break,
                _ = guard.lost() => {
                    add(&hub.requests_revoked, 1);
                    break;
                }
                changed = changes.changed() => if changed.is_err() { break },
            }
        }
    }
    let mut state = hub.state.borrow_mut();
    let Some(publishers) = state.published.get_mut(&namespace) else {
        return;
    };
    if let Some(at) = publishers
        .iter()
        .rposition(|publisher| publisher.session_id == session_id)
    {
        publishers.remove(at);
    }
    if publishers.is_empty() {
        state.published.remove(&namespace);
        state.notify(&namespace, false);
    }
    drop(state);
    // Those it let go before are looked for elsewhere now.
    hub.look_under(&namespace);
}

/// A SUBSCRIBE_NAMESPACE, for as long as it lasts.
async fn watch_namespaces(hub: Rc<Hub>, request: Request, mut guard: Guard) {
    let Message::SubscribeNamespace { prefix, .. } = &request.message else {
        return;
    };
    let prefix = prefix.clone();
    let (changes_tx, mut changes) = mpsc::channel(WATCH_BACKLOG);
    let (watcher_id, current) = {
        let mut state = hub.state.borrow_mut();
        // Namespaces under a prefix sort right after it.
        let current: Vec<Namespace> = state
            .published
            .range(prefix.clone()..)
            .map_while(|(namespace, _)| namespace.suffix_after(&prefix))
            .collect();
        let id = state.next_id();
        state.watchers.push(Watcher {
            id,
            prefix,
            changes: changes_tx,
        });
        (id, current)
    };
    let unregister = || {
        let mut state = hub.state.borrow_mut();
        state.watchers.retain(|watcher| watcher.id != watcher_id);
    };
    let Ok(mut responder) = request.accept(request_ok()).await else {
        return unregister();
    };
    // What exists now, then every change. Changes that came while the list
    // was being sent are waiting in the channel, in order.
    let mut pending = current
        .into_iter()
        .map(|suffix| Message::Namespace { suffix })
        .collect::<VecDeque<_>>();
    loop {
        let message = match pending.pop_front() {
            Some(message) => message,
            None => {
                let change = tokio::select! {
                    change = changes.recv() => change,
                    _ = responder.ended() => None,
                    _ = guard.lost() => {
                        add(&hub.requests_revoked, 1);
                        None
                    }
                };
                match change {
                    Some(NamespaceChange::Published(suffix)) => Message::Namespace { suffix },
                    Some(NamespaceChange::Withdrawn(suffix)) => Message::NamespaceDone { suffix },
                    // The subscriber ended the request, or it fell too far
                    // behind and was dropped: the stream is reset.
                    None => break,
                }
            }
        };
        let sent = tokio::time::timeout(WATCH_WRITE_TIMEOUT, responder.send(&message)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    unregister();
}

/// Keeps one link up, connecting again after a random wait whenever it
/// drops, doubling up to a minute. Told GOAWAY to the same relay, as the
/// relay above asks before a certificate the link was opened with ends,
/// it links again at once and moves over, make before break;
/// the old session is served until nothing is left on it.
async fn hold_link(
    hub: Rc<Hub>,
    id: u64,
    link: Link,
    rules: Rc<HopRules>,
    first: Option<(u64, Session)>,
) {
    let mut window = rules.retry;
    let mut again: Option<(u64, Session)> = first;
    loop {
        if again.is_none() && rules.on_demand.is_some() {
            standby_needed(&hub).await;
        }
        if hub.with_link(id, |slot| slot.retired).unwrap_or(true) {
            hub.links.borrow_mut().retain(|slot| slot.id != id);
            return;
        }
        let opened = match again.take() {
            Some(opened) => Some(opened),
            None => open_link(&hub, &link).await,
        };
        if let Some((session_id, session)) = opened {
            window = rules.retry;
            let held = hub.with_link(id, |slot| {
                slot.session = Some((session_id, session.clone()));
                slot.health = Health::default();
            });
            if held.is_none() {
                session.close(session_error::NO_ERROR, "link no longer needed");
                return;
            }
            hub.link_sessions
                .borrow_mut()
                .insert(session_id, session.clone());
            // The first link up is the relay above; a link that comes up
            // while the active one has been told GOAWAY takes over, make
            // before break. A relay above that no link holds any more
            // counts as none.
            let told_away = hub
                .upstream
                .borrow()
                .as_ref()
                .filter(|(above, _)| hub.link_sessions.borrow().contains_key(above))
                .map(|(_, above)| above.goaway().is_some());
            match told_away {
                None => hub.activate(session_id, &session),
                Some(true) if !hub.hopping.get() => {
                    hub.hopping.set(true);
                    let settle = rules.settle;
                    spawn_local(hub.clone().hop((session_id, session.clone()), settle));
                }
                Some(_) => {}
            }
            // Served on its own, so it goes on while a new link is made.
            let mut running = {
                let (hub, session) = (hub.clone(), session.clone());
                spawn_local(async move {
                    run_session(&hub, session_id, &session, None, false).await;
                })
            };
            let unneeded = async {
                match rules.on_demand {
                    Some(linger) => standby_unneeded(&hub, session_id, linger).await,
                    None => std::future::pending().await,
                }
            };
            let told = async {
                match session.goaway_received().await {
                    Ok(goaway) => goaway,
                    Err(_) => std::future::pending().await,
                }
            };
            let (idle, goaway) = tokio::select! {
                _ = &mut running => (false, None),
                _ = unneeded => (true, None),
                goaway = told => (false, Some(goaway)),
            };
            if let Some(goaway) = goaway {
                hub.link_told_away(session_id);
                let next = if goaway.uri.is_empty() && !hub.stopped() {
                    open_link(&hub, &link).await
                } else {
                    None
                };
                if let Some(next) = next {
                    let hub = hub.clone();
                    spawn_local(async move {
                        // A standby carries nothing. What the active link
                        // carries moves first, however long that takes the
                        // link it moves to.
                        tokio::select! {
                            _ = &mut running => {}
                            () = hub.link_unused(session_id) => {
                                session.close(session_error::NO_ERROR, "linked again");
                                let _ = running.await;
                            }
                        }
                        hub.with_link(id, |slot| {
                            if slot
                                .session
                                .as_ref()
                                .is_some_and(|(held, _)| *held == session_id)
                            {
                                slot.session = None;
                            }
                        });
                        hub.link_lost(session_id);
                    });
                    again = Some(next);
                    continue;
                }
                let _ = running.await;
            } else if idle {
                session.close(session_error::NO_ERROR, "standby not needed");
                let _ = running.await;
            }
            let retired = hub
                .with_link(id, |slot| {
                    slot.session = None;
                    slot.retired
                })
                .unwrap_or(true);
            hub.link_lost(session_id);
            if retired {
                hub.links.borrow_mut().retain(|slot| slot.id != id);
                return;
            }
            if idle {
                continue;
            }
        }
        tokio::time::sleep(moqt_location::jitter(window)).await;
        window = rules.retry_after(window);
    }
}

/// Takes the links upward from the directors for as long as it runs:
/// asks, follows the answer ([`follow`]), and holds the fallback links
/// while no link is up; asks again after `every`, or as soon as the path up
/// is lost with no other route, waiting `rules.retry` and twice that after
/// each ask that found none, up to `rules.retry_max`.
async fn take_directed(hub: Rc<Hub>, directed: Directed, rules: Rc<HopRules>) {
    let mut asking = Asking {
        directed,
        v4: None,
        v6: None,
        heard: Vec::new(),
        last: None,
    };
    let mut window = rules.retry;
    loop {
        let asked_at = Instant::now();
        if let Some(answer) = asking.ask(&hub).await {
            asking.heard = answer.directors.clone();
            follow(&hub, &mut asking, &answer, &rules).await;
        }
        let fallback_held = hub.links.borrow().iter().any(|slot| slot.named.is_none());
        if hub.upstream.borrow().is_none() && !fallback_held {
            for link in asking.directed.fallback.clone() {
                hub.add_link(link, None, None);
            }
        }
        let next = asked_at + asking.directed.every;
        loop {
            if hub.stopped() {
                return;
            }
            let now = Instant::now();
            if now >= next {
                break;
            }
            if !hub.route_lost.get() {
                window = rules.retry;
            } else if now.duration_since(asked_at) >= window {
                window = rules.retry_after(window);
                break;
            }
            tokio::time::sleep(rules.sample.min(next - now)).await;
        }
    }
}

/// What a relay below asks with, and what it heard.
struct Asking {
    directed: Directed,
    v4: Option<quinn::Endpoint>,
    v6: Option<quinn::Endpoint>,
    /// The directors the last answer named.
    heard: Vec<director::Place>,
    /// The director that answered last, asked first next time.
    last: Option<SocketAddr>,
}

impl Asking {
    /// The endpoint for addresses of one kind, bound to the local
    /// address if given: made at first use.
    fn endpoint(&mut self, v6: bool) -> Option<quinn::Endpoint> {
        let local = self.directed.local;
        let held = if v6 { &mut self.v6 } else { &mut self.v4 };
        if held.is_none() {
            let bind: SocketAddr = match (local, v6) {
                (Some(local), _) => (local, 0).into(),
                (None, false) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
                (None, true) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            *held = quinn::Endpoint::client(bind).ok();
        }
        held.clone()
    }

    /// Where to reach `place` from here: by the local address's kind, or
    /// IPv4 first when none is given.
    fn reach(&mut self, place: &director::Place) -> Option<(SocketAddr, quinn::Endpoint)> {
        let address = match self.directed.local {
            Some(std::net::IpAddr::V4(_)) => place.address?,
            Some(std::net::IpAddr::V6(_)) => place.address6?,
            None => place.address.or(place.address6)?,
        };
        let endpoint = self.endpoint(address.is_ipv6())?;
        Some((address, endpoint))
    }

    /// Asks the directors in turn until one answers: the one that
    /// answered last first, then the others from a place picked at
    /// random: those given, those the last answer named, and those the
    /// DNS name finds.
    async fn ask(&mut self, hub: &Hub) -> Option<director::ask::Answered> {
        let mut tries: Vec<(SocketAddr, String, quinn::ClientConfig)> = Vec::new();
        for (name, address) in &self.directed.directors {
            tries.push((*address, name.clone(), self.directed.asking.clone()));
        }
        for place in self.heard.clone() {
            if let Some((address, _)) = self.reach(&place) {
                tries.push((address, place.name, self.directed.asking.clone()));
            }
        }
        if let Some((name, port)) = self.directed.lookup.clone() {
            if let Ok(found) = tokio::net::lookup_host((name.as_str(), port)).await {
                for address in found {
                    tries.push((address, name.clone(), self.directed.asking_any.clone()));
                }
            }
        }
        let mut seen = HashSet::new();
        tries.retain(|(address, _, _)| seen.insert(*address));
        if !tries.is_empty() {
            let start = hub.random_below(tries.len());
            tries.rotate_left(start);
        }
        if let Some(at) = tries
            .iter()
            .position(|(address, _, _)| Some(*address) == self.last)
        {
            let last = tries.remove(at);
            tries.insert(0, last);
        }
        for (address, name, config) in tries {
            let Some(endpoint) = self.endpoint(address.is_ipv6()) else {
                continue;
            };
            let answered =
                director::ask::ask(&endpoint, config, address, &name, b"relay", ASK_WAIT).await;
            if let Ok(answer) = answered {
                self.last = Some(address);
                return Some(answer);
            }
        }
        None
    }
}

/// A link's name for a relay an answer named: its name, and its core.
fn link_name(place: &director::Place) -> String {
    match place.core {
        Some(core) => format!("{}/{core}", place.name),
        None => place.name.clone(),
    }
}

/// Follows a director's answer: races the relays it names that no link
/// holds yet, the first up carrying everything at once if no link does;
/// then holds one link to carry everything and one to stand by, by
/// [`links::choose`] over the links up and those raced; moves make before
/// break where the one to carry everything changed; lets the others go,
/// and the fallback links once a named one carries everything. A link
/// that is down is kept while the answer names it, as it may be back
/// soon. While a hop runs, nothing is changed.
async fn follow(
    hub: &Rc<Hub>,
    asking: &mut Asking,
    answer: &director::ask::Answered,
    rules: &HopRules,
) {
    let named: Vec<Named> = answer
        .relays()
        .iter()
        .map(|place| (place.name.clone(), place.core))
        .collect();
    let held: Vec<Named> = hub
        .links
        .borrow()
        .iter()
        .filter_map(|slot| slot.named.clone())
        .collect();
    let mut race = tokio::task::JoinSet::new();
    for place in answer.relays() {
        let key = (place.name.clone(), place.core);
        if held.contains(&key) {
            continue;
        }
        let Some((address, endpoint)) = asking.reach(place) else {
            continue;
        };
        let mut config = asking.directed.linking.clone();
        let mut quiet = asking.directed.linking_quiet.clone();
        if let Some(core) = place.core.and_then(|core| usize::try_from(core).ok()) {
            moqt_quic::shared_port::to_core(&mut config, core);
            if let Some(quiet) = &mut quiet {
                moqt_quic::shared_port::to_core(quiet, core);
            }
        }
        let link = Link {
            name: link_name(place),
            endpoint,
            config,
            quiet,
            address,
            server_name: place.name.clone(),
        };
        let hub = hub.clone();
        race.spawn_local(async move {
            let opened = open_link(&hub, &link).await;
            (link, key, opened)
        });
    }
    let mut raced: Vec<(Link, Named, (u64, Session))> = Vec::new();
    while let Some(done) = race.join_next().await {
        let Ok((link, key, Some(opened))) = done else {
            continue;
        };
        if hub.stopped() {
            opened.1.close(session_error::NO_ERROR, "stopped");
        } else if hub.upstream.borrow().is_none() && !hub.hopping.get() {
            // With no link at all, the first up carries everything now.
            hub.add_link(link, Some(key), Some(opened));
        } else {
            raced.push((link, key, opened));
        }
    }
    let active_silent = || {
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        let links = hub.links.borrow();
        let of_active = |slot: &&LinkSlot| slot.is_of(active);
        links
            .iter()
            .find(of_active)
            .is_some_and(|slot| slot.health.silent)
    };
    // A line that is back brings new links up before the ones held are
    // heard again: these are given the time, as nothing is to move for that.
    if !raced.is_empty() {
        let until = Instant::now() + rules.silence;
        while active_silent() && !hub.hopping.get() && Instant::now() < until {
            tokio::time::sleep(rules.sample).await;
        }
    }
    if hub.hopping.get() || hub.stopped() {
        for (_, _, (_, session)) in raced {
            session.close(session_error::NO_ERROR, "not needed");
        }
        return;
    }
    let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
    let active_silent = active_silent();
    // The links held that a director named and are up, then those raced. One
    // that is silent has no round-trip time to go by, and one told GOAWAY
    // none that counts, nor has the standby of a silent link until it
    // outlives that one. One just left is not to carry again, unless the
    // active link is silent.
    let just_left = |name: &str| !active_silent && hub.just_left(name);
    let mut aboves = Vec::new();
    let mut ups: Vec<u64> = Vec::new();
    let mut down_unnamed: Vec<u64> = Vec::new();
    let links = hub.links.borrow();
    let is_active = |slot: &&LinkSlot| slot.is_of(active);
    let silent = links.iter().find(is_active).filter(|_| active_silent);
    let counts = |slot: &LinkSlot| match silent {
        Some(active) => slot.health.outlives(&active.health, rules),
        None => !slot.health.silent,
    };
    for slot in links.iter() {
        let Some(key) = &slot.named else { continue };
        if slot.retired {
            continue;
        }
        match &slot.session {
            Some((session_id, session)) => {
                let carries = Some(*session_id) == active;
                let rtt = match slot.health.just_back() {
                    true => slot.health.min_rtt,
                    false => session.connection().rtt(),
                };
                aboves.push(links::Above {
                    active: carries,
                    standby: !carries,
                    left: just_left(&slot.name),
                    rtt: (slot.open().is_some() && counts(slot)).then_some(rtt),
                });
                ups.push(slot.id);
            }
            None if !named.contains(key) => down_unnamed.push(slot.id),
            None => {}
        }
    }
    drop(links);
    for (link, _, (_, session)) in &raced {
        aboves.push(links::Above {
            active: false,
            standby: false,
            left: just_left(&link.name),
            rtt: Some(session.connection().rtt()),
        });
    }
    let chosen = links::choose(&aboves, asking.directed.better_by);
    // The raced ones chosen are held now; the others closed.
    let mut chosen_ids: Vec<Option<u64>> = vec![None, None];
    for (place, at) in [chosen.active, chosen.standby].into_iter().enumerate() {
        if let Some(at) = at.filter(|at| *at < ups.len()) {
            chosen_ids[place] = Some(ups[at]);
        }
    }
    for (at, (link, key, opened)) in raced.into_iter().enumerate() {
        let at = ups.len() + at;
        let place = [chosen.active, chosen.standby]
            .iter()
            .position(|chosen| *chosen == Some(at));
        match place {
            Some(place) => chosen_ids[place] = Some(hub.add_link(link, Some(key), Some(opened))),
            None => opened.1.close(session_error::NO_ERROR, "not needed"),
        }
    }
    // Moves make before break to the one chosen to carry everything.
    if let Some(to) = chosen_ids[0] {
        let session = hub
            .links
            .borrow()
            .iter()
            .find(|slot| slot.id == to)
            .and_then(|slot| slot.session.clone());
        let carrying = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        match (session, carrying) {
            (Some(session), None) => hub.activate(session.0, &session.1),
            (Some(session), Some(carrying)) if carrying != session.0 => {
                hub.hopping.set(true);
                spawn_local(hub.clone().hop(session, rules.settle));
            }
            _ => {}
        }
    }
    // The others let go: links up not chosen, links down no longer
    // named, and the fallback links once a named link carries everything.
    let mut going: Vec<u64> = ups
        .into_iter()
        .filter(|id| !chosen_ids.contains(&Some(*id)))
        .collect();
    going.extend(down_unnamed);
    if chosen_ids[0].is_some() {
        going.extend(
            hub.links
                .borrow()
                .iter()
                .filter(|slot| slot.named.is_none())
                .map(|slot| slot.id),
        );
    }
    for id in going {
        hub.retire_link(id);
    }
}

/// Resolves once a mobile relay needs another link: calls run over the
/// active one, it degrades, or there is none, or only one it was told to
/// leave and holds no more ([`Hub::next_link`]).
async fn standby_needed(hub: &Hub) {
    let mut wanted = hub.standby_wanted.0.subscribe();
    let mut changes = hub.upstream_changes.0.subscribe();
    loop {
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        let held = hub.links.borrow().iter().any(|slot| slot.is_of(active));
        if *wanted.borrow_and_update() || !held {
            return;
        }
        tokio::select! {
            _ = wanted.changed() => {}
            _ = changes.changed() => {}
        }
    }
}

/// Resolves once a mobile relay's standby link has been neither active nor
/// wanted for `linger`.
async fn standby_unneeded(hub: &Hub, session_id: u64, linger: Duration) {
    let mut wanted = hub.standby_wanted.0.subscribe();
    let mut changes = hub.upstream_changes.0.subscribe();
    let idle = |wanted: bool| {
        !wanted
            && hub
                .upstream
                .borrow()
                .as_ref()
                .is_some_and(|(id, _)| *id != session_id)
    };
    loop {
        let quiet = idle(*wanted.borrow_and_update());
        tokio::select! {
            _ = tokio::time::sleep(linger), if quiet => return,
            _ = wanted.changed() => {}
            _ = changes.changed() => {}
        }
    }
}

/// Connects one link and starts its session, giving our name, so the
/// relay above takes our location feed over it once it is active.
async fn open_link(hub: &Hub, link: &Link) -> Option<(u64, Session)> {
    // A mobile relay's link opened while no standby is wanted carries
    // alone, and keeps alive seldom.
    let config = match &link.quiet {
        Some(quiet) if !*hub.standby_wanted.0.borrow() => quiet.clone(),
        _ => link.config.clone(),
    };
    let linking = async {
        let connection = link
            .endpoint
            .connect_with(config, link.address, &link.server_name)
            .ok()?
            .await
            .ok()?;
        if hub.checking && !is_server(&connection, &link.server_name, ABOVE) {
            connection.close(0u32.into(), b"not the relay named");
            return None;
        }
        // We want to hear whether the relay above reaches the core.
        let mut options = vec![implementation_option(), KeyValue::Int(REACH_OPTION, 1)];
        if let Some(locations) = &hub.locations {
            let count = moqt_location::next_connect_count(0);
            options.extend(moqt_location::relay_options(
                locations.name.as_bytes(),
                count,
            ));
        }
        Session::start(connection, Role::Client, options).await.ok()
    };
    // A relay above that is down gives no refusal once its socket is gone,
    // only silence: a try is given up soon and made again, so one that is
    // back is reached within seconds, not at the idle timeout.
    let session = tokio::time::timeout(LINK_CONNECT_TIMEOUT, linking)
        .await
        .ok()??;
    session.connection().set_probe_every(Some(PROBE_EVERY));
    let session_id = hub.state.borrow_mut().next_id();
    Some((session_id, session))
}

/// Reads every link's QUIC figures each sample, and hops when the active
/// link has degraded for long enough and a standby looks promising.
/// No hop while the active link does the job.
async fn judge_links(hub: Rc<Hub>, rules: Rc<HopRules>) {
    let mut ticks = tokio::time::interval(rules.sample);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut worn = links::Worn::default();
    loop {
        ticks.tick().await;
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        let now = tokio::time::Instant::now();
        let mut links = hub.links.borrow_mut();
        let mut degraded = false;
        let mut degrading = false;
        for slot in links.iter_mut() {
            let Some((id, session)) = &slot.session else {
                continue;
            };
            let for_long = hub.judge(*id, session, &mut slot.health, &rules);
            if Some(*id) == active {
                degraded = for_long;
                degrading = slot.health.degrading;
            }
        }
        // Whether the path up reaches the core; a relay above that
        // says it is cut off makes us look for another route, and without
        // one we tell those below once the time allowed has passed.
        let above = |slot: &LinkSlot| {
            slot.session
                .as_ref()
                .and_then(|(_, session)| *session.reach().borrow())
        };
        let usable = |slot: &LinkSlot| {
            slot.open().is_some()
                && !slot.health.silent
                && above(slot).is_none_or(|reach| reach.core)
        };
        // With no link active, a link that is down is not it.
        let current = links.iter().position(|slot| slot.is_of(active));
        let broken_for = match current {
            None => Some(Duration::ZERO),
            Some(index) if links[index].health.silent => Some(links[index].health.unheard()),
            Some(index) => above(&links[index])
                .filter(|reach| !reach.core)
                .map(|reach| Duration::from_millis(reach.cut_off_ms)),
        };
        let route = links
            .iter()
            .enumerate()
            .filter(|(index, slot)| Some(*index) != current && usable(slot))
            .min_by_key(|(_, slot)| slot.health.rtt)
            .map(|(index, _)| index);
        let cut_above = current.is_some_and(|index| {
            !links[index].health.silent && above(&links[index]).is_some_and(|reach| !reach.core)
        });
        hub.route_lost
            .set(broken_for.is_some() && route.is_none() && !hub.hopping.get());
        hub.judge_reach(broken_for, route.is_some(), now, &rules);
        if cut_above && !hub.hopping.get() {
            if let Some(route) = route {
                let to = links[route].session.clone().expect("up");
                drop(links);
                hub.hopping.set(true);
                spawn_local(hub.clone().hop(to, rules.settle));
                continue;
            }
        }
        // A mobile relay opens its standby at the first sign of trouble,
        // or while calls run over its link.
        if rules.on_demand.is_some() {
            let wanted = degrading || active.is_some_and(|id| hub.calls_over(id));
            hub.standby_wanted.0.send_if_modified(|current| {
                let changed = *current != wanted;
                *current = wanted;
                changed
            });
        }
        if !degraded || hub.hopping.get() {
            continue;
        }
        let Some(current) = links.iter().position(|slot| slot.is_of(active)) else {
            continue;
        };
        let silent = links[current].health.silent;
        let best = links
            .iter()
            .enumerate()
            .filter(|(index, slot)| {
                *index != current
                    && (silent || !hub.just_left(&slot.name))
                    && slot.health.promising(&links[current].health, &rules)
                    && usable(slot)
            })
            .min_by_key(|(_, slot)| slot.health.rtt)
            .map(|(index, _)| index);
        let Some(best) = best else {
            continue;
        };
        if !silent && !worn.may_hop(now, &rules) {
            continue;
        }
        let to = links[best].session.clone().expect("up");
        drop(links);
        hub.hopping.set(true);
        spawn_local(hub.clone().hop(to, rules.settle));
    }
}

/// Resolves once the link `session_id` is the relay above.
async fn active_link(hub: Rc<Hub>, session_id: u64) {
    let mut changes = hub.upstream_changes.0.subscribe();
    loop {
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        if active == Some(session_id) {
            return;
        }
        if changes.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// Takes a track over from another link of the same relay below, which
/// offers it again with PUBLISH, or from a peer core relay or the
/// relay above, when the device publishes it below us now: switches at its
/// first object, then drops the old uplink. One that `stands_by` does so
/// only once the old uplink lets go (`Move::stand_by`).
async fn take_over_publish(
    hub: Rc<Hub>,
    moving: Move,
    uplink: (u64, u64),
    stands_by: bool,
    request: Request,
) {
    // Expected before the answer: the publisher may send right after it.
    let arrivals = Arrivals::count(&hub, uplink);
    if !stands_by {
        moving.expect(&hub, uplink);
    }
    let Ok(mut subscription) = request.accept_publish().await else {
        return moving.undo(&hub);
    };
    // While it came from a peer it was offered to no other. Now it is this
    // relay's own, and those that watch here are to have it from here.
    let routed = hub.routes_itself(uplink.0);
    let targets = hub.state.borrow().targets(moving.id, uplink.0, routed);
    let properties = subscription.properties.clone();
    let properties = hub.signed(uplink.0, &moving.name.0, properties);
    hub.offer(moving.id, &properties, targets);
    if stands_by && !moving.stand_by(&hub, uplink, &mut subscription).await {
        return;
    }
    moving
        .finish(hub, uplink, subscription, arrivals, None)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The size of what an async function of five arguments returns.
    fn returned_size5<A, B, C, D, E, R>(_: fn(A, B, C, D, E) -> R) -> usize {
        std::mem::size_of::<R>()
    }

    /// The same, of six.
    fn returned_size6<A, B, C, D, E, F, R>(_: fn(A, B, C, D, E, F) -> R) -> usize {
        std::mem::size_of::<R>()
    }

    /// The same, of three.
    fn returned_size3<A, B, C, R>(_: fn(A, B, C) -> R) -> usize {
        std::mem::size_of::<R>()
    }

    /// The system's allocator, counting the allocations of each thread,
    /// so a test, which runs on a thread of its own, sees only its own.
    struct Counting;

    thread_local! {
        static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
    }

    fn allocations() -> u64 {
        ALLOCATIONS.with(Cell::get)
    }

    fn counted() {
        // A thread that ends may still allocate after its count is gone.
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
    }

    // SAFETY: every call goes on to the system allocator unchanged; only
    // a count is kept, in a thread-local that never allocates.
    unsafe impl std::alloc::GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
            counted();
            // SAFETY: the caller's promises for `layout` hold for System.
            unsafe { std::alloc::System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
            // SAFETY: `ptr` came from System with `layout`, as all go there.
            unsafe { std::alloc::System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(
            &self,
            ptr: *mut u8,
            layout: std::alloc::Layout,
            new_size: usize,
        ) -> *mut u8 {
            counted();
            // SAFETY: as in `dealloc`, and the caller's promises for
            // `new_size` hold for System.
            unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    /// A datagram is passed on through the core's buffer: once that has
    /// grown, it takes one allocation, the bytes its subscribers are sent.
    #[test]
    fn a_datagram_is_passed_on_with_one_allocation() {
        let hub = Hub::default();
        let uplink = (1, 5);
        {
            let mut state = hub.state.borrow_mut();
            let name = (
                Namespace::new(["xx", "acme", "call", "b"]),
                b"talk".to_vec(),
            );
            let id = state.add_track(name, Status::Pending);
            state.tracks.get_mut(&id).unwrap().uplink = Some(uplink);
            state.uplinks.insert(uplink, id);
        }
        let payload = [7; 160];
        let datagrams: Vec<Vec<u8>> = (0..2)
            .map(|group| {
                let mut datagram = Vec::new();
                ObjectDatagram {
                    track_alias: uplink.1,
                    group,
                    object: 0,
                    priority: Some(128),
                    properties: None,
                    end_of_group: false,
                    content: moqt::ObjectContent::Payload(&payload),
                }
                .encode(&mut datagram)
                .unwrap();
                datagram
            })
            .collect();
        // The first begins the track's voice, and the buffer grows.
        hub.datagram(uplink.0, &datagrams[0]).unwrap();
        let before = allocations();
        hub.datagram(uplink.0, &datagrams[1]).unwrap();
        assert_eq!(allocations() - before, 1);
        assert_eq!(hub.datagrams_in.get(), 2);
    }

    /// A request is served in a task of its own for as long as it lasts, a
    /// device's SUBSCRIBE for the device's whole session: the task holds
    /// what a SUBSCRIBE needs and the request's own few hundred bytes, never
    /// what a larger kind of request would need.
    #[test]
    fn a_request_holds_no_more_than_a_subscribe_needs() {
        let request = returned_size6(request);
        let subscribe = returned_size5(subscribe);
        assert!(
            request <= subscribe + 1024,
            "a request holds {request} B, a SUBSCRIBE needs {subscribe} B"
        );
    }

    /// A session's task lasts as long as the device stays: it holds what a
    /// running session needs and the session's own few hundred bytes, never
    /// what a rare path, as a redirect, would need.
    #[test]
    fn a_session_holds_little_more_than_its_run() {
        let session = returned_size3(session);
        let run = returned_size5(run_session);
        assert!(
            session <= run + 1024,
            "a session holds {session} B, its run needs {run} B"
        );
    }

    /// At 1,000 new connections a second: 100 at once at most, then one a
    /// millisecond; idle seconds give back no more than the 100. At 5 a
    /// second, one at once, then one each 200 ms.
    #[test]
    fn the_handshakes_a_second_come_evenly() {
        let mut pace = Pace::default();
        let start = Instant::now();
        let taken = |pace: &mut Pace, rate: u64, at: Instant, tries: usize| {
            (0..tries).filter(|_| pace.admit(rate, at)).count()
        };
        assert_eq!(taken(&mut pace, 1_000, start, 150), 100);
        let later = start + Duration::from_millis(10);
        assert_eq!(taken(&mut pace, 1_000, later, 50), 10);
        let idle = start + Duration::from_secs(2);
        assert_eq!(taken(&mut pace, 1_000, idle, 500), 100);
        // Under one a tenth of a second, one at once.
        let mut slow = Pace::default();
        assert_eq!(taken(&mut slow, 5, start, 3), 1);
        assert!(!slow.admit(5, start + Duration::from_millis(100)));
        assert!(slow.admit(5, start + Duration::from_millis(200)));
    }

    fn place(name: &str, v4: Option<&str>, v6: Option<&str>, core: Option<u64>) -> director::Place {
        director::Place {
            address: v4.map(|address| address.parse().unwrap()),
            address6: v6.map(|address| address.parse().unwrap()),
            name: name.to_string(),
            core,
        }
    }

    /// A GOAWAY names a relay as MoQT draft 23 has a URI: its address and
    /// port in the authority, brackets only around an IPv6 host, the
    /// certificate's name and the core in the query; never longer than
    /// devices take.
    #[test]
    fn a_goaway_names_a_relay_as_the_draft_has_it() {
        let both = place(
            "c2.core-relay.relay-net",
            Some("203.0.113.2:17443"),
            Some("[2001:db8::2]:17443"),
            Some(3),
        );
        assert_eq!(
            session_uri(&both, both.address6.unwrap()).unwrap(),
            b"moqt://[2001:db8::2]:17443?n=c2.core-relay.relay-net&c=3"
        );
        assert_eq!(
            session_uri(&both, both.address.unwrap()).unwrap(),
            b"moqt://203.0.113.2:17443?n=c2.core-relay.relay-net&c=3"
        );
        let one = place("k4.relay.relay-net", Some("203.0.113.4:17443"), None, None);
        assert_eq!(
            session_uri(&one, one.address.unwrap()).unwrap(),
            b"moqt://203.0.113.4:17443?n=k4.relay.relay-net"
        );
        // The longest name a certificate label takes, with the longest
        // address and a core, fits; a network name long enough does not.
        let v6: SocketAddr = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
            .parse()
            .unwrap();
        let longest = place(
            &format!("{}.core-relay.relay-net", "n".repeat(63)),
            None,
            Some(&v6.to_string()),
            Some(255),
        );
        assert!(session_uri(&longest, v6).unwrap().len() <= SESSION_URI_MAX);
        let too_long = place(
            &format!("c1.core-relay.{}", "n".repeat(200)),
            None,
            Some(&v6.to_string()),
            Some(255),
        );
        assert_eq!(session_uri(&too_long, v6), None);
    }

    /// IPv6 first: a session from a global IPv6 address is sent to each
    /// relay's IPv6 address where it has one; any other session to its
    /// IPv4 address; a family no relay has, to the other.
    #[test]
    fn a_session_from_a_global_ipv6_address_is_sent_to_ipv6_any_other_to_ipv4() {
        let c2 = place(
            "c2.core-relay.relay-net",
            Some("203.0.113.2:17443"),
            Some("[2001:db8::2]:17443"),
            None,
        );
        let c3 = place(
            "c3.core-relay.relay-net",
            Some("203.0.113.3:17443"),
            None,
            None,
        );
        let c4 = place(
            "c4.core-relay.relay-net",
            None,
            Some("[2001:db8::4]:17443"),
            None,
        );
        let at = |place: &director::Place, v6: bool| {
            let address = if v6 { place.address6 } else { place.address };
            session_uri(place, address.unwrap()).unwrap()
        };
        let to = DrainTo::from_places(&[&c2, &c3, &c4]);
        let from = |address: &str| to.for_peer(address.parse().unwrap()).to_vec();
        assert_eq!(from("2a01:4f8::1"), [at(&c2, true), at(&c4, true)]);
        let v4 = [at(&c2, false), at(&c3, false)];
        // IPv4, IPv4 through a dual-stack socket, link-local, unique local.
        for address in ["198.51.100.9", "::ffff:198.51.100.9", "fe80::1", "fd00::1"] {
            assert_eq!(from(address), v4, "{address}");
        }
        let only_v6 = DrainTo::from_places(&[&c4]);
        assert_eq!(
            only_v6.for_peer("198.51.100.9".parse().unwrap()),
            [at(&c4, true)]
        );
        let only_v4 = DrainTo::from_places(&[&c3]);
        assert_eq!(
            only_v4.for_peer("2a01:4f8::1".parse().unwrap()),
            [at(&c3, false)]
        );
        // `--drain-to` as given, for every session.
        let given = DrainTo::given(b"moqt://192.0.2.9:17443".to_vec());
        assert_eq!(
            given.for_peer("2a01:4f8::1".parse().unwrap()),
            [b"moqt://192.0.2.9:17443".to_vec()]
        );
        assert_eq!(
            given.for_peer("198.51.100.9".parse().unwrap()),
            [b"moqt://192.0.2.9:17443".to_vec()]
        );
        assert!(DrainTo::default().is_empty());
    }

    /// Sessions that gave one name are siblings; each finds the others in
    /// one lookup, whatever the number of other names.
    #[test]
    fn sessions_by_name_find_their_siblings() {
        let mut names = Names::default();
        for session in 0..10_000u64 {
            names.insert(session, format!("dev{session}").into_bytes());
        }
        assert_eq!(names.siblings(7), Some(HashSet::new()));
        // A device that moves make before break: a second session.
        names.insert(20_000, b"dev7".to_vec());
        assert_eq!(names.siblings(7), Some(HashSet::from([20_000])));
        assert_eq!(names.siblings(20_000), Some(HashSet::from([7])));
        // The old one ends.
        names.remove(7);
        assert_eq!(names.siblings(20_000), Some(HashSet::new()));
        assert_eq!(names.siblings(7), None);
        // A session that gave no name has none.
        assert_eq!(names.siblings(30_000), None);
        // A session named anew leaves its old name's siblings.
        names.insert(20_001, b"dev8".to_vec());
        names.insert(20_001, b"dev9".to_vec());
        assert_eq!(names.siblings(8), Some(HashSet::new()));
        assert_eq!(names.siblings(9), Some(HashSet::from([20_001])));
        assert_eq!(names.get(20_001), Some(&b"dev9".to_vec()));
        names.remove(20_001);
        names.remove(9);
        assert!(!names.by_name.contains_key(b"dev9".as_slice()));
    }

    /// A moving track switches to its new uplink without waiting
    /// for its first object there (`QUIET_SWITCH`), and objects then keep
    /// coming on the old one while the new one, slow to start, brings the
    /// same ones again: each must still be passed on once.
    #[test]
    fn a_track_that_switched_before_its_new_uplink_spoke_passes_each_object_once() {
        let mut state = State::default();
        let name = (
            Namespace::new(["xx", "acme", "call", "b"]),
            b"talk".to_vec(),
        );
        let id = state.add_track(name, Status::Pending);
        let (old, new) = ((1, 7), (2, 9));
        {
            let mut track = state.tracks.get_mut(&id).unwrap();
            track.uplink = Some(old);
            track.source = Some(old.0);
            track.incoming = Some(new);
            track.moving = Some(Rc::new(Notify::new()));
        }
        let mut passed: BTreeMap<u64, u32> = BTreeMap::new();
        let mut bring = |state: &mut State, uplink: (u64, u64), group: u64| {
            let at = Location { group, object: 0 };
            let (taken, track) = state.tracks.take(id, uplink, at).unwrap();
            if taken {
                if track.largest < Some(at) {
                    track.largest = Some(at);
                }
                *passed.entry(group).or_insert(0) += 1;
            }
        };
        for group in 0..10 {
            bring(&mut state, old, group);
        }
        // Nothing on the new uplink in time: the track switches anyway.
        state.tracks.get_mut(&id).unwrap().switch(None);
        // The old uplink goes on; the new one starts late, behind it.
        for group in 10..20 {
            bring(&mut state, old, group);
        }
        for group in 15..30 {
            bring(&mut state, new, group);
            bring(&mut state, old, group + 5);
        }
        for group in 30..35 {
            bring(&mut state, new, group);
        }
        let twice: Vec<u64> = passed
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(g, _)| *g)
            .collect();
        assert!(twice.is_empty(), "passed twice: {twice:?}");
        assert_eq!(passed.len(), 35, "lost: {passed:?}");
    }

    /// What a track passes on, in order, of what its uplinks bring: groups
    /// 0 to 18 on the old one, then `brought`, the first on the new one
    /// switching the track over. An uplink that brings none ends.
    fn passed_on_a_move(brought: &[((u64, u64), Option<u64>)]) -> Vec<u64> {
        let relay = Relay::new();
        let hub = &relay.hub;
        let name = (
            Namespace::new(["xx", "acme", "call", "b"]),
            b"talk".to_vec(),
        );
        let id = {
            let mut state = hub.state.borrow_mut();
            let id = state.add_track(name, Status::Pending);
            let mut track = state.tracks.get_mut(&id).unwrap();
            track.uplink = Some(OLD);
            track.source = Some(OLD.0);
            track.incoming = Some(NEW);
            track.moving = Some(Rc::new(Notify::new()));
            id
        };
        let mut passed = Vec::new();
        let before = (0..=18).map(|group| (OLD, Some(group)));
        for (uplink, group) in before.chain(brought.iter().copied()) {
            let Some(group) = group else {
                hub.source_ended(id, uplink, true);
                continue;
            };
            let at = Location { group, object: 0 };
            let mut state = hub.state.borrow_mut();
            let (taken, track) = state.tracks.take(id, uplink, at).unwrap();
            if taken {
                track.largest = track.largest.max(Some(at));
                passed.push(group);
            }
        }
        passed
    }

    const OLD: (u64, u64) = (1, 7);
    const NEW: (u64, u64) = (2, 9);

    /// On a path that has just become faster, packets overtake each other:
    /// the new uplink brings objects from before its first one after it.
    /// The old one brings them too, and each is passed on once.
    #[test]
    fn a_new_uplink_out_of_order_passes_each_object_once() {
        let brought = [
            (NEW, 26),
            (NEW, 27),
            (OLD, 19),
            (OLD, 20),
            (OLD, 21),
            (OLD, 22),
            (OLD, 23),
            (NEW, 24),
            (OLD, 24),
            (OLD, 25),
            (NEW, 25),
            (OLD, 26),
            (NEW, 28),
            (OLD, 27),
            (NEW, 29),
        ];
        let mut passed = passed_on_a_move(&brought.map(|(uplink, group)| (uplink, Some(group))));
        passed.sort_unstable();
        assert_eq!(passed, (0..30).collect::<Vec<u64>>());
    }

    /// The same when the old uplink ends, before the new one brings anything
    /// or after: from then on nobody else brings those objects, and they are
    /// passed on.
    #[test]
    fn a_new_uplink_out_of_order_loses_nothing_once_the_old_one_ended() {
        let new = |group| (NEW, Some(group));
        let before = [(OLD, None), new(26), new(24), new(18), new(25), new(27)];
        assert_eq!(passed_on_a_move(&before)[19..], [26, 24, 25, 27]);
        let after = [new(26), (OLD, None), new(24), new(18), new(25), new(27)];
        assert_eq!(passed_on_a_move(&after)[19..], [26, 24, 25, 27]);
    }

    /// What the old uplink had brought before it ended is not passed on
    /// again when the new one brings it late.
    #[test]
    fn a_new_uplink_out_of_order_repeats_nothing_once_the_old_one_ended() {
        let new = |group| (NEW, Some(group));
        let old = |group| (OLD, Some(group));
        let brought = [new(26), old(19), old(24), (OLD, None), new(24), new(25)];
        assert_eq!(passed_on_a_move(&brought)[19..], [26, 19, 24, 25]);
    }

    /// A track that carried nothing switched before its new uplink brought
    /// anything. A group the old one began since, of which no object came
    /// yet, is not begun again by the new one.
    #[test]
    fn after_a_quiet_switch_a_group_begun_on_the_old_uplink_is_not_begun_again() {
        let relay = Relay::new();
        let mut state = relay.hub.state.borrow_mut();
        let name = (Namespace::new(["xx", "acme"]), b"talk".to_vec());
        let id = state.add_track(name, Status::Pending);
        let mut track = state.tracks.get_mut(&id).unwrap();
        track.uplink = Some(OLD);
        track.incoming = Some(NEW);
        track.switch(None);
        drop(track);
        let mut taken = |uplink, group| {
            let at = Location { group, object: 0 };
            state.tracks.take(id, uplink, at).unwrap().0
        };
        assert!(taken(OLD, 24));
        assert!(!taken(NEW, 24));
        assert!(taken(NEW, 25));
    }

    /// A track knows one retired uplink, so it must not move again
    /// while the uplink it left first is still taken (`HopRules::drain`):
    /// what that one brings late would pass unchecked. The second move
    /// starts once the first uplink is dropped, and each object is passed
    /// on once. Objects are found by their uplink as `Hub::datagram` finds
    /// them.
    #[test]
    fn a_track_moved_twice_within_the_drain_passes_each_object_once() {
        let relay = Relay::new();
        let hub = &relay.hub;
        let name = (
            Namespace::new(["xx", "acme", "call", "b"]),
            b"talk".to_vec(),
        );
        let (first, second, third) = ((1, 7), (2, 9), (3, 4));
        let id = {
            let mut state = hub.state.borrow_mut();
            let id = state.add_track(name, Status::Pending);
            let mut track = state.tracks.get_mut(&id).unwrap();
            track.uplink = Some(first);
            track.source = Some(first.0);
            drop(track);
            state.uplinks.insert(first, id);
            id
        };
        let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
        let bring = |uplink: (u64, u64), group: u64| {
            let mut state = hub.state.borrow_mut();
            let Some(&id) = state.uplinks.get(&uplink) else {
                return;
            };
            let at = Location { group, object: 0 };
            let (taken, track) = state.tracks.take(id, uplink, at).unwrap();
            if taken {
                if track.largest < Some(at) {
                    track.largest = Some(at);
                }
                *passed.borrow_mut().entry(group).or_insert(0) += 1;
            }
        };
        for group in 0..10 {
            bring(first, group);
        }
        // The first move: the track switches at the second uplink's first
        // object, and the first uplink is taken on for the drain time.
        let moving = hub.begin_move(id).expect("the first move starts");
        assert!(moving.expect(hub, second));
        bring(second, 10);
        bring(first, 10);
        bring(second, 11);
        // A second move asked for before the drain time is over.
        let early = hub.begin_move(id);
        if let Some(early) = &early {
            early.expect(hub, third);
            bring(third, 12);
            bring(second, 12);
        }
        // Objects still on their way over the first uplink arrive now.
        bring(first, 11);
        bring(first, 12);
        let twice = || -> Vec<u64> {
            passed
                .borrow()
                .iter()
                .filter(|(_, n)| **n > 1)
                .map(|(g, _)| *g)
                .collect()
        };
        assert!(twice().is_empty(), "passed twice: {:?}", twice());
        assert!(early.is_none(), "no second move within the drain");
        // The drain time is over: the first uplink is dropped, as
        // `Move::finish` does, and the second move starts.
        {
            let mut state = hub.state.borrow_mut();
            let retired = state
                .tracks
                .get_mut(&id)
                .and_then(|mut track| track.retired.take());
            state.uplinks.remove(&retired.expect("retired").uplink);
        }
        let moving = hub.begin_move(id).expect("the second move starts");
        assert!(moving.expect(hub, third));
        bring(third, 12);
        bring(second, 12);
        bring(first, 12);
        bring(third, 13);
        assert!(twice().is_empty(), "passed twice: {:?}", twice());
        assert_eq!(passed.borrow().len(), 14, "lost: {passed:?}");
    }

    /// While a track moves, the end of its old uplink is left to
    /// the move. A move that is then undone must not leave the track live
    /// on that uplink, which is gone and which nothing watches any more.
    #[test]
    fn a_move_undone_after_its_old_uplink_ended_leaves_no_dead_track() {
        let relay = Relay::new();
        let hub = &relay.hub;
        let name = (
            Namespace::new(["xx", "acme", "call", "b"]),
            b"talk".to_vec(),
        );
        let (old, new) = ((1, 7), (2, 9));
        let id = {
            let mut state = hub.state.borrow_mut();
            let id = state.add_track(name, Status::Pending);
            let mut track = state.tracks.get_mut(&id).unwrap();
            track.uplink = Some(old);
            track.source = Some(old.0);
            drop(track);
            state.uplinks.insert(old, id);
            id
        };
        let moving = hub.begin_move(id).expect("the move starts");
        assert!(moving.expect(hub, new));
        // The old uplink's session goes away: left to the move.
        hub.source_ended(id, old, true);
        assert!(hub.state.borrow().tracks.get(&id).is_some());
        // The new subscription ends before its first object.
        moving.undo(hub);
        let state = hub.state.borrow();
        let left = state.tracks.get(&id).map(|track| track.uplink);
        // Nobody subscribed, so the track goes; with subscribers that
        // wait it would wait here again, as `source_gone` has it.
        assert_eq!(left, None, "the track is still on its old uplink");
        assert!(!state.uplinks.contains_key(&old));
        assert!(!state.uplinks.contains_key(&new));
    }

    /// A server's endpoint on loopback, a client's, and how the client
    /// connects.
    fn endpoints() -> (quinn::Endpoint, quinn::Endpoint, quinn::ClientConfig) {
        let issuer = device_auth::pki::Issuer::new("test").expect("issuer");
        let leaf = issuer
            .server_role(device_auth::ServerRole::CoreRelay, "c1", "localhost")
            .expect("leaf");
        let idle = Duration::from_secs(60);
        let server = quinn::Endpoint::server(
            moqt_quic::server_config(
                vec![leaf.certificate.clone()],
                leaf.private_key(),
                moqt_quic::transport(8, 8, idle, None).expect("transport"),
            )
            .expect("server config"),
            ([127, 0, 0, 1], 0).into(),
        )
        .expect("server");
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(issuer.certificate()).expect("root");
        let client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
        let config = moqt_quic::client_config(
            roots,
            moqt_quic::transport(8, 8, idle, None).expect("transport"),
        )
        .expect("client config");
        (server, client, config)
    }

    /// A peer is linked to from wherever it is first needed, as from a
    /// request of a relay below, and those share one turn on the thread. Its
    /// session has a place of its own: the calls to the peer waited behind
    /// all those requests.
    #[tokio::test]
    async fn a_peer_is_served_apart_from_the_request_that_linked_to_it() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (server, client, config) = endpoints();
                let address = server.local_addr().expect("address");
                let relay = Relay::with_locations(Limits::default(), "c1");
                let roots = quinn::rustls::RootCertStore::empty();
                relay.set_locator(Locator {
                    lookups: moqt_location::lookup::LookupClient::new(
                        client.clone(),
                        moqt_location::lookup::client_config(roots).expect("lookups"),
                        vec![address],
                        "localhost",
                    ),
                    own: None,
                    endpoint: client,
                    config,
                    server_name: "localhost".to_string(),
                    across: Vec::new(),
                });
                let addresses = Addresses {
                    internal: vec![address],
                    public: Vec::new(),
                };
                relay.hub.reached_at("c2", Arc::new(addresses));
                let accepting = spawn_local(async move {
                    let connection = server.accept().await.expect("incoming").await;
                    Session::start(connection.expect("accepted"), Role::Server, vec![]).await
                });
                let locator = relay.hub.locator.borrow().clone().expect("just set");
                let requests = tokio::task::LocalSet::new();
                let linking = relay.hub.peer(&locator, "c2", None, None);
                assert!(requests.run_until(linking).await.is_some());
                drop(requests);
                let peer = accepting.await.expect("runs").expect("setup");
                let asking =
                    peer.subscribe(Namespace::new(["xx"]), b"t".to_vec(), Parameters::default());
                let answer = tokio::time::timeout(Duration::from_secs(5), asking).await;
                assert!(matches!(answer, Ok(Err(Error::Refused(_)))));
            })
            .await;
    }

    /// One session over loopback QUIC: the relay's end, and the other.
    async fn session_pair() -> (Session, Session) {
        let (server, mut client, config) = endpoints();
        client.set_default_client_config(config);
        let address = server.local_addr().expect("address");
        let accepting = spawn_local(async move {
            let connection = server
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("accepted");
            Session::start(connection, Role::Server, vec![])
                .await
                .expect("setup")
        });
        let connection = client
            .connect(address, "localhost")
            .expect("connect")
            .await
            .expect("connected");
        let other = Session::start(connection, Role::Client, vec![])
            .await
            .expect("setup");
        (accepting.await.expect("accepted"), other)
    }

    /// A call's track on `uplink`, which a subscriber on `session` waits
    /// for: it waits here again when its source goes away.
    fn waiting_call(hub: &Hub, uplink: (u64, u64), session: Session) -> u64 {
        let mut state = hub.state.borrow_mut();
        let name = (
            Namespace::new(["xx", "acme", "call", "b"]),
            b"talk".to_vec(),
        );
        let id = state.add_track(name, Status::Pending);
        let mut track = state.tracks.get_mut(&id).expect("added");
        track.uplink = Some(uplink);
        track.source = Some(uplink.0);
        track.subscribers.push(Downstream {
            session_id: 3,
            session,
            live: true,
            paused: false,
            waits: true,
            datagram_wait: 500,
            streams: Rc::new(Cell::new(0)),
            evicted: Rc::new(Notify::new()),
        });
        drop(track);
        state.uplinks.insert(uplink, id);
        id
    }

    /// An object at `group` on `uplink`, found and taken as
    /// `Hub::datagram` does: counted in `passed` if passed on.
    fn bring(hub: &Hub, passed: &RefCell<BTreeMap<u64, u32>>, uplink: (u64, u64), group: u64) {
        let mut state = hub.state.borrow_mut();
        let Some(&id) = state.uplinks.get(&uplink) else {
            return;
        };
        let at = Location { group, object: 0 };
        let (taken, track) = state.tracks.take(id, uplink, at).expect("the track");
        if taken {
            if track.largest < Some(at) {
                track.largest = Some(at);
            }
            *passed.borrow_mut().entry(group).or_insert(0) += 1;
        }
    }

    /// The answer of a track's new source, a relay that has it up to
    /// `largest`, taken as `Upstream::run` does.
    fn answered(hub: &Hub, id: u64, uplink: (u64, u64), largest: Option<u64>) {
        let mut state = hub.state.borrow_mut();
        let state = &mut *state;
        let mut track = state.tracks.get_mut(&id).expect("the track waits");
        track.source = Some(uplink.0);
        let largest = largest.map(|group| Location { group, object: 0 });
        track.answered(uplink, largest, true);
        drop(track);
        state.uplinks.insert(uplink, id);
    }

    /// A relay offers a track again on the session it just took it back on,
    /// under the same alias, within the drain time: it is heard. Its first
    /// object was taken for the point where the old source stops, and as
    /// that was the same one, it and all after it were dropped.
    #[tokio::test]
    async fn a_track_offered_again_by_the_same_session_is_heard() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (session, _other) = session_pair().await;
                let relay = Relay::new();
                let hub = &relay.hub;
                let source = (1, 7);
                let id = waiting_call(hub, source, session);
                let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
                for group in 0..5 {
                    bring(hub, &passed, source, group);
                }
                hub.source_ended(id, source, true);
                answered(hub, id, source, Some(4));
                for group in 5..10 {
                    bring(hub, &passed, source, group);
                }
                let passed = passed.borrow();
                let once: BTreeMap<u64, u32> = (0..10).map(|group| (group, 1)).collect();
                assert_eq!(*passed, once);
            })
            .await;
    }

    /// A track whose source went away is looked for anew, and the source
    /// found may be behind the one it left: another core of this relay,
    /// or a peer, that has it over a slower path. What passed on already
    /// does not pass again when the new source brings it, nor when the
    /// track moves on before the new source has caught up.
    #[tokio::test]
    async fn a_track_looked_for_anew_passes_nothing_twice_from_a_source_behind_the_old() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (session, _other) = session_pair().await;
                let relay = Relay::new();
                let hub = &relay.hub;
                let (old, new, next) = ((1, 7), (2, 9), (4, 5));
                let id = waiting_call(hub, old, session);
                let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
                for group in 0..20 {
                    bring(hub, &passed, old, group);
                }
                hub.source_ended(id, old, true);
                // Found where it has come up to group 14 only.
                answered(hub, id, new, Some(14));
                for group in 15..18 {
                    bring(hub, &passed, new, group);
                }
                // It moves on at once, before the new source has caught up.
                let moving = hub.begin_move(id).expect("the move starts");
                assert!(moving.expect(hub, next));
                for group in 16..22 {
                    bring(hub, &passed, next, group);
                }
                bring(hub, &passed, new, 18);
                bring(hub, &passed, new, 20);
                let twice: Vec<u64> = passed
                    .borrow()
                    .iter()
                    .filter(|(_, count)| **count > 1)
                    .map(|(group, _)| *group)
                    .collect();
                assert!(twice.is_empty(), "passed twice: {twice:?}");
                assert_eq!(passed.borrow().len(), 22, "lost: {passed:?}");
            })
            .await;
    }

    /// What a source that went away brought is remembered for the drain
    /// time only (`HopRules::drain`): a source found later that starts
    /// its groups anew, as a device does after a restart, is taken.
    #[tokio::test]
    async fn a_track_looked_for_anew_takes_a_source_that_starts_anew_after_the_drain() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (session, _other) = session_pair().await;
                let relay = Relay::new();
                let hub = &relay.hub;
                let (old, new) = ((1, 7), (2, 9));
                let id = waiting_call(hub, old, session);
                let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
                for group in 0..20 {
                    bring(hub, &passed, old, group);
                }
                hub.source_ended(id, old, true);
                tokio::time::sleep(hub.drain() + Duration::from_millis(50)).await;
                answered(hub, id, new, None);
                for group in 0..5 {
                    bring(hub, &passed, new, group);
                }
                let again = passed
                    .borrow()
                    .values()
                    .filter(|count| **count == 2)
                    .count();
                assert_eq!(again, 5, "taken: {passed:?}");
            })
            .await;
    }

    #[test]
    fn a_relay_line_is_told_apart_as_the_location_service_writes_it() {
        assert_eq!(moqt_location::relay_entry(b""), RELAY_ENTRY);
    }

    /// Measurement, not run by default: what following departures costs a
    /// relay per device leaving. Times `DEVICES` arrivals and
    /// departures on a feed alone, as before, and on a relay's feed, which
    /// looks among `WAITING` tracks waiting for other devices for those of
    /// each device that left. `cargo test --release -p moqt-relay --lib --
    /// --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_departures() {
        let number = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let devices = number("DEVICES", 200_000);
        let waiting = number("WAITING", 10_000);
        let names: Vec<Vec<u8>> = (0..devices)
            .map(|device| format!("xx/acme/site{}/d{device}", device % 100).into_bytes())
            .collect();
        let time = |feed: &moqt_location::Feed| {
            let started = std::time::Instant::now();
            for (session, name) in names.iter().enumerate() {
                feed.arrived(name, 1, session as u64);
            }
            for (session, name) in names.iter().enumerate() {
                feed.departed(name, session as u64);
            }
            started.elapsed().as_secs_f64() * 1e9 / devices as f64
        };
        // The waiting set alone: its index by device against the ordered
        // set, in time per track and memory.
        let rss = || {
            let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
            let pages: u64 = statm
                .split_whitespace()
                .nth(1)
                .and_then(|pages| pages.parse().ok())
                .unwrap_or(0);
            pages * 4096
        };
        let tracks: Vec<TrackName> = (0..waiting)
            .map(|track| {
                (
                    Namespace::new(["xx", "acme", "site", &format!("d{track}")]),
                    b"in".to_vec(),
                )
            })
            .collect();
        let before = rss();
        let started = std::time::Instant::now();
        let mut ordered = BTreeSet::new();
        for name in &tracks {
            ordered.insert(name.clone());
        }
        let ordered_ns = started.elapsed().as_secs_f64() * 1e9 / waiting as f64;
        let ordered_bytes = rss().saturating_sub(before) / waiting as u64;
        // The index alone, built while the ordered set is kept, so it
        // reuses no memory the set freed.
        let before = rss();
        let mut index: HashMap<u64, u32> = HashMap::new();
        for name in &tracks {
            *index.entry(Waiting::of(&name.0)).or_default() += 1;
        }
        let index_bytes = rss().saturating_sub(before) / waiting as u64;
        drop((ordered, index));
        let mut indexed = Waiting::default();
        let started = std::time::Instant::now();
        for name in &tracks {
            indexed.insert(name.clone());
        }
        let indexed_ns = started.elapsed().as_secs_f64() * 1e9 / waiting as f64;
        let started = std::time::Instant::now();
        for name in &tracks {
            indexed.remove(name);
        }
        let removed_ns = started.elapsed().as_secs_f64() * 1e9 / waiting as f64;
        println!(
            "RESULT waiting={waiting} insert_ordered_ns={ordered_ns:.0} insert_indexed_ns={indexed_ns:.0} remove_indexed_ns={removed_ns:.0} bytes_ordered={ordered_bytes} bytes_index={index_bytes}"
        );
        drop(indexed);

        let relay = Relay::with_locations(Limits::default(), "c1");
        {
            let mut state = relay.hub.state.borrow_mut();
            for track in 0..waiting {
                let name = (
                    Namespace::new(["xx", "acme", "other", &format!("w{track}")]),
                    b"to-a".to_vec(),
                );
                state.add_track(name.clone(), Status::Waiting);
                state.waiting.insert(name);
            }
        }
        let following = relay.hub.locations.as_ref().expect("named").feed.clone();
        for round in 0..3 {
            let plain = time(&moqt_location::Feed::new());
            let hooked = moqt_location::Feed::new();
            hooked.on_departure(|_| {});
            let hook_only = time(&hooked);
            let followed = time(&following);
            println!(
                "RESULT round={round} devices={devices} waiting={waiting} plain_ns={plain:.0} hook_only_ns={hook_only:.0} following_ns={followed:.0}"
            );
        }
    }

    /// A core relay named again is asked as a whole, though one of its cores
    /// is asked still: the search for another core may have ended while no
    /// location server named the relay.
    #[tokio::test]
    async fn a_core_relay_named_again_is_asked_on_every_core() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let relay = Relay::with_locations(Limits::default(), "c1");
                let issuer = device_auth::pki::Issuer::new("test").expect("issuer");
                let mut roots = quinn::rustls::RootCertStore::empty();
                roots.add(issuer.certificate()).expect("root");
                let transport = moqt_quic::transport(8, 8, Duration::from_secs(60), None);
                let config = moqt_quic::client_config(roots, transport.expect("transport"))
                    .expect("client config");
                let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
                let lookups = moqt_location::lookup::LookupClient::new(
                    endpoint.clone(),
                    config.clone(),
                    Vec::new(),
                    "localhost",
                );
                relay.set_locator(Locator {
                    lookups,
                    own: None,
                    endpoint,
                    config,
                    server_name: "localhost".to_string(),
                    across: Vec::new(),
                });
                let hub = &relay.hub;
                hub.repeating.set(true);
                hub.repeat_to("c2", false, Some(0));
                let c2 = moqt_location::NamedRelay {
                    name: "c2".to_string(),
                    addresses: Arc::default(),
                    elsewhere: false,
                };
                let here = SocketAddr::from(([127, 0, 0, 1], 9));
                hub.named.borrow_mut().insert(here, vec![c2]);
                hub.repeat_to_peers();
                let asked = hub.asked.borrow()["c2"].clone();
                assert_eq!(asked, HashSet::from([None, Some(0)]));
            })
            .await;
    }

    #[test]
    fn the_cover_holds_every_watch_in_the_fewest_prefixes() {
        let ns = |text: &str| Namespace::new(text.split('/'));
        let named = |name: &str| Some(name.as_bytes().to_vec());
        let watches = [
            (ns("xx/acme/site7"), None),
            (ns("xx/acme"), None),
            (ns("xx/beta"), named("out")),
            (ns("xx/beta"), named("out")),
            (ns("xx/gamma"), named("out")),
            (ns("xx/gamma"), named("in")),
            (ns("xx/delta"), named("out")),
            (ns("xx/delta/d1"), named("out")),
            (ns("xx/acmeish"), None),
        ];
        let cover = cover_of(
            watches
                .iter()
                .map(|(prefix, name)| (prefix, name))
                .collect(),
        );
        assert_eq!(
            cover,
            vec![
                (ns("xx/acme"), None),
                (ns("xx/acmeish"), None),
                (ns("xx/beta"), named("out")),
                (ns("xx/delta"), None),
                (ns("xx/gamma"), None),
            ]
        );
        assert!(cover_of(Vec::new()).is_empty());
    }

    #[test]
    fn what_crosses_is_what_lies_under_the_prefixes_given() {
        let ns = |text: &str| Namespace::new(text.split('/'));
        let named = |name: &str| Some(name.as_bytes().to_vec());
        let across = [ns("pool/xx"), ns("pool/zz"), ns("news")];
        for (watched, crosses) in [
            (vec![(ns("pool/xx/1"), None)], vec![(ns("pool/xx/1"), None)]),
            (vec![(ns("pool/xx"), None)], vec![(ns("pool/xx"), None)]),
            (
                vec![(ns("pool"), named("call"))],
                vec![
                    (ns("pool/xx"), named("call")),
                    (ns("pool/zz"), named("call")),
                ],
            ),
            (vec![(ns("pool/yy"), None), (ns("xx/acme"), None)], vec![]),
            (vec![(ns("newspaper"), None)], vec![]),
            (
                vec![(ns("news/a"), None), (ns("news/b"), named("x"))],
                vec![(ns("news/a"), None), (ns("news/b"), named("x"))],
            ),
        ] {
            assert_eq!(crossing(&watched, &across), crosses, "{watched:?}");
            assert_eq!(crossing(&watched, &[]), Cover::new());
        }
        // Prefixes given one under the other ask for nothing twice.
        let nested = [ns("pool"), ns("pool/xx")];
        let watched = vec![(ns("pool"), None)];
        assert_eq!(crossing(&watched, &nested), watched);
    }

    /// What the cover of the watches here costs to work out, as on every
    /// watch that starts or ends: `WATCHES` servers, each with a
    /// prefix of its own, three in four under a wider one held too.
    /// `WATCHES=10000 cargo test --release -p moqt-relay --lib
    /// measure_the_cover -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_the_cover() {
        let watches: usize = std::env::var("WATCHES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000);
        let asked: Vec<(Namespace, Option<Vec<u8>>)> = (0..watches)
            .map(|number| {
                let group = number / 4;
                let prefix = if number % 4 == 0 {
                    format!("xx/g{group}")
                } else {
                    format!("xx/g{group}/d{number}")
                };
                (Namespace::new(prefix.split('/')), None)
            })
            .collect();
        let rounds = 200;
        let mut times = Vec::new();
        for _ in 0..rounds {
            let started = Instant::now();
            let cover = cover_of(asked.iter().map(|(prefix, name)| (prefix, name)).collect());
            times.push(started.elapsed());
            assert_eq!(cover.len(), watches.div_ceil(4));
        }
        times.sort();
        let us = |at: usize| times[at].as_secs_f64() * 1e6;
        println!(
            "RESULT watches={watches} cover_p50_us={:.1} cover_p99_us={:.1}",
            us(rounds / 2),
            us(rounds * 99 / 100)
        );
    }

    /// Measurement, not run by default: the scans a drain and a hop make on
    /// timers, at a core relay where every idle device is a waiting
    /// track. `TRACKS` tracks, each with one device subscribed and waiting,
    /// `IN_CALLS` of them live with voice; every subscriber shares one real session, as
    /// the scans look only at session numbers. Times one drain tick (the
    /// sessions in calls, then the pick of devices to send away, early in
    /// the drain and late), and one `carries` and `calls_over` of a session
    /// that carries nothing, the full scan.
    /// `TRACKS=1000000 cargo test --release -p moqt-relay --lib
    /// measure_drain_scans -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_drain_scans() {
        let number = |name: &str, default: usize| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let tracks = number("TRACKS", 100_000);
        let in_calls = number("IN_CALLS", tracks / 100);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async move {
            let (session, _device) = session_pair().await;
            let relay = Relay::with_locations(Limits::default(), "c1");
            let hub = &relay.hub;
            {
                let mut state = hub.state.borrow_mut();
                let mut devices = hub.devices.borrow_mut();
                for track in 0..tracks {
                    let device = track as u64 + 1_000;
                    let name = (
                        Namespace::new(["xx", "acme", "site", &format!("d{track}")]),
                        b"in".to_vec(),
                    );
                    let id = state.add_track(name.clone(), Status::Waiting);
                    let live = track < in_calls;
                    if live {
                        let mut entry = state.tracks.get_mut(&id).expect("added");
                        entry.uplink = Some((device + 1, 1));
                        entry.source = Some(device + 1);
                    } else {
                        state.waiting.insert(name);
                    }
                    let mut entry = state.tracks.get_mut(&id).expect("added");
                    entry.subscribers.push(Downstream {
                        session_id: device,
                        session: session.clone(),
                        live,
                        paused: false,
                        waits: !live,
                        datagram_wait: 500,
                        streams: Rc::new(Cell::new(0)),
                        evicted: Rc::new(Notify::new()),
                    });
                    drop(entry);
                    // A call: voice passes on its track.
                    if live {
                        state.tracks.voice_began(id);
                    }
                    devices.insert(device, session.clone());
                }
            }
            let time = |rounds: u32, mut work: Box<dyn FnMut() -> usize + '_>| {
                let mut kept = 0;
                let started = std::time::Instant::now();
                for _ in 0..rounds {
                    kept += work();
                }
                std::hint::black_box(kept);
                started.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
            };
            // The drain's pick, as `Relay::drain` makes it each tick: the
            // next devices from its queue, those in calls set aside.
            let order: Vec<u64> = hub.devices.borrow().keys().copied().collect();
            let pick = |from: usize, in_calls: &HashSet<u64>, credit: usize| {
                let mut queue: std::collections::VecDeque<u64> =
                    order[from..].iter().copied().take(credit * 2).collect();
                let mut picked = 0;
                while picked < credit {
                    let Some(id) = queue.pop_front() else {
                        break;
                    };
                    let session = hub.devices.borrow().get(&id).cloned();
                    if session.is_some() && !in_calls.contains(&id) {
                        picked += 1;
                    }
                }
                picked
            };
            for round in 0..3 {
                let calls_us = time(20, Box::new(|| hub.sessions_in_calls().len()));
                let found = hub.sessions_in_calls();
                let early_us = time(20, Box::new(|| pick(0, &found, 50)));
                let late_us = time(20, Box::new(|| pick(order.len() * 9 / 10, &found, 50)));
                let carries_us = time(20, Box::new(|| usize::from(hub.carries(1))));
                let calls_over_us = time(20, Box::new(|| usize::from(hub.calls_over(1))));
                println!(
                    "RESULT round={round} tracks={tracks} in_calls={in_calls} \
                     sessions_in_calls_us={calls_us:.0} pick_early_us={early_us:.0} \
                     pick_late_us={late_us:.0} drain_tick_late_us={:.0} \
                     carries_us={carries_us:.0} calls_over_us={calls_over_us:.0}",
                    calls_us + late_us
                );
            }
        });
    }
}
