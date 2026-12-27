//! Where every device is: location updates from relays, and the location
//! service that keeps them.
//!
//! - A device's name comes from its certificate, or, on a relay
//!   that does not check devices, from its SETUP ([`device_options`]); its
//!   connect count always comes from its SETUP. The count is the device's
//!   clock in milliseconds at connect, and at least its last count plus one, so a
//!   wiped flash loses nothing ([`next_connect_count`]). A count further
//!   ahead than the receiver's clock plus [`COUNT_AHEAD_MAX`] is refused,
//!   so nobody can claim a device for good with a huge count.
//! - A relay keeps a [`Feed`]: the devices connected to it now. It publishes
//!   their arrivals and departures as objects on one track of its own, the
//!   location-update track, and pushes it to each location server of its
//!   region: it connects out and sends PUBLISH ([`push_to`]), so a
//!   location server needs no list of relays.
//! - A location server keeps a [`Directory`] of every device, filled from
//!   the tracks relays push to it ([`LocationServer::serve`]). Every location
//!   server of a region has every device. One that starts is filled from
//!   another one of its region, if it is told of one
//!   ([`LocationServer::fill_from`]), and from then on by the relays alone.
//!   The devices of other regions it is told by a location server of each
//!   ([`LocationServer::follow_regions`]).
//!
//! Each subscriber gets the track as groups. A group is a snapshot of the
//! relay's devices and the changes since it began. A subscriber that falls
//! too far behind loses its group and gets a new one with a fresh snapshot,
//! so it never has to be told what it missed.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod addresses;
mod directory;
pub mod enroll;
pub mod envelope;
mod feed;
mod hash;
pub mod lookup;
mod records;
pub mod renewal;
mod server;
mod track;

pub use addresses::{Addresses, ADDRESSES_OPTION, MAX_ADDRESSES};
pub use directory::{Applied, Directory, DirectoryStats, Found};
pub use feed::{Feed, PORTION};
pub use hash::{NameHasher, NameMap};
pub use server::relays::NamedRelay;
pub use server::{Followed, Located, LocationServer, FILL_TIME};

use moqt::session::Role;
use moqt::{varint, KeyValue, Namespace, SetupOption};
use moqt_quic::{implementation_option, unreached, Session};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The first wait before a relay connects again to a location server.
const FIRST_WINDOW: Duration = Duration::from_secs(1);
/// The longest wait.
const LONGEST_WINDOW: Duration = Duration::from_secs(60);

/// The core relay that pushes its devices.
#[derive(Debug, Clone)]
pub struct CoreRelay {
    pub name: String,
    /// The core that pushes, if it runs a relay per core.
    pub core: Option<u8>,
    /// Where others reach it, as the location servers say with each of its
    /// devices. An internal one may leave its IP address out (`0.0.0.0` or
    /// `::`): the location server then takes the one it sees.
    pub addresses: Addresses,
}

/// Pushes a relay's location-update track to one location server for as
/// long as the relay runs: connects, pushes, and after any end connects
/// again after a random delay that doubles with each failure, up to a
/// minute (exponential backoff with full jitter). The location
/// server takes the relay's devices from the snapshot each time. Told
/// GOAWAY, as when the location server renews its certificate, it
/// moves make before break: it pushes over a new session first, and the
/// old one goes a moment later, so the server never loses the devices.
/// `told` is given the core relays of every region, this one among them, as
/// the server says them: at once, and whenever that changes.
/// Dropped, it ends the push and closes its session at once.
/// Says on stderr when it does not reach the server, and when it does
/// again. Must run inside a `tokio::task::LocalSet`.
pub async fn push_to(
    feed: Feed,
    relay: CoreRelay,
    endpoint: quinn::Endpoint,
    config: quinn::ClientConfig,
    address: SocketAddr,
    server_name: String,
    told: impl Fn(Vec<NamedRelay>) + Clone + 'static,
) {
    let server = format!("location server {server_name}");
    let connect = || async {
        let options = vec![
            implementation_option(),
            addresses::addresses_option(&relay.addresses),
        ];
        match self::connect(&endpoint, &config, address, &server_name, options).await {
            Ok(session) => {
                unreached::reached(&server, address);
                Some(session)
            }
            Err(why) => {
                unreached::say(&server, address, &why);
                None
            }
        }
    };
    let mut window = FIRST_WINDOW;
    let mut next = None;
    loop {
        let session = match next.take() {
            Some(session) => Some(session),
            None => connect().await,
        };
        if let Some(session) = session {
            window = FIRST_WINDOW;
            // Its own task, so the old push goes on while the next starts.
            let task = tokio::task::spawn_local({
                let (feed, relay, session) = (feed.clone(), relay.clone(), session.clone());
                let told = told.clone();
                async move {
                    tokio::select! {
                        ended = feed.push_as(&session, &relay.name, relay.core) => ended,
                        never = server::relays::follow(&session, told) => match never {},
                    }
                }
            });
            let mut pushing = Pushing { task, session };
            tokio::select! {
                ended = &mut pushing.task => {
                    moqt_quic::esay!("location server {address}: push ended: {ended:?}");
                }
                Ok(_) = pushing.session.goaway_received() => {
                    // A GOAWAY names no other server here: the same one.
                    next = connect().await;
                    tokio::task::spawn_local(async move {
                        tokio::time::sleep(MOVE_OVERLAP).await;
                        drop(pushing);
                    });
                    if next.is_some() {
                        continue;
                    }
                }
            }
        }
        tokio::time::sleep(jitter(window)).await;
        window = (window * 2).min(LONGEST_WINDOW);
    }
}

/// A push, in a task of its own. Dropped, as when the relay stops, it ends,
/// and the location server hears so at once, not by the relay's silence.
struct Pushing {
    task: tokio::task::JoinHandle<Result<(), moqt_quic::Error>>,
    session: Session,
}

impl Drop for Pushing {
    fn drop(&mut self) {
        self.task.abort();
        let no_error = moqt::session_error::NO_ERROR;
        self.session.close(no_error, "this push is over");
    }
}

/// Opens a session to a location server, or says why not.
async fn connect(
    endpoint: &quinn::Endpoint,
    config: &quinn::ClientConfig,
    address: SocketAddr,
    server_name: &str,
    options: Vec<SetupOption>,
) -> Result<Session, String> {
    let connection = endpoint
        .connect_with(config.clone(), address, server_name)
        .map_err(|error| format!("not reached: {error}"))?
        .await
        .map_err(|error| unreached::why(&error))?;
    Session::start(connection, Role::Client, options)
        .await
        .map_err(|error| format!("not reached: {error}"))
}

/// How long the old push session stays after the new one started: long
/// enough for the new snapshot to arrive.
const MOVE_OVERLAP: Duration = Duration::from_millis(500);

/// A random time between zero and `window`, evenly spread.
pub fn jitter(window: Duration) -> Duration {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| u64::from(time.subsec_nanos()) ^ time.as_secs())
        .unwrap_or(1);
    let mut x = seed | 1;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    window.mul_f64((x % 1_000_000) as f64 / 1_000_000.0)
}

/// How far ahead of the receiver's clock a connect count may be: room for
/// device clocks that run fast.
pub const COUNT_AHEAD_MAX: Duration = Duration::from_secs(600);

/// Milliseconds since 1970 by this machine's clock.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| u64::try_from(time.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The highest connect count accepted now: the clock plus `ahead`.
pub fn count_limit(ahead: Duration) -> u64 {
    now_ms().saturating_add(u64::try_from(ahead.as_millis()).unwrap_or(u64::MAX))
}

/// A device's next connect count: its clock in milliseconds, and
/// at least one more than its last count.
pub fn next_connect_count(last: u64) -> u64 {
    now_ms().max(last.saturating_add(1))
}

/// SETUP option with the device's identity, as bytes. Our own type, until
/// the device protocol defines it.
pub const DEVICE_OPTION: u64 = 0x3F01;
/// SETUP option with the device's connect count. Our own type.
pub const CONNECT_COUNT_OPTION: u64 = 0x3F02;
/// SETUP option of a relay linking up below another: its
/// name, as bytes. With it, the relay above enters "this relay is below
/// me" in its location feed. Our own type.
pub const RELAY_OPTION: u64 = 0x3F05;
/// SETUP option of a core relay linking to another core relay to reach a
/// device there: its name, as bytes. Our own type.
pub const PEER_OPTION: u64 = 0x3F07;
/// A device's SETUP option, our own: it moves make before break.
/// A new session of it with this option does not end its older one
/// at once: it takes over the tracks the older one publishes, and
/// the device closes the older one; the relay ends it once it carries no
/// call. Without it, a new session ends the older one at once, as after a
/// crash.
pub const MOVE_OPTION: u64 = 0x3F0A;
/// A relay server's SETUP option, our own: how many cores it runs a relay
/// on, all behind one port. One that needs every core, as the
/// issuer service watching renewals, connects to each by naming it in its
/// first connection ID (`moqt_quic::shared_port::to_core`). Absent: one.
pub const CORES_OPTION: u64 = 0x3F0C;

/// A server's SETUP option, our own: its clock in Unix
/// milliseconds, sent only while that clock is synchronised. A device sets
/// its clock from it; a relay sends it before it checks a device's connect
/// count, so a device it refuses has its time already.
pub const TIME_OPTION: u64 = 0x3F0E;

/// The time a server gave in its SETUP, if any.
pub fn time_of(options: &[SetupOption]) -> Option<u64> {
    options.iter().find_map(|option| match option {
        KeyValue::Int(TIME_OPTION, time) => Some(*time),
        _ => None,
    })
}

/// How many cores a relay server says it runs, from its SETUP.
pub fn cores_of(options: &[SetupOption]) -> Option<u64> {
    options.iter().find_map(|option| match option {
        KeyValue::Int(CORES_OPTION, cores) => Some(*cores),
        _ => None,
    })
}

/// How a relay's own line in the location table starts.
pub(crate) const RELAY_ENTRY: &[u8] = b"relay:";

/// The name under which a relay below another stands in the location
/// table, apart from device names.
pub fn relay_entry(relay: &[u8]) -> Vec<u8> {
    let mut entry = RELAY_ENTRY.to_vec();
    entry.extend_from_slice(relay);
    entry
}

/// The SETUP options a relay below sends when it links up: its name and
/// its connect count.
pub fn relay_options(relay: &[u8], connect_count: u64) -> Vec<SetupOption> {
    vec![
        KeyValue::Bytes(RELAY_OPTION, relay.to_vec()),
        KeyValue::Int(CONNECT_COUNT_OPTION, connect_count),
    ]
}

/// The name of a relay below, from its SETUP.
pub fn relay_name_of(options: &[SetupOption]) -> Option<Vec<u8>> {
    options.iter().find_map(|option| match option {
        KeyValue::Bytes(RELAY_OPTION, name) if !name.is_empty() => Some(name.clone()),
        _ => None,
    })
}

/// The name of a peer core relay, from its SETUP.
pub fn peer_name_of(options: &[SetupOption]) -> Option<Vec<u8>> {
    options.iter().find_map(|option| match option {
        KeyValue::Bytes(PEER_OPTION, name) if !name.is_empty() => Some(name.clone()),
        _ => None,
    })
}

/// The name of a relay's location-update track, under the relay's own
/// namespace.
pub const TRACK_NAME: &[u8] = b"locations";

/// The namespace of a relay's location-update track.
pub fn track_namespace(relay: &str) -> Namespace {
    track_namespace_of(relay, None)
}

/// The namespace of the location-update track that core `core` of a relay
/// server with a relay per core pushes: `relay/<name>/<core>`, the
/// core in decimal. Without a core, `relay/<name>`.
pub fn track_namespace_of(relay: &str, core: Option<u8>) -> Namespace {
    match core {
        Some(core) => Namespace::new(["relay", relay, &core.to_string()]),
        None => Namespace::new(["relay", relay]),
    }
}

/// The SETUP options a device sends to say who it is and how many times it
/// has connected.
pub fn device_options(device: &[u8], connect_count: u64) -> Vec<SetupOption> {
    vec![
        KeyValue::Bytes(DEVICE_OPTION, device.to_vec()),
        KeyValue::Int(CONNECT_COUNT_OPTION, connect_count),
    ]
}

/// The device's name from a peer's SETUP, if it sent one.
pub fn device_name_of(options: &[SetupOption]) -> Option<Vec<u8>> {
    options.iter().find_map(|option| match option {
        KeyValue::Bytes(DEVICE_OPTION, device) if !device.is_empty() => Some(device.clone()),
        _ => None,
    })
}

/// The device's connect count from a peer's SETUP, if it sent one.
pub fn connect_count_of(options: &[SetupOption]) -> Option<u64> {
    options.iter().find_map(|option| match option {
        KeyValue::Int(CONNECT_COUNT_OPTION, count) => Some(*count),
        _ => None,
    })
}

/// The device and its connect count from a peer's SETUP, if it sent both.
pub fn device_of(options: &[SetupOption]) -> Option<(Vec<u8>, u64)> {
    Some((device_name_of(options)?, connect_count_of(options)?))
}

/// The namespace a device owns: its name split at `/`, so `xx/acme/4711`
/// owns `(xx, acme, 4711)` and everything under it. `None` when the name
/// is not a valid namespace: an empty field, more than 32 fields, or over
/// 4,096 bytes (2.4.1).
pub fn device_namespace(device: &[u8]) -> Option<Namespace> {
    let namespace = Namespace(
        device
            .split(|&byte| byte == b'/')
            .map(<[u8]>::to_vec)
            .collect(),
    );
    let valid = (1..=32).contains(&namespace.fields().len())
        && namespace.fields().iter().all(|field| !field.is_empty())
        && namespace.byte_len() <= 4096;
    valid.then_some(namespace)
}

/// What one object of the location-update track carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Part of the snapshot that opens a group: devices here now.
    Snapshot = 0,
    /// The snapshot is complete: devices of this relay not in it are gone.
    SnapshotEnd = 1,
    /// Arrivals and departures since.
    Changes = 2,
}

/// One device arriving or leaving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub device: Vec<u8>,
    pub connect_count: u64,
    /// True for an arrival, false for a departure.
    pub here: bool,
    /// The relay the device is at, when that is a relay below the one
    /// reporting; none for the reporting relay's own devices.
    pub at: Option<Vec<u8>>,
}

/// The largest object payload written; a snapshot is split into parts.
pub const MAX_PAYLOAD: usize = 32 * 1024;

/// Bits of a change's first byte.
const HERE: u8 = 1;
const AT: u8 = 2;

/// Appends one change to an object payload: a byte saying arrival or
/// departure and whether a relay name follows, the connect count, the
/// device, and the relay the device is at when it is below the reporting
/// relay.
pub fn put_change(
    out: &mut Vec<u8>,
    device: &[u8],
    connect_count: u64,
    here: bool,
    at: Option<&[u8]>,
) {
    out.push(if here { HERE } else { 0 } | if at.is_some() { AT } else { 0 });
    varint::put(out, connect_count);
    varint::put(out, device.len() as u64);
    out.extend_from_slice(device);
    if let Some(at) = at {
        varint::put(out, at.len() as u64);
        out.extend_from_slice(at);
    }
}

/// A length and that many bytes, and what follows.
fn read_bytes(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, used) = varint::get(input)?;
    let length = usize::try_from(length).ok()?;
    let bytes = input[used..].get(..length)?;
    Some((bytes, &input[used + length..]))
}

/// Reads one change, and gives what follows it.
fn read_change(input: &[u8]) -> Result<(Change, &[u8]), &'static str> {
    let (&flags, rest) = input.split_first().ok_or("no change")?;
    if flags & !(HERE | AT) != 0 {
        return Err("unknown change flags");
    }
    let (connect_count, used) = varint::get(rest).ok_or("cut connect count")?;
    let (device, mut rest) = read_bytes(&rest[used..]).ok_or("cut device")?;
    let mut at = None;
    if flags & AT != 0 {
        let (relay, after) = read_bytes(rest).ok_or("cut relay name")?;
        at = Some(relay.to_vec());
        rest = after;
    }
    let change = Change {
        device: device.to_vec(),
        connect_count,
        here: flags & HERE != 0,
        at,
    };
    Ok((change, rest))
}

/// Reads an object payload: its kind and its changes, in order.
pub fn read_payload(payload: &[u8]) -> Result<(Kind, Vec<Change>), &'static str> {
    let (&kind, mut rest) = payload.split_first().ok_or("empty payload")?;
    let kind = match kind {
        0 => Kind::Snapshot,
        1 => Kind::SnapshotEnd,
        2 => Kind::Changes,
        _ => return Err("unknown payload kind"),
    };
    let mut changes = Vec::new();
    while !rest.is_empty() {
        let (change, after) = read_change(rest)?;
        changes.push(change);
        rest = after;
    }
    Ok((kind, changes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_reads_back_as_written() {
        let mut payload = vec![Kind::Changes as u8];
        put_change(&mut payload, b"xx/acme/4711", 7, true, None);
        put_change(&mut payload, b"xx/acme/4712", 300, false, Some(b"site-7"));
        let (kind, changes) = read_payload(&payload).unwrap();
        assert_eq!(kind, Kind::Changes);
        assert_eq!(
            changes,
            vec![
                Change {
                    device: b"xx/acme/4711".to_vec(),
                    connect_count: 7,
                    here: true,
                    at: None,
                },
                Change {
                    device: b"xx/acme/4712".to_vec(),
                    connect_count: 300,
                    here: false,
                    at: Some(b"site-7".to_vec()),
                },
            ]
        );
        assert!(read_payload(&payload[..payload.len() - 1]).is_err());
        assert!(read_payload(&[Kind::Changes as u8, 4, 0, 0]).is_err());
    }

    #[test]
    fn a_connect_count_follows_the_clock_and_always_rises() {
        let now = now_ms();
        let count = next_connect_count(0);
        assert!(count >= now && count < now + 60_000);
        // A count already ahead of the clock still rises by one.
        assert_eq!(next_connect_count(u64::MAX - 1), u64::MAX);
        assert_eq!(next_connect_count(now + 3_600_000), now + 3_600_001);
        assert!(count_limit(COUNT_AHEAD_MAX) >= now + 600_000);
    }

    #[test]
    fn a_device_owns_the_namespace_of_its_name() {
        assert_eq!(
            device_namespace(b"xx/acme/4711"),
            Some(Namespace::new(["xx", "acme", "4711"]))
        );
        assert_eq!(device_namespace(b"x"), Some(Namespace::new(["x"])));
        assert_eq!(device_namespace(b""), None);
        assert_eq!(device_namespace(b"xx//4711"), None);
        assert_eq!(device_namespace(b"xx/acme/"), None);
        assert_eq!(device_namespace(&[b'a', b'/'].repeat(32)), None);
    }

    #[test]
    fn our_setup_options_have_the_type_their_key_says() {
        // An even key carries a number, an odd one bytes: an option of the
        // wrong type breaks the session's SETUP.
        for number in [CONNECT_COUNT_OPTION, MOVE_OPTION, CORES_OPTION, TIME_OPTION] {
            assert_eq!(number % 2, 0, "{number:#x}");
        }
        for bytes in [DEVICE_OPTION, RELAY_OPTION, PEER_OPTION] {
            assert_eq!(bytes % 2, 1, "{bytes:#x}");
        }
    }

    #[test]
    fn a_device_is_read_from_its_setup() {
        let options = device_options(b"xx/acme/4711", 42);
        assert_eq!(device_of(&options), Some((b"xx/acme/4711".to_vec(), 42)));
        assert_eq!(device_of(&options[..1]), None);
    }
}
