//! Devices finding a local relay on their own network.
//!
//! A device asks with one small datagram to a multicast group of our own
//! that stays on its network (IPv4 with TTL 1, IPv6 link-local scope),
//! whenever its network comes up or changes. Every local relay there
//! answers by unicast with its QUIC port and its name, and announces
//! itself once when it starts, so a device connected elsewhere learns of
//! it. The device takes the relay's address from where the answer came
//! from, never from what it says.
//!
//! The answer is only a hint. The device connects over QUIC to the
//! relay's server name, `<name>.relay.<network>` ([`Found::server_name`]),
//! which the relay's certificate must name among its hosts, and checks
//! the certificate's role and name ([`is_relay`]), so a false answer costs
//! one failed connect and nothing more. The device then moves make before
//! break, and never while its media runs: that is the device's
//! software, as is keeping its usual path when nobody answers.
//!
//! Against misuse, a relay:
//!
//! - listens on the group address itself, so on Linux it gets only what
//!   was sent to the group, which no router passes on; a question sent to
//!   the relay's own address from anywhere is never seen;
//! - answers only a question of the full length, [`QUESTION_LEN`], and
//!   never with more bytes than the question had;
//! - answers each sender at most [`ANSWERS_PER_SECOND`] times a second.
//!
//! The group addresses and the port are configurable; the
//! defaults are recommendations from the ranges the standards keep for
//! use without registration, as no registered group or port fits our own
//! messages (mDNS and SSDP belong to other protocols):
//!
//! - [`GROUP_V4`], 239.255.73.83, in the IPv4 Local Scope (RFC 2365),
//!   sent with TTL 1;
//! - [`GROUP_V6`], `ff02::8073:7273`, link-local scope, with a group number
//!   from the range for dynamic groups (RFC 3307);
//! - [`PORT`], 17373, unassigned at IANA, and below the ports systems give
//!   out for outgoing sockets (Linux from 32768, others from 49152), so no
//!   outgoing socket of the host holds it by chance.
//!
//! On the wire, version 1: a magic `RSD1`, a kind (question, answer or
//! announcement), a nonce of 8 bytes that the answer repeats, and for an
//! answer or announcement the QUIC port (2 bytes), the name's length (1)
//! and the name. A question is padded with zeros to its full length.

use std::cell::Cell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// The recommended IPv4 group, in the IPv4 Local Scope (RFC 2365); sent
/// with TTL 1, so it stays on the network.
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 73, 83);
/// The recommended IPv6 group: link-local scope, a dynamic group number
/// (RFC 3307).
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x8073, 0x7273);
/// The recommended port questions and announcements go to: unassigned at
/// IANA, below every system's range for outgoing sockets.
pub const PORT: u16 = 17373;
/// A question's length. An answer is never longer.
pub const QUESTION_LEN: usize = 128;
/// The longest relay name answered.
pub const MAX_NAME: usize = 100;
/// The most answers one sender gets in a second.
pub const ANSWERS_PER_SECOND: u32 = 5;
/// The most senders answered in one second: beyond, new senders wait for
/// the next second, so a flood of forged senders costs bounded memory.
const SENDERS_PER_SECOND: usize = 4096;

const MAGIC: &[u8; 4] = b"RSD1";
const QUESTION: u8 = 1;
const ANSWER: u8 = 2;
const ANNOUNCEMENT: u8 = 3;
/// Magic, kind and nonce.
const HEAD: usize = 4 + 1 + 8;

/// One network to ask or answer on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// IPv4, on the interface with this address.
    V4(Ipv4Addr),
    /// IPv6, on the interface with this index.
    V6(u32),
}

/// Where discovery happens: the networks, the groups and the port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub networks: Vec<Network>,
    pub group_v4: Ipv4Addr,
    pub group_v6: Ipv6Addr,
    pub port: u16,
}

impl Discovery {
    /// Discovery on these networks with the recommended groups and port.
    pub fn on(networks: Vec<Network>) -> Discovery {
        Discovery {
            networks,
            group_v4: GROUP_V4,
            group_v6: GROUP_V6,
            port: PORT,
        }
    }

    fn group(&self, network: Network) -> SocketAddr {
        match network {
            Network::V4(_) => SocketAddrV4::new(self.group_v4, self.port).into(),
            Network::V6(index) => SocketAddrV6::new(self.group_v6, self.port, 0, index).into(),
        }
    }
}

/// A relay that answered or announced itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Where the answer came from, with the relay's QUIC port.
    pub address: SocketAddr,
    /// The relay's name, as it says.
    pub name: String,
    /// Announced by the relay as it started, not asked for.
    pub announced: bool,
}

impl Found {
    /// The name to connect to: its certificate must name it, as a host and
    /// as a relay of this name.
    pub fn server_name(&self) -> String {
        device_auth::server_name(device_auth::ServerRole::Relay, &self.name)
    }
}

/// Whether a device should move to a relay it found: never while its
/// media runs, and not to the relay it is at already. Once it has
/// connected and checked the relay ([`is_relay`]), it moves make before
/// break.
pub fn should_move(found: &Found, at: Option<&str>, media_running: bool) -> bool {
    !media_running && at != Some(found.name.as_str())
}

/// Whether the relay a device connected to showed a relay certificate of
/// the name it gave. TLS has checked the certificate against the
/// issuer and the server name already.
pub fn is_relay(connection: &quinn::Connection, name: &str) -> bool {
    matches!(
        device_auth::peer_identity(connection),
        Some(device_auth::Identity::Server {
            role: device_auth::ServerRole::Relay,
            name: shown,
        }) if shown == name
    )
}

/// A question with its nonce.
pub fn question(nonce: u64) -> [u8; QUESTION_LEN] {
    let mut out = [0u8; QUESTION_LEN];
    out[..4].copy_from_slice(MAGIC);
    out[4] = QUESTION;
    out[5..HEAD].copy_from_slice(&nonce.to_be_bytes());
    out
}

/// An answer or announcement; `None` for a name too long.
fn answer(kind: u8, nonce: u64, port: u16, name: &str) -> Option<Vec<u8>> {
    if name.len() > MAX_NAME {
        return None;
    }
    let mut out = Vec::with_capacity(HEAD + 3 + name.len());
    out.extend_from_slice(MAGIC);
    out.push(kind);
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    Some(out)
}

/// What one datagram says.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    Question {
        nonce: u64,
    },
    Answer {
        announced: bool,
        nonce: u64,
        port: u16,
        name: String,
    },
}

fn read(bytes: &[u8]) -> Option<Said> {
    if bytes.len() < HEAD || &bytes[..4] != MAGIC {
        return None;
    }
    let nonce = u64::from_be_bytes(bytes[5..HEAD].try_into().ok()?);
    match bytes[4] {
        QUESTION if bytes.len() >= QUESTION_LEN => Some(Said::Question { nonce }),
        kind @ (ANSWER | ANNOUNCEMENT) => {
            let rest = &bytes[HEAD..];
            let port = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
            let length = usize::from(*rest.get(2)?);
            let name = std::str::from_utf8(rest.get(3..3 + length)?).ok()?;
            Some(Said::Answer {
                announced: kind == ANNOUNCEMENT,
                nonce,
                port,
                name: name.to_string(),
            })
        }
        _ => None,
    }
}

fn socket(network: Network) -> io::Result<socket2::Socket> {
    let domain = match network {
        Network::V4(_) => socket2::Domain::IPV4,
        Network::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// A socket on the group itself: it gets only what was sent to the group
/// (on Linux), so nothing sent to this host's own address. Several may
/// listen on one host, each getting every datagram.
fn listening(discovery: &Discovery, network: Network) -> io::Result<UdpSocket> {
    let socket = socket(network)?;
    socket.set_reuse_address(true)?;
    socket.set_reuse_port(true)?;
    match network {
        Network::V4(interface) => {
            socket.join_multicast_v4(&discovery.group_v4, &interface)?;
        }
        Network::V6(index) => {
            socket.set_only_v6(true)?;
            socket.join_multicast_v6(&discovery.group_v6, index)?;
        }
    }
    socket.bind(&discovery.group(network).into())?;
    UdpSocket::from_std(socket.into())
}

/// A socket that sends to the group, on the network's interface and no
/// further, and sends and receives unicast.
fn sending(network: Network) -> io::Result<UdpSocket> {
    let socket = socket(network)?;
    match network {
        Network::V4(interface) => {
            socket.set_multicast_if_v4(&interface)?;
            socket.set_multicast_ttl_v4(1)?;
            socket.set_multicast_loop_v4(true)?;
            socket.bind(&SocketAddr::from((interface, 0)).into())?;
        }
        Network::V6(index) => {
            socket.set_only_v6(true)?;
            socket.set_multicast_if_v6(index)?;
            socket.set_multicast_hops_v6(1)?;
            socket.set_multicast_loop_v6(true)?;
            socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        }
    }
    UdpSocket::from_std(socket.into())
}

/// What a relay's answering has done.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub questions: Cell<u64>,
    pub answers: Cell<u64>,
    /// Questions not answered: too short, malformed, or over a sender's
    /// limit.
    pub refused: Cell<u64>,
}

fn add(counter: &Cell<u64>) {
    counter.set(counter.get() + 1);
}

/// How often each sender was answered this second.
struct Limiter {
    since: Instant,
    senders: HashMap<IpAddr, u32>,
}

impl Limiter {
    fn new(now: Instant) -> Limiter {
        Limiter {
            since: now,
            senders: HashMap::new(),
        }
    }

    /// Whether `sender` may be answered `now`.
    fn allows(&mut self, sender: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            self.since = now;
            self.senders.clear();
        }
        if self.senders.len() >= SENDERS_PER_SECOND && !self.senders.contains_key(&sender) {
            return false;
        }
        let count = self.senders.entry(sender).or_default();
        *count += 1;
        *count <= ANSWERS_PER_SECOND
    }
}

/// A relay's answering on one network: its sockets, open once it starts.
pub(crate) struct Answering {
    listen: UdpSocket,
    send: UdpSocket,
    group: SocketAddr,
    answer: Vec<u8>,
}

impl Answering {
    /// Opens the sockets, so a network that cannot be used is known at
    /// once. Fails for a name longer than [`MAX_NAME`] too.
    pub(crate) fn open(
        discovery: &Discovery,
        network: Network,
        name: &str,
        port: u16,
    ) -> io::Result<Answering> {
        let answer = answer(ANSWER, 0, port, name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "relay name too long"))?;
        Ok(Answering {
            listen: listening(discovery, network)?,
            send: sending(network)?,
            group: discovery.group(network),
            answer,
        })
    }

    /// Announces the relay once, then answers questions until the sockets
    /// fail.
    pub(crate) async fn run(mut self, counters: Rc<Counters>) {
        let mut announcement = self.answer.clone();
        announcement[4] = ANNOUNCEMENT;
        let _ = self.send.send_to(&announcement, self.group).await;
        let mut limiter = Limiter::new(Instant::now());
        let mut buffer = [0u8; 1500];
        loop {
            let Ok((length, from)) = self.listen.recv_from(&mut buffer).await else {
                return;
            };
            let Some(Said::Question { nonce }) = read(&buffer[..length]) else {
                // Answers and announcements of other relays, and noise.
                if buffer[..length].get(4) == Some(&QUESTION) {
                    add(&counters.questions);
                    add(&counters.refused);
                }
                continue;
            };
            add(&counters.questions);
            if !limiter.allows(from.ip(), Instant::now()) {
                add(&counters.refused);
                continue;
            }
            self.answer[5..HEAD].copy_from_slice(&nonce.to_be_bytes());
            debug_assert!(self.answer.len() <= length);
            if self.send.send_to(&self.answer, from).await.is_ok() {
                add(&counters.answers);
            }
        }
    }
}

/// A nonce for a question: not a secret, only to tell answers apart.
fn nonce() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    hasher.finish()
}

/// Asks on every network for local relays, as a device does when its
/// network comes up or changes. Returns the relays that answered within
/// `wait`, in the order their answers came, or as soon as `enough` have.
/// None answering means none is there, or the network drops multicast:
/// the device keeps its usual path.
pub async fn ask(discovery: &Discovery, wait: Duration, enough: usize) -> io::Result<Vec<Found>> {
    let nonce = nonce();
    let asked = question(nonce);
    let (sender, mut answers) = mpsc::unbounded_channel();
    let mut tasks = Vec::new();
    for &network in &discovery.networks {
        let socket = sending(network)?;
        socket.send_to(&asked, discovery.group(network)).await?;
        let sender = sender.clone();
        tasks.push(tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                if let Some(Said::Answer {
                    announced: false,
                    nonce: said,
                    port,
                    name,
                }) = read(&buffer[..length])
                {
                    if said == nonce {
                        let mut address = from;
                        address.set_port(port);
                        let found = Found {
                            address,
                            name,
                            announced: false,
                        };
                        if sender.send(found).is_err() {
                            return;
                        }
                    }
                }
            }
        }));
    }
    drop(sender);
    let mut found = Vec::new();
    let deadline = tokio::time::sleep(wait);
    tokio::pin!(deadline);
    while found.len() < enough {
        tokio::select! {
            answer = answers.recv() => match answer {
                Some(answer) if !found.contains(&answer) => found.push(answer),
                Some(_) => {}
                None => break,
            },
            _ = &mut deadline => break,
        }
    }
    for task in tasks {
        task.abort();
    }
    Ok(found)
}

/// Listens for relays announcing themselves as they start, on every
/// network, for as long as the receiver is kept. Must run inside a
/// `tokio::task::LocalSet` or a runtime.
pub fn announcements(discovery: &Discovery) -> io::Result<mpsc::UnboundedReceiver<Found>> {
    let (sender, announced) = mpsc::unbounded_channel();
    for &network in &discovery.networks {
        let socket = listening(discovery, network)?;
        let sender = sender.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                if let Some(Said::Answer {
                    announced: true,
                    port,
                    name,
                    ..
                }) = read(&buffer[..length])
                {
                    let mut address = from;
                    address.set_port(port);
                    let found = Found {
                        address,
                        name,
                        announced: true,
                    };
                    if sender.send(found).is_err() {
                        return;
                    }
                }
            }
        });
    }
    Ok(announced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_read_back() {
        let asked = question(0x0102_0304_0506_0708);
        assert_eq!(asked.len(), QUESTION_LEN);
        assert_eq!(
            read(&asked),
            Some(Said::Question {
                nonce: 0x0102_0304_0506_0708
            })
        );
        let answered = answer(ANSWER, 7, 4443, "l3").unwrap();
        assert_eq!(
            read(&answered),
            Some(Said::Answer {
                announced: false,
                nonce: 7,
                port: 4443,
                name: "l3".to_string()
            })
        );
        // Cut short anywhere, an answer is nothing.
        for cut in 0..answered.len() {
            assert_eq!(read(&answered[..cut]), None);
        }
    }

    #[test]
    fn an_answer_is_never_longer_than_a_question() {
        let longest = answer(ANSWER, u64::MAX, u16::MAX, &"x".repeat(MAX_NAME)).unwrap();
        assert!(longest.len() <= QUESTION_LEN, "{}", longest.len());
        assert!(answer(ANSWER, 0, 1, &"x".repeat(MAX_NAME + 1)).is_none());
    }

    /// Measurement, not run by default: what one question costs the
    /// relay before the sockets: reading it, its sender's limit, and the
    /// answer written. `QUESTIONS` questions (1,000,000 unless set) from
    /// as many senders, 3 rounds. `cargo test --release -p moqt-relay
    /// --lib discovery -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_a_question() {
        let questions: u32 = std::env::var("QUESTIONS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000_000);
        let asked = question(7);
        let mut answer = answer(ANSWER, 0, 4443, "l3").unwrap();
        for round in 0..3 {
            let mut limiter = Limiter::new(Instant::now());
            let started = Instant::now();
            let mut answered = 0u32;
            for number in 0..questions {
                let Some(Said::Question { nonce }) = read(std::hint::black_box(&asked)) else {
                    continue;
                };
                // A new second every SENDERS_PER_SECOND senders, so none
                // waits.
                let now =
                    started + Duration::from_secs(u64::from(number) / SENDERS_PER_SECOND as u64);
                if limiter.allows(Ipv4Addr::from(0x0a00_0000 + number).into(), now) {
                    answer[5..HEAD].copy_from_slice(&nonce.to_be_bytes());
                    std::hint::black_box(&answer);
                    answered += 1;
                }
            }
            let per = started.elapsed().as_secs_f64() * 1e9 / f64::from(questions);
            println!("RESULT round={round} questions={questions} answered={answered} ns_per_question={per:.0}");
        }
    }

    #[test]
    fn the_recommended_defaults_stay_in_the_ranges_for_unregistered_use() {
        // IPv4 Local Scope, 239.255.0.0/16 (RFC 2365).
        assert_eq!(GROUP_V4.octets()[..2], [239, 255]);
        // Link-local scope, and a dynamic group number (RFC 3307).
        let segments = GROUP_V6.segments();
        assert_eq!(segments[0], 0xff02);
        let group = (u32::from(segments[6]) << 16) | u32::from(segments[7]);
        assert!(group >= 0x8000_0000, "{group:#x}");
        // Below every system's range for outgoing sockets.
        assert!((1024..32768).contains(&PORT));
    }

    #[test]
    fn a_device_never_moves_while_its_media_runs() {
        let found = Found {
            address: ([127, 0, 0, 1], 4443).into(),
            name: "l3".to_string(),
            announced: false,
        };
        assert!(should_move(&found, Some("c1"), false));
        assert!(should_move(&found, None, false));
        assert!(!should_move(&found, Some("c1"), true));
        assert!(!should_move(&found, Some("l3"), false));
    }

    #[test]
    fn a_short_question_is_no_question() {
        let asked = question(1);
        for length in HEAD..QUESTION_LEN {
            assert_eq!(read(&asked[..length]), None, "{length}");
        }
    }

    #[test]
    fn each_sender_is_answered_a_few_times_a_second() {
        let start = Instant::now();
        let mut limiter = Limiter::new(start);
        let one: IpAddr = Ipv4Addr::new(10, 0, 0, 1).into();
        let other: IpAddr = Ipv4Addr::new(10, 0, 0, 2).into();
        let allowed = (0..20).filter(|_| limiter.allows(one, start)).count();
        assert_eq!(allowed, ANSWERS_PER_SECOND as usize);
        assert!(limiter.allows(other, start));
        let later = start + Duration::from_secs(1);
        assert!(limiter.allows(one, later));
        // Many senders at once: beyond the bound, new ones wait.
        for number in 0..SENDERS_PER_SECOND as u32 {
            limiter.allows(Ipv4Addr::from(0x0b00_0000 + number).into(), later);
        }
        assert!(!limiter.allows(Ipv4Addr::new(12, 0, 0, 1).into(), later));
    }
}
