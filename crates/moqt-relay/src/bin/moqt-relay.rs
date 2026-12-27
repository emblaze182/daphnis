//! The relay as a program, for the proof and the simulator.
//!
//! Usage: moqt-relay [-f FILE] [--listen ADDRESS] [--self-signed FILE]
//!                   [--cert FILE --key FILE] [--requests N]
//!                   [--requests-start N] [--streams N]
//!                   [--streams-start N]
//!                   [--device-requests N] [--device-streams N]
//!                   [--idle SECONDS] [--stats SECONDS] [--wait SECONDS]
//!                   [--max-sessions N --elsewhere URI]
//!                   [--handshakes N] [--handshakes-per-second N]
//!                   [--handshake-within SECONDS] [--probes N]
//!                   --network NAME
//!                   [--goaway-timeout SECONDS] [--name NAME]
//!                   [--device-issuer FILE] [--key-exchange NAME]
//!                   [--count-ahead SECONDS]
//!                   [--location-server ADDRESS[,ADDRESS]
//!                    --location-trust FILE [--location-server-name NAME]
//!                    [--internal ADDRESS ...] [--announce ADDRESS ...]]
//!                   [--rules FILE [--rules-reload SECONDS]]
//!                   [--relay-scopes FILE]
//!                   [--upstream ADDRESS[@LOCAL] ... --upstream-trust FILE
//!                    [--upstream-name NAME]
//!                    [--upstream directors[@LOCAL] [--ask-every SECONDS]
//!                     [--better-by MS]] [--hop-sample MS]
//!                    [--hop-after N] [--hop-hold-down SECONDS]
//!                    [--standby-on-demand SECONDS]
//!                    [--cut-off-after SECONDS] [--steady-for SECONDS]]
//!                   [--lookup ADDRESS[,ADDRESS] --lookup-trust FILE
//!                    [--lookup-name NAME]
//!                    [--peer-trust FILE] [--across-regions PREFIX ...]]
//!                   [--discovery IPV4-ADDRESS|%INDEX ...
//!                    [--discovery-port PORT] [--discovery-group GROUP ...]]
//!                   [--drain-to URI [--drain-pace N] [--drain-within SECONDS]]
//!                   [--cache PATTERN ... [--cache-bytes N]] [--fetch-streams N]
//!                   [--cores N] [--receive-buffer BYTES]
//!                   [--director NAME=ADDRESS ... | --directors NAME[:PORT]
//!                    [--directors-every SECONDS]] [--director-trust FILE
//!                    --region NAME --announce ADDRESS ...
//!                    [--state-every SECONDS] [--forget-director-after SECONDS]
//!                    [--times-every SECONDS] [--times-full-every SECONDS]
//!                    [--times-networks N] [--network-bits-v4 BITS]
//!                    [--network-bits-v6 BITS]]
//!
//! `-f FILE` takes options from a TOML file before the command line's
//! (`moqt_quic::options`): each key an option without its `--`.
//!
//! `--cores N` runs one relay per core, N of them, each on a
//! thread of its own pinned to one CPU, all on the one `--listen` address
//! and port (Linux only): the kernel delivers each connection to
//! the core named in its first connection ID, or to a random one. When
//! the process may use more CPUs than N, the first is left to the
//! kernel's network work. The cores share nothing on the media path: a
//! device reaches only the devices on its own core. Each core has its own
//! `--max-sessions` and drains at `--drain-pace`. The
//! default is 1, one relay on the main thread. With `--device-issuer`, the
//! cores share one register of verified devices: a device that connects
//! again on another core ends its older session there at once, or once
//! its call is over if it moves make before break, and an
//! older connect is refused. With `--location-server`, each core pushes
//! its own devices, under the relay's name and the core's number, and
//! lookups answer with the core. With `--lookup`, a core finds a device on
//! another core of this relay, or on a core of a peer, and links to that
//! core by naming it; this relay is one of its own peers. With `--renew`,
//! the relay renews through itself, on whatever core the request lands:
//! it tells those who connect how many cores it has, and the issuer
//! service watches every one. Not yet with more than one core:
//! `--upstream` and `--discovery`.
//!
//! `--idle SECONDS` is the idle time the relay offers each session, 6 min
//! by default. QUIC takes the shorter of both ends', so each client
//! sets its own: a device about three of its keep-alives, so one lost
//! keep-alive ends no session, and a NAT probe longer than the longest
//! delay it asks. A device that dies is dropped after its own idle time.
//!
//! On the same port the relay answers NAT probes (`moqt_quic::probe`,
//! ALPN `nat-probe/1`): a device on a second, silent connection asks for a
//! pong after a delay, up to 5 min, to learn how long its NAT keeps a
//! mapping. Where `--device-issuer` is given, a probe must show a
//! device's certificate. A probe is no session and no device: it is not
//! located and holds no tracks. `--probes N` (10,000) are held at once,
//! on each core with `--cores`; one more is refused.
//!
//! `--handshakes N` (1,024) is how many handshakes may be in progress at
//! once, on each core with `--cores`, from a connection's first packet to its
//! session set up; a connection beyond them is refused before any
//! handshake work, so in a storm the relay finishes what it takes and the
//! rest go back to their wait at once. `--handshake-within SECONDS` (10)
//! closes a handshake not done by then, so a device that gave up its try
//! holds no place. `--handshakes-per-second N` (0, no limit) takes at most
//! N new connections a second on each core, evenly, a tenth of a second's
//! worth at once at most; a connection beyond them is refused the same
//! way, so in a storm the calls a core carries keep their share of it.
//!
//! `--receive-buffer BYTES` is the UDP receive buffer asked for on the
//! relay's socket, on each core's with `--cores`: 8 MiB by default, so
//! that a burst of devices connecting or subscribing at once waits there
//! instead of being dropped. On Linux, above `net.core.rmem_max` it needs
//! `CAP_NET_ADMIN`; without it the kernel gives its limit, as macOS gives
//! `kern.ipc.maxsockbuf`. Where a system refuses the size, the relay takes
//! the largest it gives (`moqt_quic::size_receive_buffer`). The relay
//! warns. Zero keeps the kernel's default. The relay says at start what
//! it got.
//!
//! With `--director NAME=ADDRESS`, repeated for each director, or
//! `--directors NAME[:PORT]`, a DNS name whose A and AAAA records are the
//! directors (port 17443 if not given), looked up again every
//! `--directors-every` seconds (300) and any director of the network
//! taken at each of its addresses, every core
//! reports its state to every director (`director::state`): `--region`,
//! the `--announce` addresses askers are to use (IPv4 and IPv6), its
//! sessions, those in calls, its `--max-sessions`, its CPU and whether it
//! drains, every `--state-every` seconds (5). The director must show a
//! certificate from `--director-trust` naming `NAME.director.<network>`
//! (NAME may be given so, in full), and takes the relay's name from its
//! certificate, so the relay needs `--cert`, `--key` and
//! `--device-issuer`. A director whose certificate is refused is said on
//! stderr, once until it connects or the reason changes. Each director
//! tells the relay of the other directors it knows, and the relay reports
//! to them too, checking each by the name the list gives; it says in its
//! state which directors it holds a session with. A director that says it leaves is
//! dropped at once; one heard of that cannot be reached is tried again with
//! a growing wait and forgotten after `--forget-director-after` seconds
//! (86400) without a session. Every core also reports its connections'
//! round-trip times by network (`director::times`): networks of
//! `--network-bits-v4` (16) and `--network-bits-v6` (32) bits, the
//! connections and the least and median time of each, at most
//! `--times-networks` (4096), those with the most connections; the whole
//! list every `--times-full-every` seconds (300) and the networks that
//! changed every `--times-every` seconds (30).
//!
//! FETCH is forwarded to the track's publisher, here or above.
//! Tracks under a `--cache` pattern (as in the rules: `fw/**`), such as
//! firmware images, are kept here once fetched, up to `--cache-bytes` in
//! all (64 MiB by default), so many devices fetching one image cost one
//! fetch upstream. At most `--fetch-streams` FETCHes are served at once
//! (8 by default, which keeps calls through the relay unhurt); others wait
//! their turn.
//!
//! On SIGTERM, as Kubernetes sends before it stops a pod, the relay stops.
//! A relay that reports to directors, or one with `--drain-to`, first
//! drains. One that reports asks a director where to: the relays its
//! answer names, of the same level or higher, as a relay lives long and a
//! `--drain-to` given at its start may no longer be there; `--drain-to`
//! only when no director answers, and with neither it stops at once. New
//! devices and idle ones are sent there by GOAWAY, to each relay named in
//! turn, `--drain-pace` a second on each core (300 by default), every
//! idle device however long it takes, relays below hop to another link if
//! they have one, and devices in a call (voice datagrams passing on one
//! of their tracks, either way, within 3 s) go once it is over. Once every
//! idle device has been told and `--drain-within` seconds (25 by default)
//! are up, the devices still in calls are sent away too, at half the
//! pace, and move their calls make before break; the relay stops once
//! they have gone, at most `--goaway-timeout` (10 s) after the last was
//! told, with whatever else is left. A drain thus takes the longer of
//! `--drain-within` and a core's devices over `--drain-pace` (100,000
//! devices on 2 cores: about 170 s); set the pod's grace period above
//! that and the GOAWAY timeout. Without either, SIGTERM stops the
//! relay at once: every session is closed and devices reconnect by their
//! own rule. A second SIGTERM, or SIGINT, stops it at once too. The
//! program exits once its sessions are closed.
//!
//! `--self-signed FILE` makes a certificate for `localhost` at start and
//! writes it to FILE in DER form, for clients to trust. `--cert` and
//! `--key` take a certificate and a PKCS#8 key in DER form instead. A
//! renewed certificate is taken while the relay runs: when the
//! `--cert` file changes (looked at every `--rules-reload` seconds; write
//! the key first, then the certificate), new connections get the new one at once, either
//! way, and those opened with the old one are asked to reconnect at
//! random over the time it has left, those in a call once the call is
//! over, no later than `--expiry-margin` seconds (600) before it ends,
//! and closed when it ends. A session whose peer's certificate ends is
//! asked the same way within `--wind-down` seconds (one day) before.
//! A call is never cut by a certificate's end: a session in a call
//! is closed once its call is over, at most `--longest-call` seconds
//! (14,400, 4 hours) after. A device that sends our SETUP option 0x3F0A
//! moves to a new session here make before break: its older session is
//! kept, what it publishes again moves over, and the older one is ended
//! once it carries no call.
//! `--enroll-code FILE` enrolls a new relay: with no `--cert`
//! file yet, it makes its own key, sends the code in FILE (from the
//! provisioner, single use, valid for minutes) to the issuer's door at
//! `--enroll-at ADDRESS`, whose certificate names `--enroll-name`, and
//! writes the certificate its inventory entry says to `--cert` and `--key`.
//! It needs `--device-issuer` and `--name`; it is a core relay without
//! `--upstream`, else a relay. With the `--cert` file there, the code is
//! not used.
//! `--renew SECONDS` makes the relay renew its own certificate over MoQT
//! once a third of its life has passed, retrying within SECONDS
//! when a try fails: on `.relay/<role>/<name>`, through the relay above its
//! active link goes to at the time, or
//! through itself if it is a core relay, where the issuer service watches
//! `.relay`; the new certificate is written to the `--cert` and `--key`
//! files and taken at once. It needs `--device-issuer`.
//! `--requests` is the most requests one session may hold open, which
//! limits its subscriptions; each session starts far lower and is raised
//! as it uses them. `--streams` is the most subgroup streams one session
//! may have open at once, and `--streams-start` where it starts; it is
//! raised the same way. A device's limits are raised no further than
//! `--device-requests` and `--device-streams` (64 each by default): a
//! device needs a waiting subscription and a few requests per call, and
//! each open request costs the relay about 10 KB. `--wait` is the longest a SUBSCRIBE is held for a
//! publisher; without it there is no limit. `--max-sessions` is the soft
//! limit: a new device beyond it gets a GOAWAY naming
//! `--elsewhere`, and is closed if it is still here after
//! `--goaway-timeout` (10 s by default). Sessions already here stay; peer
//! core relays, relays below and servers with a certificate are always
//! taken.
//! `--name` makes the relay keep its devices' arrivals and departures on
//! its location-update track. `--location-server` gives the
//! location servers it pushes the track to, connecting out to
//! each and again after any break; `--location-trust` is their
//! certificate (or their issuer's) in DER form, and `--location-server-name`
//! the name in it (`localhost` by default). One it cannot reach is named
//! on stderr with the reason, and again once it is reached.
//!
//! `--rules` is the file of rules on the name tree that decides
//! what verified devices may publish and subscribe beyond their own name.
//! It is read at start, where a broken file stops the relay, and read
//! again whenever it changes, checked every `--rules-reload` seconds (10
//! by default); running requests no longer allowed are ended. A broken
//! file read later is reported and the previous rules kept. Without it,
//! a device has only its own name. It needs `--device-issuer`.
//!
//! What a relay below may serve comes from its certificate:
//! names on the tree (`<network>-serves:PATTERN` among its alternative
//! names), names it may only subscribe to and fetch
//! (`<network>-hears:PATTERN`) and relays below it
//! (`<network>-relays:PATTERN`); without them it may serve nothing.
//! `--relay-scopes` is a file that narrows it, one line per pattern,
//! `NAME serves PATTERN`, `NAME hears PATTERN` or `NAME relays PATTERN`:
//! a relay it names may serve and hear only what both allow. It is read again when
//! it changes, like `--rules`; a relay whose limits it narrows is closed,
//! and links up again. It needs `--device-issuer`.
//!
//! `--upstream` links this relay below another: subscriptions no
//! local session can serve go up, publications and announcements are
//! repeated up. `--upstream-trust` is the upper relay's certificate (or its
//! issuer's) in DER form, `--upstream-name` the name in it (`localhost` by
//! default). Given more than once, each is one link: the
//! relay above, and with `@LOCAL` the local address the link is sent
//! from, as for a second provider; another relay above makes the relay
//! dual-homed. The first link up carries everything, the others stand by
//! and are kept alive every second. The relay hops to a standby, make
//! before break, when the active link has degraded for `--hop-after`
//! samples in a row (3), one every `--hop-sample` ms (250), and the
//! standby looks better; a link left is not taken again for
//! `--hop-hold-down` seconds (30). A link that breaks is replaced by a
//! standby at once. `--standby-on-demand` makes it a mobile relay, where
//! a second line costs: no standby while idle; one is opened the moment a
//! call runs over the active link or it starts to degrade, and closed once
//! neither has been so for this many seconds. A mobile relay's link
//! opened while no standby is wanted, which carries alone, keeps alive
//! every 25 s (idle time 75 s), so an idle relay finds a dark path
//! up only at its next keep-alive; a standby opened for a call or a
//! degrading link keeps alive every second. A link that is down is
//! connected again after a random delay that doubles up to 2 s.
//!
//! `--upstream directors` takes the links upward from the directors
//! (`--director`, `--directors`, `--director-trust`, as above): the relay
//! asks one at start, every `--ask-every` seconds (300), and at once when
//! its path up is lost with no other route, trying the directors in turn:
//! the one that answered last first, then those given, those the last
//! answer named and those the DNS name finds. It races the relays the
//! answer names; the first up carries everything, the next stands by. A
//! relay whose round-trip time is shorter by more than `--better-by` ms
//! (20) than the active link's is moved to, make before break, and one
//! shorter than the standby's stands by in its place; relays nearer to
//! each other are not swapped. A link the answers no longer name is let go
//! once it is down. It reports nothing to the directors, so it takes no
//! `--region` or `--announce`; it needs `--device-issuer`, `--cert` and
//! `--key`, as a director answers only a relay with a certificate, and
//! `--upstream-trust`, the relays' issuer. `@LOCAL` is the local address
//! its links and asks are sent from, whose kind picks the relays'
//! addresses. The fixed `--upstream ADDRESS` links given beside it are held
//! only while no director has answered and no link is up, and let go once
//! a relay a director named carries everything. With `--renew`, the
//! certificate is renewed through the relay the active link goes to at
//! each try, whichever a director named.
//!
//! A relay with links up tells the relays and devices below it when it is
//! cut off from the core, to those that asked in their SETUP: when
//! its path up has been broken for `--cut-off-after` seconds (5), counted
//! from the break, and none of its other links leads to a relay that
//! reaches the core. A relay told so by the relay above looks for another
//! route the same way, and tells its own only if it finds none. It says it
//! is connected again once its path has been good for `--steady-for`
//! seconds (10), and changes what it says at most once in that time.
//!
//! `--lookup` makes this a core relay that finds devices elsewhere:
//! a waiting subscription nobody here serves is looked up at the
//! location servers' lookup addresses (tried in order), and a device found
//! at another core relay is subscribed to there, over a link to that relay
//! at the addresses the location servers give with its name. What sessions
//! here watch under a prefix is asked of every core relay the location
//! servers name as of this region; what of it lies under a prefix given by
//! `--across-regions` (`pool`, repeated for more) also of those of the other
//! regions. It needs `--name`. `--lookup-trust` and
//! `--peer-trust` are the certificates (or issuers) of the location servers
//! and of the peers, in DER form; `--peer-trust` defaults to
//! `--lookup-trust`. `--lookup-name` is the name in the location servers'
//! certificates (`localhost` by default).
//!
//! A core relay tells its location servers where others reach it, and they
//! say so with each of its devices: from within its region at
//! `--internal ADDRESS` (repeated, IPv4 and IPv6), by default where it
//! listens, at the IP address the location server sees if it listens on all;
//! from other regions at its `--announce` addresses.
//!
//! `--discovery` makes the relay answer devices on a local network that
//! ask for local relays, and announce itself once there: on IPv4,
//! the interface with this address; on IPv6, `%INDEX`, the interface with
//! this index. Given once per network. It answers with its name and its
//! QUIC port; devices check its certificate by its server name,
//! `NAME.relay.<network>`, which `--cert` must name among its hosts.
//! `--discovery-port` is the port questions go to, and
//! `--discovery-group` an IPv4 or IPv6 group to listen on instead of the
//! recommended one of its family: 17373, 239.255.73.83 and
//! `ff02::8073:7273`, from the ranges kept for use without registration.
//! Devices must be set to the same. It needs `--name`.
//!
//! `--device-issuer` makes the relay check certificates: a
//! device shows one from this issuer (DER form) in the handshake, and its
//! name is the certificate's common name; a server shows one whose name
//! carries its role, such as `l3.relay.relay-net`. A relay below must
//! show a relay certificate of the name it gives, a peer a core relay's;
//! telesto and directors may connect; a session without a certificate
//! is closed. The relay's own `--cert` must then name it in its role,
//! `NAME.core-relay.<network>`, or `NAME.relay.<network>` with
//! `--upstream`, and it shows that certificate wherever it connects out.
//! It needs `--name`. Every server is then reached by its own name, which
//! its certificate names as a host and as its role and name:
//! `--upstream-name` the relay above's, such as `c1.core-relay.relay-net`;
//! `--location-server-name` and `--lookup-name` the location servers', such
//! as `ls1.location-server.relay-net`; peers by `NAME.core-relay.<network>`
//! with the name the location servers give. A relay that connects to a server
//! whose certificate names another role or name closes the connection.
//! Reconnects are resumed with TLS tickets. `--count-ahead` is how far ahead
//! of the relay's clock a device's connect count may be, 600 s by default.
//!
//! `--key-exchange` is what the relay takes in the handshake:
//! `hybrid-or-p256` (the default) takes the post-quantum hybrid of
//! ML-KEM-768 and P-256, and P-256 alone, which devices offer until they
//! move; `hybrid` takes only the hybrid, once no device uses P-256, which
//! the statistics' `handshakes_p256` shows; `p256` takes only P-256.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use moqt_location::renewal::read_files;
use moqt_location::{Addresses, MAX_ADDRESSES};
use moqt_quic::{relay_server_config_from, say, transport};
use moqt_relay::rules::{RelayScopes, Rules};
use moqt_relay::{Drain, Limits, Locator, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// A director's full name from `--director NAME=ADDRESS`: a director's
/// full name as it is (`d1.director.relay-net`), a short name completed
/// (`d1`). A name of the network that names no director is refused.
fn director_name(given: &str) -> Result<String, String> {
    use device_auth::{Identity, ServerRole};
    match device_auth::identity_of_name(given) {
        Some(Identity::Device(_)) => Ok(device_auth::server_name(ServerRole::Director, given)),
        Some(Identity::Server {
            role: ServerRole::Director,
            ..
        }) => Ok(given.to_string()),
        _ => Err(format!(
            "--director {given}: not a director's name (NAME or NAME.director.{})",
            device_auth::network()
        )),
    }
}

/// Where the panic hook tells which core panicked, set when the other
/// cores can drain.
static CORE_PANICS: std::sync::OnceLock<tokio::sync::mpsc::UnboundedSender<usize>> =
    std::sync::OnceLock::new();

/// The core that panicked first; `NO_CORE` while none did.
static PANICKED: AtomicUsize = AtomicUsize::new(NO_CORE);
const NO_CORE: usize = usize::MAX;

/// How long the program waits for a core that panicked to stop.
const PANICKED_STOP: Duration = Duration::from_secs(3);

/// Whether the program goes on after a panic on the thread named `thread`:
/// only after the first panic on a core, and only when the other
/// cores can drain. Called by the panic hook.
fn survives(thread: Option<&str>) -> bool {
    let core = thread
        .and_then(|name| name.strip_prefix("core-"))
        .and_then(|core| core.parse::<usize>().ok());
    let (Some(core), Some(told)) = (core, CORE_PANICS.get()) else {
        return false;
    };
    PANICKED
        .compare_exchange(NO_CORE, core, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
        && told.send(core).is_ok()
}

/// A mobile relay's link that carries alone keeps alive this seldom: a
/// mobile line pays for every packet.
const MOBILE_KEEP_ALIVE: Duration = Duration::from_secs(25);
/// ...and stays up through two lost keep-alives.
const MOBILE_IDLE: Duration = Duration::from_secs(75);
/// The idle time offered each session (`--idle`): long, so each client
/// sets its own, and above a NAT probe's longest delay.
const DEVICE_IDLE: Duration = Duration::from_secs(360);

fn main() -> Result<(), Failure> {
    moqt_quic::panics::install(survives);
    moqt_relay::join_free_blocks_at_once();
    let mut network_given = false;
    let mut listen = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, device_auth::PORT));
    let mut self_signed = None;
    let mut certificate_file = None;
    let mut key_file = None;
    let mut limits = Limits::default();
    let mut idle = DEVICE_IDLE.as_secs();
    let mut key_exchange = moqt_quic::KeyExchange::HybridOrP256;
    let mut stats = 0u64;
    let mut name: Option<String> = None;
    let mut device_issuer = None;
    let mut location_servers: Vec<SocketAddr> = Vec::new();
    let mut location_trust = None;
    let mut location_server_name = "localhost".to_string();
    let mut rules_file: Option<std::path::PathBuf> = None;
    let mut rules_reload = 10u64;
    let mut scopes_file: Option<std::path::PathBuf> = None;
    let mut upstreams: Vec<(SocketAddr, Option<std::net::IpAddr>)> = Vec::new();
    // `--upstream directors`, with its local address if given.
    let mut directed: Option<Option<std::net::IpAddr>> = None;
    let mut ask_every = 300u64;
    let mut better_by = 20u64;
    let mut hop_rules = moqt_relay::links::HopRules::default();
    let mut upstream_trust = None;
    let mut upstream_name = "localhost".to_string();
    let mut lookup_servers: Vec<SocketAddr> = Vec::new();
    let mut lookup_trust = None;
    let mut lookup_name = "localhost".to_string();
    let mut peer_trust = None;
    let mut across: Vec<moqt::Namespace> = Vec::new();
    let mut discovery = moqt_relay::discovery::Discovery::on(Vec::new());
    let mut drain_to: Option<Vec<u8>> = None;
    let mut drain_pace = moqt_relay::DRAIN_PER_SECOND;
    let mut drain_within = Duration::from_secs(25);
    let mut cache: Vec<moqt_relay::rules::Pattern> = Vec::new();
    let mut renew: Option<Duration> = None;
    let mut enroll_code: Option<String> = None;
    let mut enroll_at: Option<SocketAddr> = None;
    let mut enroll_name: Option<String> = None;
    let mut cores = 1usize;
    let mut receive_buffer = moqt_quic::RECEIVE_BUFFER;
    let mut reset_key: Option<std::path::PathBuf> = None;
    let mut directors: Vec<(String, SocketAddr)> = Vec::new();
    let mut director_trust: Option<String> = None;
    let mut region: Option<String> = None;
    let mut announce: Vec<SocketAddr> = Vec::new();
    let mut internal: Vec<SocketAddr> = Vec::new();
    let mut state_every = 5u64;
    let mut directors_name: Option<String> = None;
    let mut directors_every = 300u64;
    let mut forget_director_after = 86_400u64;
    let mut times_reporting = moqt_relay::TimesReporting::default();
    let arguments = moqt_quic::options::arguments(std::env::args().skip(1))?;
    moqt_quic::options::take_each(arguments, |option, value| -> Result<(), Failure> {
        match option {
            "--listen" => listen = value.parse()?,
            "--self-signed" => self_signed = Some(value.clone()),
            "--cert" => certificate_file = Some(value.clone()),
            "--key" => key_file = Some(value.clone()),
            "--requests" => limits.requests_max = value.parse()?,
            "--requests-start" => limits.requests_start = value.parse()?,
            "--streams" => limits.streams_max = value.parse()?,
            "--streams-start" => limits.streams_start = value.parse()?,
            "--device-requests" => limits.device_requests_max = value.parse()?,
            "--device-streams" => limits.device_streams_max = value.parse()?,
            "--idle" => idle = value.parse()?,
            "--stats" => stats = value.parse()?,
            "--wait" => limits.wait_max = Duration::from_secs(value.parse()?),
            "--max-sessions" => limits.sessions_max = value.parse()?,
            "--handshakes" => limits.handshakes_max = value.parse()?,
            "--handshakes-per-second" => limits.handshakes_per_second = value.parse()?,
            "--key-exchange" => key_exchange = value.parse()?,
            "--probes" => limits.probes_max = value.parse()?,
            "--handshake-within" => {
                limits.handshake_within = Duration::from_secs(value.parse::<u64>()?.max(1))
            }
            "--elsewhere" => limits.elsewhere = value.clone().into_bytes(),
            "--goaway-timeout" => limits.goaway_timeout = Duration::from_secs(value.parse()?),
            "--name" => name = Some(value.clone()),
            "--network" => {
                device_auth::set_network(value)?;
                network_given = true;
            }
            "--device-issuer" => device_issuer = Some(value.clone()),
            "--location-server" => {
                for address in value.split(',') {
                    location_servers.push(address.parse()?);
                }
            }
            "--location-trust" => location_trust = Some(value.clone()),
            "--rules" => rules_file = Some(value.into()),
            "--relay-scopes" => scopes_file = Some(value.into()),
            "--upstream" => {
                let (address, local) = match value.split_once('@') {
                    Some((address, local)) => (address, Some(local.parse()?)),
                    None => (value.as_str(), None),
                };
                if address == "directors" {
                    if directed.replace(local).is_some() {
                        return Err("--upstream directors is given once".into());
                    }
                } else {
                    upstreams.push((address.parse()?, local));
                }
            }
            "--ask-every" => ask_every = value.parse()?,
            "--better-by" => better_by = value.parse()?,
            "--hop-sample" => hop_rules.sample = Duration::from_millis(value.parse()?),
            "--hop-after" => hop_rules.degraded_for = value.parse()?,
            "--hop-hold-down" => hop_rules.hold_down = Duration::from_secs(value.parse()?),
            "--standby-on-demand" => {
                hop_rules.on_demand = Some(Duration::from_secs(value.parse()?));
            }
            "--cut-off-after" => {
                hop_rules.cut_off_after = Duration::try_from_secs_f64(value.parse()?)?;
            }
            "--steady-for" => hop_rules.steady_for = Duration::try_from_secs_f64(value.parse()?)?,
            "--upstream-trust" => upstream_trust = Some(value.clone()),
            "--upstream-name" => upstream_name = value.clone(),
            "--lookup" => {
                for address in value.split(',') {
                    lookup_servers.push(address.parse()?);
                }
            }
            "--lookup-trust" => lookup_trust = Some(value.clone()),
            "--lookup-name" => lookup_name = value.clone(),
            "--peer-trust" => peer_trust = Some(value.clone()),
            "--across-regions" => {
                if value.split('/').any(str::is_empty) {
                    return Err(format!("--across-regions {value}: empty level").into());
                }
                across.push(moqt::Namespace::new(value.split('/')));
            }
            "--rules-reload" => rules_reload = value.parse()?,
            "--location-server-name" => location_server_name = value.clone(),
            "--discovery" => discovery.networks.push(match value.strip_prefix('%') {
                Some(index) => moqt_relay::discovery::Network::V6(index.parse()?),
                None => moqt_relay::discovery::Network::V4(value.parse()?),
            }),
            "--discovery-port" => discovery.port = value.parse()?,
            "--discovery-group" => match value.parse::<std::net::IpAddr>()? {
                std::net::IpAddr::V4(group) if group.is_multicast() => discovery.group_v4 = group,
                std::net::IpAddr::V6(group) if group.is_multicast() => discovery.group_v6 = group,
                _ => return Err("--discovery-group takes a multicast address".into()),
            },
            "--count-ahead" => limits.count_ahead_max = Duration::from_secs(value.parse()?),
            "--cache" => cache.push(
                moqt_relay::rules::Pattern::of(value)
                    .map_err(|error| format!("--cache {value}: {error}"))?,
            ),
            "--cache-bytes" => limits.cache_bytes = value.parse()?,
            "--fetch-streams" => limits.fetch_streams = value.parse()?,
            "--expiry-margin" => limits.expiry_margin = Duration::from_secs(value.parse()?),
            "--wind-down" => limits.wind_down = Duration::from_secs(value.parse()?),
            "--longest-call" => limits.longest_call = Duration::from_secs(value.parse()?),
            "--renew" => renew = Some(Duration::from_secs(value.parse()?)),
            "--enroll-code" => enroll_code = Some(value.clone()),
            "--enroll-at" => enroll_at = Some(value.parse()?),
            "--enroll-name" => enroll_name = Some(value.clone()),
            "--drain-to" => drain_to = Some(value.clone().into_bytes()),
            "--drain-pace" => drain_pace = value.parse()?,
            "--drain-within" => drain_within = Duration::from_secs(value.parse()?),
            "--cores" => cores = value.parse()?,
            "--receive-buffer" => receive_buffer = value.parse()?,
            "--reset-key" => reset_key = Some(value.into()),
            "--director" => {
                let (director, address) = value
                    .split_once('=')
                    .ok_or("--director takes NAME=ADDRESS")?;
                directors.push((director.to_string(), address.parse()?));
            }
            "--director-trust" => director_trust = Some(value.clone()),
            "--region" => region = Some(value.clone()),
            "--announce" => announce.push(value.parse()?),
            "--internal" => internal.push(value.parse()?),
            "--state-every" => state_every = value.parse()?,
            "--directors" => directors_name = Some(value.clone()),
            "--directors-every" => directors_every = value.parse()?,
            "--forget-director-after" => forget_director_after = value.parse()?,
            "--times-every" => {
                times_reporting.every = Duration::from_secs(value.parse::<u64>()?.max(1))
            }
            "--times-full-every" => {
                times_reporting.full_every = Duration::from_secs(value.parse::<u64>()?.max(1))
            }
            "--times-networks" => times_reporting.grouping.limit = value.parse()?,
            "--network-bits-v4" => {
                times_reporting.grouping.bits_v4 = match value.parse()? {
                    bits @ 0..=32 => bits,
                    _ => return Err("--network-bits-v4 takes 0 to 32".into()),
                }
            }
            "--network-bits-v6" => {
                times_reporting.grouping.bits_v6 = match value.parse()? {
                    bits @ 0..=128 => bits,
                    _ => return Err("--network-bits-v6 takes 0 to 128".into()),
                }
            }
            other => return Err(format!("unknown option {other}").into()),
        }
        Ok(())
    })?;
    if !network_given {
        return Err(device_auth::NETWORK_NEEDED.into());
    }
    // The directors' full names, now that the network is known.
    let directors: Vec<(String, SocketAddr)> = directors
        .into_iter()
        .map(|(director, address)| Ok((director_name(&director)?, address)))
        .collect::<Result<_, String>>()?;
    // A relay below that takes its links from the directors asks them and
    // reports nothing: the directors send askers only to the relays that
    // report.
    if directed.is_some() {
        if directors.is_empty() && directors_name.is_none() {
            return Err(
                "--upstream directors needs --director NAME=ADDRESS or --directors NAME".into(),
            );
        }
        if region.is_some() || !announce.is_empty() {
            return Err(
                "--upstream directors takes its links from the directors and \
                        reports nothing to them: no --region or --announce"
                    .into(),
            );
        }
    }
    // Linked below another relay, by a link given or one a director names.
    let below = !upstreams.is_empty() || directed.is_some();
    let reporting = if directors.is_empty() && directors_name.is_none() || directed.is_some() {
        None
    } else {
        let region = region
            .clone()
            .ok_or("--director needs --region NAME: the director sends askers by region")?;
        if announce.is_empty() {
            return Err("--director needs --announce ADDRESS: where askers are to connect".into());
        }
        if name.is_none() || device_issuer.is_none() || certificate_file.is_none() {
            return Err(
                "--director needs --name, --cert, --key and --device-issuer: \
                        the director takes only relays with a certificate"
                    .into(),
            );
        }
        Some(moqt_relay::Reporting {
            region,
            addresses: announce.clone(),
            every: Duration::from_secs(state_every.max(1)),
            forget_after: Duration::from_secs(forget_director_after),
            times: times_reporting,
        })
    };
    if cores == 0 || cores > 255 {
        return Err("--cores takes 1 to 255".into());
    }
    if internal.len().max(announce.len()) > MAX_ADDRESSES {
        return Err(
            format!("--internal and --announce take {MAX_ADDRESSES} addresses each").into(),
        );
    }
    // Where the location servers say others reach this relay: from within
    // the region, unless given, where it listens, once it does.
    let mut reached_at = Addresses {
        internal,
        public: announce.clone(),
    };
    if cores > 1 {
        // What needs more than one core's own state comes with later
        // steps.
        for (option, given) in [
            ("--upstream", below),
            ("--discovery", !discovery.networks.is_empty()),
            ("--renew", renew.is_some() && below),
        ] {
            if given {
                return Err(format!("{option}: not yet with --cores above 1").into());
            }
        }
    }

    if limits.sessions_max < u64::MAX && limits.elsewhere.is_empty() {
        return Err("--max-sessions needs --elsewhere, the address to send sessions to".into());
    }

    if device_issuer.is_some() && name.is_none() {
        return Err("--device-issuer needs --name".into());
    }
    if !across.is_empty() && lookup_servers.is_empty() {
        return Err("--across-regions needs --lookup".into());
    }
    if !discovery.networks.is_empty() && name.is_none() {
        return Err("--discovery needs --name".into());
    }
    // Where certificates are checked, every server is reached by its own
    // name, never by a shared one such as `localhost`.
    if device_issuer.is_some() {
        use device_auth::ServerRole;
        let named = |option: &str, given: &str, roles: &[ServerRole]| -> Result<(), Failure> {
            match device_auth::identity_of_name(given) {
                Some(device_auth::Identity::Server { role, name })
                    if roles.contains(&role) && device_auth::server_name(role, &name) == given =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "with --device-issuer, {option} must be a server's name, such as {}",
                    device_auth::server_name(roles[0], "NAME")
                )
                .into()),
            }
        };
        if !upstreams.is_empty() {
            named(
                "--upstream-name",
                &upstream_name,
                &[ServerRole::CoreRelay, ServerRole::Relay],
            )?;
        }
        if !location_servers.is_empty() {
            named(
                "--location-server-name",
                &location_server_name,
                &[ServerRole::LocationServer],
            )?;
        }
        if !lookup_servers.is_empty() {
            named("--lookup-name", &lookup_name, &[ServerRole::LocationServer])?;
        }
    }

    // A new relay enrolls with its code first, once: with a
    // certificate in its file already, the code is not used.
    if let Some(code_file) = &enroll_code {
        let (Some(certificate), Some(key), Some(issuer), Some(name)) =
            (&certificate_file, &key_file, &device_issuer, &name)
        else {
            return Err("--enroll-code needs --cert, --key, --device-issuer and --name".into());
        };
        if read_files(certificate.as_ref(), key.as_ref())?.is_none() {
            let at = enroll_at.ok_or("--enroll-code needs --enroll-at ADDRESS")?;
            let door = enroll_name
                .clone()
                .ok_or("--enroll-code needs --enroll-name NAME")?;
            let role = if !below {
                device_auth::ServerRole::CoreRelay
            } else {
                device_auth::ServerRole::Relay
            };
            let code = std::fs::read_to_string(code_file)?;
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(std::fs::read(issuer)?))?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let (certificate_der, key_der) = runtime.block_on(moqt_relay::renewal::enroll(
                at,
                &door,
                roots,
                &code,
                &device_auth::server_name(role, name),
            ))?;
            moqt_relay::renewal::write_files(
                std::path::Path::new(certificate),
                std::path::Path::new(key),
                &certificate_der,
                &key_der,
            )?;
            say!(
                "enrolled with a code as {}",
                device_auth::server_name(role, name)
            );
        }
    }
    let files = certificate_file.clone().zip(key_file.clone());
    let (certificate, key) = match (self_signed, certificate_file, key_file) {
        (Some(file), None, None) => {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
            let certificate = generated.cert.der().to_vec();
            std::fs::write(&file, &certificate)?;
            (certificate, generated.key_pair.serialize_der())
        }
        (None, Some(certificate), Some(key)) => read_files(certificate.as_ref(), key.as_ref())?
            .ok_or_else(|| format!("{certificate}: no such file"))?,
        _ => return Err("give --self-signed FILE, or --cert FILE and --key FILE".into()),
    };

    // Where certificates are checked, this relay shows its own when it
    // connects out: its role and name must be right for it.
    let identity = match &device_issuer {
        None => None,
        Some(_) => {
            let core = !below;
            let role = if core {
                device_auth::ServerRole::CoreRelay
            } else {
                device_auth::ServerRole::Relay
            };
            let expected = device_auth::Identity::Server {
                role,
                name: name.clone().unwrap_or_default(),
            };
            if device_auth::identity(&certificate) != Some(expected.clone()) {
                return Err(format!(
                    "with --device-issuer, --cert must name this relay as {}",
                    device_auth::server_name(role, name.as_deref().unwrap_or("NAME"))
                )
                .into());
            }
            Some(expected)
        }
    };
    // What this relay shows, either way, swapped when renewed.
    let credentials = moqt_quic::Credentials::new(
        CertificateDer::from(certificate),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )?;
    // How this relay connects out: showing its certificate where it has a
    // role to show.
    let connecting = |roots: quinn::rustls::RootCertStore,
                      limits: quinn::TransportConfig|
     -> Result<quinn::ClientConfig, Failure> {
        Ok(match &identity {
            Some(_) => moqt_quic::client_config_from(roots, limits, &credentials)?,
            None => moqt_quic::client_config(roots, limits)?,
        })
    };

    let (director_config, drain_asking) = match &reporting {
        Some(_) => {
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(std::fs::read(
                director_trust
                    .as_ref()
                    .ok_or("--director needs --director-trust FILE")?,
            )?))?;
            (
                Some(connecting(
                    roots.clone(),
                    transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5)))?,
                )?),
                // A core that drains asks the directors it reports to.
                Some(director::ask::client_config(roots, &credentials, false)?),
            )
        }
        None => (None, None),
    };

    let lookup = match (&directors_name, &reporting) {
        (Some(given), Some(_)) => {
            let (host, port) = match given.rsplit_once(':') {
                Some((host, port)) => (host.to_string(), port.parse()?),
                None => (given.clone(), device_auth::PORT),
            };
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(std::fs::read(
                director_trust
                    .as_ref()
                    .ok_or("--directors needs --director-trust FILE")?,
            )?))?;
            let limits = transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5)))?;
            Some(moqt_relay::Lookup {
                name: host,
                port,
                every: Duration::from_secs(directors_every.max(1)),
                config: moqt_quic::client_config_for_any(
                    roots,
                    limits,
                    &credentials,
                    device_auth::ServerRole::Director,
                )?,
            })
        }
        _ => None,
    };

    if below && !location_servers.is_empty() {
        return Err(
            "a relay with --upstream reports its devices through its link: no --location-server"
                .into(),
        );
    }
    if renew.is_some() && (identity.is_none() || files.is_none()) {
        return Err("--renew needs --device-issuer, --cert FILE and --key FILE".into());
    }
    // How a relay below asks the directors: showing its certificate, as a
    // director answers only a relay with one.
    let asking = match directed {
        Some(_) => {
            if identity.is_none() {
                return Err(
                    "--upstream directors needs --device-issuer, --cert and --key: \
                            a director answers only a relay with a certificate"
                        .into(),
                );
            }
            let trust = director_trust
                .as_ref()
                .ok_or("--upstream directors needs --director-trust FILE")?;
            let roots = || -> Result<quinn::rustls::RootCertStore, Failure> {
                let mut roots = quinn::rustls::RootCertStore::empty();
                roots.add(CertificateDer::from(std::fs::read(trust)?))?;
                Ok(roots)
            };
            let lookup = match &directors_name {
                Some(given) => Some(match given.rsplit_once(':') {
                    Some((host, port)) => (host.to_string(), port.parse()?),
                    None => (given.clone(), device_auth::PORT),
                }),
                None => None,
            };
            Some((
                director::ask::client_config(roots()?, &credentials, false)?,
                director::ask::client_config(roots()?, &credentials, true)?,
                lookup,
            ))
        }
        None => None,
    };
    let upstream_roots_file = upstream_trust.clone();
    let upstream_config = match below {
        true => {
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(std::fs::read(
                upstream_trust.ok_or("give --upstream-trust FILE")?,
            )?))?;
            // A mobile relay's link that carries alone keeps alive
            // seldom; a standby, every second.
            let quiet = match hop_rules.on_demand {
                Some(_) => Some(connecting(
                    roots.clone(),
                    transport(1024, 1024, MOBILE_IDLE, Some(MOBILE_KEEP_ALIVE))?,
                )?),
                None => None,
            };
            Some((
                connecting(
                    roots,
                    transport(
                        1024,
                        1024,
                        Duration::from_secs(30),
                        Some(Duration::from_secs(1)),
                    )?,
                )?,
                quiet,
            ))
        }
        false => None,
    };

    let locating = if lookup_servers.is_empty() {
        None
    } else {
        if name.is_none() {
            return Err("--lookup needs --name".into());
        }
        let trust = |file: &str| -> Result<quinn::rustls::RootCertStore, Failure> {
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(std::fs::read(file)?))?;
            Ok(roots)
        };
        let lookup_file = lookup_trust.ok_or("give --lookup-trust FILE")?;
        let peer_file = peer_trust.unwrap_or_else(|| lookup_file.clone());
        let lookup_config = match &identity {
            Some(_) => {
                moqt_location::lookup::client_config_from(trust(&lookup_file)?, &credentials)?
            }
            None => moqt_location::lookup::client_config(trust(&lookup_file)?)?,
        };
        // With a relay per core, this relay is one of its own peers:
        // its own certificate is trusted too.
        let mut peer_roots = trust(&peer_file)?;
        if cores > 1 {
            peer_roots.add(credentials.certificate())?;
        }
        let peer_config = connecting(
            peer_roots,
            transport(
                1024,
                1024,
                Duration::from_secs(30),
                Some(Duration::from_secs(5)),
            )?,
        )?;
        Some((lookup_config, peer_config))
    };

    // Where no certificate is checked, a session may do everything.
    if rules_file.is_some() && device_issuer.is_none() {
        return Err("--rules needs --device-issuer: without it, nothing is checked".into());
    }
    let rules = match &rules_file {
        Some(file) => Some(Rules::read(file)?),
        None => None,
    };
    if scopes_file.is_some() && device_issuer.is_none() {
        return Err("--relay-scopes needs --device-issuer: without it, nothing is checked".into());
    }
    let scopes = match &scopes_file {
        Some(file) => Some(RelayScopes::read(file)?),
        None => None,
    };

    let location_config = if location_servers.is_empty() {
        None
    } else {
        if name.is_none() {
            return Err("--location-server needs --name".into());
        }
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(std::fs::read(
            location_trust.ok_or("give --location-trust FILE")?,
        )?))?;
        // One request and one subgroup stream at a time are enough.
        Some(connecting(
            roots,
            transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5)))?,
        )?)
    };

    let starting = transport(
        limits.requests_start,
        limits.streams_start,
        Duration::from_secs(idle),
        None,
    )?;
    let issuer_certificate = match &device_issuer {
        Some(issuer) => Some(CertificateDer::from(std::fs::read(issuer)?)),
        None => None,
    };
    let config =
        relay_server_config_from(&credentials, starting, issuer_certificate, key_exchange)?;
    // Kept in a file, so a relay started again ends the connections it
    // had at their next packet.
    let reset_secret = match &reset_key {
        Some(file) => {
            let (secret, made) = moqt_quic::stateless_reset::secret_in(file)
                .map_err(|error| format!("--reset-key {}: {error}", file.display()))?;
            if made {
                say!("made the reset key {}", file.display());
            }
            Some(secret)
        }
        None => None,
    };

    // A relay that reports asks a director where to drain to; `--drain-to`
    // is for when none answers.
    let drain_asks = drain_asking.is_some();
    let drain = (drain_to.is_some() || drain_asks).then(|| Drain {
        elsewhere: drain_to.unwrap_or_default(),
        per_second: drain_pace,
        within: drain_within,
    });
    if cores > 1 {
        limits.requests_max = limits.requests_max.max(limits.requests_start);
        limits.streams_max = limits.streams_max.max(limits.streams_start);
        let start = CoreStart {
            config,
            credentials,
            limits,
            name,
            checking: device_issuer.is_some(),
            locations: location_config
                .map(|config| (config, location_servers, location_server_name, reached_at)),
            reporting: match (&director_config, &reporting, &drain_asking) {
                (Some(config), Some(reporting), Some(drain_asking)) => Some(Reporting {
                    config: config.clone(),
                    drain_asking: drain_asking.clone(),
                    directors: directors.clone(),
                    lookup: lookup.clone(),
                    about: reporting.clone(),
                }),
                _ => None,
            },
            locating: locating.map(|(lookup_config, peer_config)| Locating {
                lookup_config,
                peer_config,
                lookup_servers,
                lookup_name,
                own: None,
                across,
            }),
            scopes_file,
            rules_file,
            rules_reload,
            cache,
            stats,
            reset_secret,
        };
        let renewing = renew.zip(device_issuer.clone());
        return run_cores(
            cores,
            listen,
            receive_buffer,
            start,
            files,
            (drain, drain_asks),
            renewing,
        );
    }

    // One core: the relay's state lives on this thread, with no locks.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async {
        let socket = std::net::UdpSocket::bind(listen)?;
        let kept = moqt_quic::size_receive_buffer(&socket, receive_buffer)?.kept;
        let endpoint = quinn::Endpoint::new(
            moqt_quic::stateless_reset::endpoint_config(reset_secret.as_ref(), 0, 1),
            Some(config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        say!("moqt-relay listening on {}", endpoint.local_addr()?);
        if reached_at.internal.is_empty() {
            reached_at.internal.push(endpoint.local_addr()?);
        }
        say_receive_buffer(kept, receive_buffer);
        limits.requests_max = limits.requests_max.max(limits.requests_start);
        limits.streams_max = limits.streams_max.max(limits.streams_start);
        let relay = match (&name, device_issuer.is_some()) {
            (Some(name), true) => Relay::with_device_certificates(limits, name),
            (Some(name), false) => Relay::with_locations(limits, name),
            (None, _) => Relay::with_limits(limits),
        };
        relay.set_credentials(credentials.clone());
        if let (Some(retry), Some(name)) = (renew, &name) {
            let (ask_at, roots_file) = if below {
                // A relay below asks the relay above its active link goes
                // to, whichever it is at each try: given or named by a
                // director.
                let linked = relay.clone();
                (
                    moqt_relay::renewal::AskAt::Each(std::rc::Rc::new(move || {
                        linked.linked_above()
                    })),
                    upstream_roots_file
                        .clone()
                        .ok_or("give --upstream-trust FILE")?,
                )
            } else {
                // A core relay asks itself: the issuer service watches
                // `.relay` at every core relay.
                let mut own = endpoint.local_addr()?;
                if own.ip().is_unspecified() {
                    own.set_ip(match own {
                        SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                        SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
                    });
                }
                let issuer = device_issuer
                    .clone()
                    .ok_or("--renew needs --device-issuer")?;
                let own_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, name);
                (moqt_relay::renewal::AskAt::Fixed(own, own_name), issuer)
            };
            let issuer = CertificateDer::from(std::fs::read(roots_file)?);
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(issuer.clone())?;
            let limits = transport(8, 8, Duration::from_secs(30), None)?;
            let config = moqt_quic::client_config_from(roots, limits, &credentials)?;
            match &ask_at {
                moqt_relay::renewal::AskAt::Fixed(to, server_name) => {
                    say!("renewing the certificate over MoQT through {server_name} at {to}")
                }
                moqt_relay::renewal::AskAt::Each(_) => say!(
                    "renewing the certificate over MoQT through the relay above it is linked to"
                ),
            }
            tokio::task::spawn_local(moqt_relay::renewal::keep_renewed(
                moqt_relay::renewal::Renewal {
                    credentials: credentials.clone(),
                    ask_at,
                    config,
                    files: files
                        .clone()
                        .map(|(certificate, key)| (certificate.into(), key.into())),
                    retry,
                    issuer,
                },
            ));
        }
        if let Some((certificate_file, key_file)) = files {
            tokio::task::spawn_local(moqt_location::renewal::take_renewed_files(
                credentials.clone(),
                certificate_file.into(),
                key_file.into(),
                rules_reload,
            ));
        }
        if !cache.is_empty() {
            say!("cache: {} patterns", cache.len());
            relay.set_cache(cache);
        }
        if let (Some(rules), Some(file)) = (rules, rules_file) {
            say!("rules: {} rules", rules.len());
            relay.set_rules(rules);
            let applying = relay.clone();
            tokio::task::spawn_local(moqt_location::renewal::watch_file(
                file,
                rules_reload,
                move |file| match Rules::read(file) {
                    Ok(rules) => {
                        let count = rules.len();
                        let started = std::time::Instant::now();
                        let devices = applying.set_rules(rules);
                        say!(
                            "rules: {count} rules, {devices} devices updated in {:.2} ms",
                            started.elapsed().as_secs_f64() * 1e3
                        );
                    }
                    Err(error) => say!("rules not changed: {error}"),
                },
            ));
        }
        if let (Some(scopes), Some(file)) = (scopes, scopes_file) {
            say!("relay scopes: {} relays narrowed", scopes.len());
            relay.set_relay_scopes(scopes);
            let applying = relay.clone();
            tokio::task::spawn_local(moqt_location::renewal::watch_file(
                file,
                rules_reload,
                move |file| match RelayScopes::read(file) {
                    Ok(scopes) => {
                        let count = scopes.len();
                        let closed = applying.set_relay_scopes(scopes);
                        say!("relay scopes: {count} relays narrowed, {closed} closed");
                    }
                    Err(error) => say!("relay scopes not changed: {error}"),
                },
            ));
        }
        // The sockets whose sessions are to hear of it when the relay stops.
        let mut endpoints = vec![endpoint.clone()];
        if let Some((lookup_config, peer_config)) = locating {
            let lookups = moqt_location::lookup::LookupClient::new(
                any_endpoint()?,
                lookup_config,
                lookup_servers,
                &lookup_name,
            );
            let linking = any_endpoint()?;
            endpoints.push(linking.clone());
            relay.set_locator(Locator {
                lookups,
                own: None,
                endpoint: linking,
                config: peer_config,
                server_name: "localhost".to_string(),
                across,
            });
        }
        if let Some((config, quiet)) = upstream_config {
            let mut links = Vec::new();
            for (address, local) in &upstreams {
                let from: SocketAddr = match (local, address) {
                    (Some(local), _) => (*local, 0).into(),
                    (None, SocketAddr::V4(_)) => ([0, 0, 0, 0], 0).into(),
                    (None, SocketAddr::V6(_)) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
                };
                let name = match local {
                    Some(local) => format!("{address}@{local}"),
                    None => address.to_string(),
                };
                let linking = quinn::Endpoint::client(from)?;
                endpoints.push(linking.clone());
                links.push(moqt_relay::links::Link {
                    name,
                    endpoint: linking,
                    config: config.clone(),
                    quiet: quiet.clone(),
                    address: *address,
                    server_name: upstream_name.clone(),
                });
            }
            match (directed, asking) {
                (Some(local), Some((asking, asking_any, lookup))) => {
                    say!("taking the links upward from the directors");
                    relay.take_links_from_directors(
                        moqt_relay::Directed {
                            directors: directors.clone(),
                            lookup,
                            asking,
                            asking_any,
                            linking: config,
                            linking_quiet: quiet,
                            local,
                            every: Duration::from_secs(ask_every.max(1)),
                            better_by: Duration::from_millis(better_by),
                            fallback: links,
                        },
                        hop_rules,
                    );
                }
                _ => relay.hold_links(links, hop_rules),
            }
        }
        if let Some(config) = location_config {
            let pushing = any_endpoint()?;
            endpoints.push(pushing.clone());
            relay.push_locations(
                pushing,
                config,
                &location_servers,
                &location_server_name,
                reached_at,
            );
        }
        if let (Some(config), Some(reporting)) = (director_config, &reporting) {
            let endpoint = directors_endpoint(&directors, lookup.as_ref())?;
            relay.push_state(endpoint, config, &directors, lookup.as_ref(), reporting);
        }
        if let Some(config) = drain_asking {
            relay.ask_directors_when_draining(config);
        }
        if !discovery.networks.is_empty() {
            relay.answer_discovery(&discovery, endpoint.local_addr()?.port())?;
            say!("answering devices on {:?}", discovery.networks);
        }
        if stats > 0 {
            let relay = relay.clone();
            tokio::task::spawn_local(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(stats));
                loop {
                    tick.tick().await;
                    say!("{:?}", relay.stats());
                    for link in relay.links() {
                        say!("{link:?}");
                    }
                }
            });
        }
        tokio::task::spawn_local(moqt_quic::panics::at("main".to_string()));
        let serving = {
            let (relay, endpoint) = (relay.clone(), endpoint.clone());
            tokio::task::spawn_local(async move { relay.serve(endpoint).await })
        };
        stop_on_signal(&relay, drain, drain_asks).await?;
        relay.shutdown();
        let _ = serving.await;
        last_packets_out(&endpoints).await;
        say!("moqt-relay stopped");
        Ok(())
    })
}

/// Where a drain sends devices, as said when it starts: with `drain_asks`,
/// the relays a director names first.
fn drain_target(plan: &Drain, drain_asks: bool) -> String {
    let given = String::from_utf8_lossy(&plan.elsewhere);
    match (drain_asks, given.is_empty()) {
        (true, false) => format!("the relays a director names, else to {given}"),
        (true, true) => "the relays a director names, else nowhere".to_string(),
        (false, _) => given.to_string(),
    }
}

/// Where a drain sent devices, as said when it ends.
fn say_drained_to(to: &[Vec<u8>], named: bool) {
    if to.is_empty() {
        say!("no director answered and no --drain-to: no device sent away");
        return;
    }
    let list: Vec<String> = to
        .iter()
        .map(|uri| String::from_utf8_lossy(uri).into_owned())
        .collect();
    let whose = if named {
        "named by a director"
    } else {
        "as --drain-to gives"
    };
    say!("sent to {}, {whose}", list.join(", "));
}

/// Waits for SIGTERM, then drains if a plan is given, until done, its time
/// is up, or a second SIGTERM or a SIGINT comes. SIGINT first stops at
/// once. The relay is shut down after. With `drain_asks`, the drain asks
/// a director first where to send devices.
async fn stop_on_signal(
    relay: &Relay,
    drain: Option<Drain>,
    drain_asks: bool,
) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {
            say!("SIGINT: stopping");
            return Ok(());
        }
    }
    let Some(plan) = drain else {
        say!("SIGTERM: stopping");
        return Ok(());
    };
    say!(
        "SIGTERM: draining to {} at {} a second on each core, calls after {} s at the earliest",
        drain_target(&plan, drain_asks),
        plan.per_second,
        plan.within.as_secs()
    );
    tokio::select! {
        drained = relay.drain(plan) => {
            say_drained_to(&drained.to, drained.named);
            say!(
                "drained: {} devices sent away, {} left, {} relays below with no other link, {} devices sent away in calls; stopping",
                drained.devices, drained.left, drained.relays_below, drained.in_calls
            );
        }
        _ = terminate.recv() => say!("SIGTERM again: stopping now"),
        _ = interrupt.recv() => say!("SIGINT: stopping now"),
    }
    Ok(())
}

/// What every core's relay starts with.
#[derive(Clone)]
struct CoreStart {
    config: quinn::ServerConfig,
    credentials: moqt_quic::Credentials,
    limits: Limits,
    name: Option<String>,
    /// Whether certificates are checked (`--device-issuer`).
    checking: bool,
    /// How to push to the location servers, which, and their name.
    locations: Option<(quinn::ClientConfig, Vec<SocketAddr>, String, Addresses)>,
    /// How to find devices elsewhere (`--lookup`).
    locating: Option<Locating>,
    /// How to report to the directors (`--director`).
    reporting: Option<Reporting>,
    scopes_file: Option<std::path::PathBuf>,
    rules_file: Option<std::path::PathBuf>,
    rules_reload: u64,
    cache: Vec<moqt_relay::rules::Pattern>,
    stats: u64,
    /// The secret of the cores' stateless reset keys (`--reset-key`).
    reset_secret: Option<[u8; moqt_quic::stateless_reset::SECRET_LEN]>,
}

/// How every core reports to the directors: the connection, each director
/// by its full name and address, and what the relay says of itself.
#[derive(Clone)]
struct Reporting {
    config: quinn::ClientConfig,
    /// How a core that drains asks the directors where to.
    drain_asking: quinn::ClientConfig,
    directors: Vec<(String, SocketAddr)>,
    lookup: Option<moqt_relay::Lookup>,
    about: moqt_relay::Reporting,
}

/// Waits, for 2 s at most, until the sessions closed as the relay stopped
/// have said so to the other side, on each of these sockets.
async fn last_packets_out(endpoints: &[quinn::Endpoint]) {
    let idle = async {
        for endpoint in endpoints {
            endpoint.wait_idle().await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), idle).await;
}

/// A socket for addresses that may be IPv4 or IPv6: a dual-stack one where
/// the host has IPv6.
fn any_endpoint() -> std::io::Result<quinn::Endpoint> {
    let v4: SocketAddr = ([0, 0, 0, 0], 0).into();
    let v6: SocketAddr = (std::net::Ipv6Addr::UNSPECIFIED, 0).into();
    quinn::Endpoint::client(v6).or_else(|_| quinn::Endpoint::client(v4))
}

/// The socket a relay reports to the directors from: of the named
/// directors' kind, or, for a DNS name, which may give IPv4 and IPv6, one
/// for both.
fn directors_endpoint(
    directors: &[(String, SocketAddr)],
    lookup: Option<&moqt_relay::Lookup>,
) -> std::io::Result<quinn::Endpoint> {
    let v4: SocketAddr = ([0, 0, 0, 0], 0).into();
    let v6: SocketAddr = (std::net::Ipv6Addr::UNSPECIFIED, 0).into();
    match (lookup, directors.first()) {
        (Some(_), _) => any_endpoint(),
        (None, Some((_, SocketAddr::V6(_)))) => quinn::Endpoint::client(v6),
        _ => quinn::Endpoint::client(v4),
    }
}

/// How a core finds devices elsewhere, the other cores of this relay
/// among them.
#[derive(Clone)]
struct Locating {
    lookup_config: quinn::ClientConfig,
    peer_config: quinn::ClientConfig,
    lookup_servers: Vec<SocketAddr>,
    lookup_name: String,
    /// Where this relay reaches itself: `run_cores` finds it out.
    own: Option<SocketAddr>,
    /// The prefixes that cross between regions (`--across-regions`).
    across: Vec<moqt::Namespace>,
}

/// What the main thread tells the cores, the latest order counting.
#[derive(Clone)]
enum Order {
    Serve,
    Drain(Drain),
    Stop,
}

/// What a core tells the main thread.
enum Report {
    /// The core, and how its drain ended.
    Drained(usize, moqt_relay::Drained),
    Failed(String),
}

/// Says what receive buffer the kernel gave the relay's sockets, and warns
/// when it is short of the one asked for.
fn say_receive_buffer(kept: usize, asked: usize) {
    say!("receive buffer: {} KB", kept / 1024);
    if kept < asked {
        say!(
            "warning: asked for a receive buffer of {} KB; a burst of devices may be \
             dropped. {}",
            asked / 1024,
            moqt_quic::receive_buffer_advice(asked)
        );
    }
}

/// Runs one relay per core on the one address and port, and
/// stops them on signals as `stop_on_signal` stops one: every core drains
/// at once, each at its share of the pace, within the one deadline.
///
/// A panic on a core stops that core and drains the others, then the
/// program ends with an error. Without a drain plan the panic hook
/// ends the program at once, as it does on a second panic and on a panic
/// on any other thread.
fn run_cores(
    cores: usize,
    listen: SocketAddr,
    receive_buffer: usize,
    mut start: CoreStart,
    files: Option<(String, String)>,
    (drain, drain_asks): (Option<Drain>, bool),
    renewing: Option<(Duration, String)>,
) -> Result<(), Failure> {
    let sockets = moqt_quic::shared_port::bind(listen, cores)?;
    // The first socket finds what the system takes; the others ask for it.
    let (mut kept, mut asking) = (usize::MAX, receive_buffer);
    for socket in &sockets {
        let sized = moqt_quic::size_receive_buffer(socket, asking)?;
        asking = sized.taken;
        kept = kept.min(sized.kept);
    }
    let shared = sockets[0].local_addr()?;
    if let Some((.., addresses)) = &mut start.locations {
        if addresses.internal.is_empty() {
            addresses.internal.push(shared);
        }
    }
    // Every socket stays open until the program ends, whatever becomes of
    // its core: when a socket closes, the kernel moves another core's
    // socket into its place, and that core's packets go astray.
    // A core that panicked refuses new connections on it.
    let held = sockets
        .iter()
        .map(std::net::UdpSocket::try_clone)
        .collect::<std::io::Result<Vec<_>>>()?;
    let refusing = Refusing {
        sockets: held,
        config: start.config.clone(),
        ended: (0..cores)
            .map(|_| Arc::new(AtomicBool::new(false)))
            .collect(),
    };
    // This relay as it reaches itself.
    let mut own = shared;
    if own.ip().is_unspecified() {
        own.set_ip(match own {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    // A device on another core of this relay is reached as at a peer.
    if let Some(locating) = &mut start.locating {
        locating.own = Some(own);
    }
    // A core relay renews through itself: the request lands on any
    // core, and the issuer service watches them all.
    let renewal = match (renewing, &start.name) {
        (Some((retry, issuer_file)), Some(name)) => {
            let issuer = CertificateDer::from(std::fs::read(issuer_file)?);
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(issuer.clone())?;
            let limits = transport(8, 8, Duration::from_secs(30), None)?;
            let server_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, name);
            say!("renewing the certificate over MoQT through {server_name} at {own}");
            Some(moqt_relay::renewal::Renewal {
                credentials: start.credentials.clone(),
                ask_at: moqt_relay::renewal::AskAt::Fixed(own, server_name),
                config: moqt_quic::client_config_from(roots, limits, &start.credentials)?,
                files: files
                    .clone()
                    .map(|(certificate, key)| (certificate.into(), key.into())),
                retry,
                issuer,
            })
        }
        _ => None,
    };
    let cpus = moqt_relay::cores::cpus_for(cores);
    // Each core has its orders: a core that panicked is stopped alone.
    let orders: Vec<_> = (0..cores)
        .map(|_| tokio::sync::watch::channel(Order::Serve).0)
        .collect();
    let (reporting, mut reports) = tokio::sync::mpsc::unbounded_channel();
    let (told, mut panics) = tokio::sync::mpsc::unbounded_channel();
    if drain.is_some() {
        let _ = CORE_PANICS.set(told.clone());
    }
    let mut threads = Vec::with_capacity(cores);
    let parts = moqt_relay::cores::register(cores);
    for (core, (socket, register)) in sockets.into_iter().zip(parts).enumerate() {
        let (start, orders, reporting) =
            (start.clone(), orders[core].subscribe(), reporting.clone());
        let cpu = cpus.get(core).copied();
        let ended = refusing.ended[core].clone();
        threads.push(
            std::thread::Builder::new()
                .name(format!("core-{core}"))
                .spawn(move || {
                    // Told when the thread ends, by a panic too.
                    let _ended = Ended(ended);
                    if let Some(cpu) = cpu {
                        pin_to(cpu);
                    }
                    let failing = reporting.clone();
                    if let Err(error) =
                        run_core(core, cores, socket, register, start, orders, reporting)
                    {
                        let _ = failing.send(Report::Failed(format!("core {core}: {error}")));
                    }
                })?,
        );
    }
    drop(reporting);
    match cpus.first() {
        Some(_) => say!("cores pinned to CPUs {cpus:?}"),
        None => say!("cores not pinned"),
    }
    say!("moqt-relay on {cores} cores listening on {shared}");
    say_receive_buffer(kept, receive_buffer);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    let ended = local.block_on(&runtime, async {
        if let Some(renewal) = renewal {
            tokio::task::spawn_local(moqt_relay::renewal::keep_renewed(renewal));
        }
        if let Some((certificate_file, key_file)) = files {
            tokio::task::spawn_local(moqt_location::renewal::take_renewed_files(
                start.credentials.clone(),
                certificate_file.into(),
                key_file.into(),
                start.rules_reload,
            ));
        }
        tokio::task::spawn_local(moqt_quic::panics::at("main".to_string()));
        let ended = stop_cores_on_signal(
            &orders,
            &mut reports,
            &mut panics,
            (drain, drain_asks),
            &refusing,
        )
        .await;
        for orders in &orders {
            orders.send_replace(Order::Stop);
        }
        ended
    });
    for (core, thread) in threads.into_iter().enumerate() {
        if core == PANICKED.load(Ordering::SeqCst) {
            // Told to stop when it panicked; its thread may not answer.
            let until = std::time::Instant::now() + PANICKED_STOP;
            while !thread.is_finished() && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
            continue;
        }
        let _ = thread.join();
    }
    drop(told);
    // A core that failed after the stop is reported too.
    let mut failed = ended.err();
    while let Ok(report) = reports.try_recv() {
        if let (Report::Failed(error), None) = (report, &failed) {
            failed = Some(error.into());
        }
    }
    // A core that panicked while the cores stopped is an error too.
    let panicked = PANICKED.load(Ordering::SeqCst);
    if panicked != NO_CORE && failed.is_none() {
        failed = Some(format!("core {panicked} panicked").into());
    }
    say!("moqt-relay stopped");
    match failed {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// `stop_on_signal` for several cores: a core that fails stops them all.
/// A core that panics is stopped at once, and the others drain as on
/// SIGTERM, each at the pace; the end is then an error.
/// `panics` tells of the first panic only, and only when there is a drain
/// plan: the panic hook ends the program otherwise.
async fn stop_cores_on_signal(
    orders: &[tokio::sync::watch::Sender<Order>],
    reports: &mut tokio::sync::mpsc::UnboundedReceiver<Report>,
    panics: &mut tokio::sync::mpsc::UnboundedReceiver<usize>,
    (drain, drain_asks): (Option<Drain>, bool),
    refusing: &Refusing,
) -> Result<(), Failure> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    // The cores still to drain.
    let mut draining = vec![true; orders.len()];
    let mut panicked = None;
    // Stops a core that panicked: it does not drain, as its state is the
    // one that proved wrong; its socket then refuses new connections.
    let stop = |core: usize, draining: &mut Vec<bool>| {
        orders[core].send_replace(Order::Stop);
        draining[core] = false;
        refusing.start(core);
    };
    let ended = |panicked: Option<usize>| match panicked {
        Some(core) => Err(format!("core {core} panicked").into()),
        None => Ok(()),
    };
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {
            say!("SIGINT: stopping");
            return Ok(());
        }
        report = reports.recv() => return failure(report),
        Some(core) = panics.recv() => {
            stop(core, &mut draining);
            panicked = Some(core);
        }
    }
    let Some(plan) = drain else {
        say!("SIGTERM: stopping");
        return Ok(());
    };
    let cause = match panicked {
        Some(core) => format!("core {core} panicked and is stopped: the other cores are"),
        None => "SIGTERM:".to_string(),
    };
    say!(
        "{cause} draining to {} at {} a second on each core, calls after {} s at the earliest",
        drain_target(&plan, drain_asks),
        plan.per_second,
        plan.within.as_secs()
    );
    for (orders, _) in orders.iter().zip(&draining).filter(|(_, on)| **on) {
        orders.send_replace(Order::Drain(plan.clone()));
    }
    let (mut devices, mut left, mut relays_below, mut in_calls) = (0, 0, 0, 0);
    // Where the cores sent devices, each place once.
    let (mut to, mut named): (Vec<Vec<u8>>, bool) = (Vec::new(), false);
    while draining.contains(&true) {
        tokio::select! {
            report = reports.recv() => match report {
                Some(Report::Drained(core, drained)) => {
                    devices += drained.devices;
                    in_calls += drained.in_calls;
                    left += drained.left;
                    relays_below += drained.relays_below;
                    named |= drained.named;
                    for uri in drained.to {
                        if !to.contains(&uri) {
                            to.push(uri);
                        }
                    }
                    draining[core] = false;
                }
                other => return failure(other),
            },
            Some(core) = panics.recv() => {
                say!("core {core} panicked and is stopped: the other cores drain on");
                stop(core, &mut draining);
                panicked = Some(core);
            }
            _ = terminate.recv() => {
                say!("SIGTERM again: stopping now");
                return ended(panicked);
            }
            _ = interrupt.recv() => {
                say!("SIGINT: stopping now");
                return ended(panicked);
            }
        }
    }
    say_drained_to(&to, named);
    say!(
        "drained: {devices} devices sent away, {left} left, {relays_below} relays below with no other link, {in_calls} devices sent away in calls; stopping"
    );
    ended(panicked)
}

/// What a core that panicked needs to refuse new connections:
/// every core's socket, held open, a server configuration, and
/// whether each core's thread has ended.
struct Refusing {
    sockets: Vec<std::net::UdpSocket>,
    config: quinn::ServerConfig,
    ended: Vec<Arc<AtomicBool>>,
}

impl Refusing {
    /// Refuses new connections on `core`'s socket from when its thread
    /// has ended, as two endpoints cannot share a socket; waits for that
    /// at most `PANICKED_STOP`, after which the socket stays silent. Runs
    /// on the main thread until the program ends.
    fn start(&self, core: usize) {
        let socket = match self.sockets[core].try_clone() {
            Ok(socket) => socket,
            Err(error) => return say!("core {core} cannot refuse connections: {error}"),
        };
        let (config, ended) = (self.config.clone(), self.ended[core].clone());
        tokio::task::spawn_local(async move {
            let until = tokio::time::Instant::now() + PANICKED_STOP;
            while !ended.load(Ordering::SeqCst) {
                if tokio::time::Instant::now() >= until {
                    return say!("core {core} did not end: its socket stays silent");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let endpoint = match quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(config),
                socket,
                Arc::new(moqt_quic::shared_port::Runtime),
            ) {
                Ok(endpoint) => endpoint,
                Err(error) => return say!("core {core} cannot refuse connections: {error}"),
            };
            say!("core {core} refuses new connections");
            while let Some(incoming) = endpoint.accept().await {
                incoming.refuse();
            }
        });
    }
}

/// Sets its flag when dropped: when a core's thread ends, by a panic too.
struct Ended(Arc<AtomicBool>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn failure(report: Option<Report>) -> Result<(), Failure> {
    match report {
        Some(Report::Failed(error)) => Err(error.into()),
        _ => Err("a core ended".into()),
    }
}

/// One core's relay, on this thread, until the main thread says stop.
fn run_core(
    core: usize,
    cores: usize,
    socket: std::net::UdpSocket,
    register: moqt_relay::cores::CoreRegister,
    start: CoreStart,
    mut orders: tokio::sync::watch::Receiver<Order>,
    reporting: tokio::sync::mpsc::UnboundedSender<Report>,
) -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let local = tokio::task::LocalSet::new();
    // A test's panic on this thread itself, which ends the thread.
    let ending = format!("core-{core}-thread");
    let serving = async move {
        tokio::task::spawn_local(moqt_quic::panics::at(format!("core-{core}")));
        let endpoint_config =
            moqt_quic::stateless_reset::endpoint_config(start.reset_secret.as_ref(), core, cores);
        let endpoint = quinn::Endpoint::new(
            endpoint_config,
            Some(start.config),
            socket,
            std::sync::Arc::new(moqt_quic::shared_port::Runtime),
        )?;
        let relay = match (&start.name, start.checking) {
            (Some(name), true) => Relay::with_device_certificates(start.limits, name),
            (Some(name), false) => Relay::with_locations(start.limits, name),
            (None, _) => Relay::with_limits(start.limits),
        };
        relay.set_credentials(start.credentials);
        relay.set_register(register);
        // The sockets whose sessions are to hear of it when the relay stops.
        let mut endpoints = vec![endpoint.clone()];
        // Each core pushes its own devices.
        if let Some((config, servers, server_name, addresses)) = start.locations {
            let pushing = any_endpoint()?;
            endpoints.push(pushing.clone());
            relay.push_locations(pushing, config, &servers, &server_name, addresses);
        }
        // Each core reports its own state.
        if let Some(reporting) = start.reporting {
            let endpoint = directors_endpoint(&reporting.directors, reporting.lookup.as_ref())?;
            relay.push_state(
                endpoint,
                reporting.config,
                &reporting.directors,
                reporting.lookup.as_ref(),
                &reporting.about,
            );
            relay.ask_directors_when_draining(reporting.drain_asking);
        }
        if let Some(locating) = start.locating {
            let lookups = moqt_location::lookup::LookupClient::new(
                any_endpoint()?,
                locating.lookup_config,
                locating.lookup_servers,
                &locating.lookup_name,
            );
            let linking = any_endpoint()?;
            endpoints.push(linking.clone());
            relay.set_locator(Locator {
                lookups,
                own: locating.own,
                endpoint: linking,
                config: locating.peer_config,
                server_name: "localhost".to_string(),
                across: locating.across,
            });
        }
        if let Some(file) = start.scopes_file {
            relay.set_relay_scopes(RelayScopes::read(&file)?);
            let applying = relay.clone();
            tokio::task::spawn_local(moqt_location::renewal::watch_file(
                file,
                start.rules_reload,
                move |file| match RelayScopes::read(file) {
                    Ok(scopes) => {
                        let count = scopes.len();
                        let closed = applying.set_relay_scopes(scopes);
                        say!("core {core}: relay scopes: {count} relays narrowed, {closed} closed");
                    }
                    Err(error) => say!("core {core}: relay scopes not changed: {error}"),
                },
            ));
        }
        if !start.cache.is_empty() {
            relay.set_cache(start.cache);
        }
        if let Some(file) = start.rules_file {
            relay.set_rules(Rules::read(&file)?);
            let applying = relay.clone();
            tokio::task::spawn_local(moqt_location::renewal::watch_file(
                file,
                start.rules_reload,
                move |file| match Rules::read(file) {
                    Ok(rules) => {
                        let count = rules.len();
                        let devices = applying.set_rules(rules);
                        say!("core {core}: rules: {count} rules, {devices} devices updated");
                    }
                    Err(error) => say!("core {core}: rules not changed: {error}"),
                },
            ));
        }
        if start.stats > 0 {
            let relay = relay.clone();
            tokio::task::spawn_local(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(start.stats));
                loop {
                    tick.tick().await;
                    say!("core {core}: {:?}", relay.stats());
                }
            });
        }
        let serving = {
            let (relay, endpoint) = (relay.clone(), endpoint.clone());
            tokio::task::spawn_local(async move { relay.serve(endpoint).await })
        };
        'orders: while orders.changed().await.is_ok() {
            let order = orders.borrow_and_update().clone();
            match order {
                Order::Serve => {}
                Order::Stop => break,
                Order::Drain(plan) => tokio::select! {
                    drained = relay.drain(plan) => {
                        let _ = reporting.send(Report::Drained(core, drained));
                    }
                    // Only a stop comes after a drain.
                    _ = orders.changed() => break 'orders,
                },
            }
        }
        relay.shutdown();
        let _ = serving.await;
        last_packets_out(&endpoints).await;
        Ok(())
    };
    local.block_on(&runtime, async move {
        tokio::select! {
            ended = serving => ended,
            _ = moqt_quic::panics::wanted(&ending) => panic!("a test's panic at {ending}"),
        }
    })
}

/// Pins the calling thread to `cpu`; a failure leaves it unpinned.
fn pin_to(cpu: usize) {
    if let Err(error) = moqt_relay::cores::pin_to(cpu) {
        say!("CPU {cpu}: not pinned: {error}");
    }
}
