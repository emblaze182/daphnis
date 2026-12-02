//! The director: a device or
//! relay asks it where to connect, and a new device also where to enroll,
//! on the one port, with its own protocol name
//! `<network>-direct-1`.
//!
//! The asker shows a certificate: a working one from the issuer, or a
//! birth certificate from the factory CA, as a new device or relay asks
//! before it is enrolled. After the handshake it opens one bidirectional
//! stream, sends a short request (what it is, or nothing) and finishes
//! it; the director writes one JSON object and finishes the stream:
//!
//! ```json
//! {"version":1,"valid_for":3600,
//!  "first":{"address":"203.0.113.10:17443","address6":"[2001:db8::a]:17443",
//!           "name":"c1.core-relay.relay-net","core":2},
//!  "second":{...},"third":{...},"failover":[{...},{...}],
//!  "enroll":{"address":"198.51.100.50:17443","name":"e1.enroll.relay-net"},
//!  "directors":[{"address":"203.0.113.2:17443","name":"d1.director.relay-net"}],
//!  "time":1764590400123}
//! ```
//!
//! `enroll` only for a birth certificate; `time` only while this host's
//! clock is synchronised; `address` IPv4 and `address6` IPv6,
//! one or both; every address an IP address and port.
//!
//! This first version takes its relays from a plan file and chooses by
//! the region order alone: the first region's relays, in turn, for
//! `first` to `third`, and the first relay of each further region for
//! the failovers. Relays registering, their round-trip times and load
//! come later.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use quinn::rustls;
use quinn::rustls::pki_types::CertificateDer;
use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

pub type ConfigError = Box<dyn std::error::Error + Send + Sync>;

/// The director's protocol name (ALPN): `<network>-direct-1`.
pub fn alpn() -> Vec<u8> {
    device_auth::alpn("direct-1")
}

/// The longest request read; anything longer is not answered.
pub const MAX_REQUEST: usize = 256;

/// How long an asker may take to send its request.
pub const REQUEST_WAIT: Duration = Duration::from_secs(5);

/// Where a server is: its addresses and the name in its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// IPv4, with its port.
    pub address: Option<SocketAddr>,
    /// IPv6, with its port.
    pub address6: Option<SocketAddr>,
    /// The name in its certificate, `<name>.<role>.<network>`.
    pub name: String,
    /// For a relay with several cores, the core to name.
    pub core: Option<u64>,
}

/// A relay the director may send askers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRelay {
    pub place: Place,
    pub region: String,
}

/// What the director knows, from its plan file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// How long an asker keeps an answer, in seconds.
    pub valid_for: u64,
    /// The regions in the order they are tried; the first is home.
    pub regions: Vec<String>,
    pub relays: Vec<PlannedRelay>,
    /// The enrollment service, for askers with a birth certificate.
    pub enroll: Option<Place>,
    /// Every director, for the asker's list.
    pub directors: Vec<Place>,
}

impl Plan {
    /// Reads a plan file. One item a line, `#` starts a comment:
    ///
    /// ```text
    /// valid-for 3600
    /// regions eu-central eu-west us-east
    /// relay c1.core-relay.relay-net eu-central 203.0.113.10:17443 [2001:db8::a]:17443 core 2
    /// enroll e1.enroll.relay-net 198.51.100.50:17443
    /// director d1.director.relay-net 203.0.113.2:17443 [2001:db8::2]:17443
    /// ```
    ///
    /// Each place has one or two addresses, IPv4 and IPv6.
    pub fn read(text: &str) -> Result<Plan, String> {
        let mut plan = Plan {
            valid_for: 3600,
            ..Plan::default()
        };
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let at = |why: String| format!("line {}: {why}", number + 1);
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                [] => {}
                ["valid-for", seconds] => {
                    plan.valid_for = seconds
                        .parse()
                        .map_err(|_| at(format!("{seconds:?} is no number of seconds")))?;
                }
                ["regions", regions @ ..] if !regions.is_empty() => {
                    plan.regions = regions.iter().map(|region| region.to_string()).collect();
                }
                ["relay", name, region, rest @ ..] => {
                    let place = place(name, rest).map_err(at)?;
                    plan.relays.push(PlannedRelay {
                        place,
                        region: region.to_string(),
                    });
                }
                ["enroll", name, rest @ ..] => plan.enroll = Some(place(name, rest).map_err(at)?),
                ["director", name, rest @ ..] => {
                    plan.directors.push(place(name, rest).map_err(at)?)
                }
                _ => return Err(at(format!("not understood: {line:?}"))),
            }
        }
        if plan.regions.is_empty() {
            return Err("no regions line".into());
        }
        if let Some(relay) = plan
            .relays
            .iter()
            .find(|relay| !plan.regions.contains(&relay.region))
        {
            return Err(format!(
                "{} is in {}, not in the regions line",
                relay.place.name, relay.region
            ));
        }
        Ok(plan)
    }
}

/// A place from its name and the words after it: one or two addresses and
/// perhaps `core N`.
fn place(name: &str, words: &[&str]) -> Result<Place, String> {
    let mut place = Place {
        address: None,
        address6: None,
        name: name.to_string(),
        core: None,
    };
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if *word == "core" {
            let core = words.next().ok_or("core needs a number")?;
            place.core = Some(core.parse().map_err(|_| format!("{core:?} is no core"))?);
            continue;
        }
        let address: SocketAddr = word
            .parse()
            .map_err(|_| format!("{word:?} is no address with a port"))?;
        let slot = if address.is_ipv4() {
            &mut place.address
        } else {
            &mut place.address6
        };
        if slot.replace(address).is_some() {
            return Err(format!("{name} has two addresses of one kind"));
        }
    }
    if place.address.is_none() && place.address6.is_none() {
        return Err(format!("{name} has no address"));
    }
    Ok(place)
}

/// Who asks, by the certificate it showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    /// A birth certificate from the factory CA: not enrolled yet.
    Born,
    /// A certificate from the working issuer.
    Enrolled,
}

/// The answer for an asker: the JSON object, as text. `turn` spreads
/// askers over the home region's relays; `time` is left out when `None`.
pub fn answer(plan: &Plan, asker: Asker, turn: usize, time: Option<u64>) -> String {
    let home = plan.regions.first();
    let in_home: Vec<&PlannedRelay> = plan
        .relays
        .iter()
        .filter(|relay| Some(&relay.region) == home)
        .collect();
    let mut chosen: Vec<&Place> = Vec::new();
    if !in_home.is_empty() {
        for at in 0..in_home.len().min(3) {
            chosen.push(&in_home[(turn + at) % in_home.len()].place);
        }
    }
    // Fewer than three at home: the next regions' relays, in order.
    let elsewhere = plan.regions.iter().skip(1).flat_map(|region| {
        plan.relays
            .iter()
            .filter(move |relay| &relay.region == region)
    });
    for relay in elsewhere.clone() {
        if chosen.len() == 3 {
            break;
        }
        chosen.push(&relay.place);
    }
    // The failovers: the first relay of each further region not chosen.
    let mut failover: Vec<&Place> = Vec::new();
    for region in plan.regions.iter().skip(1) {
        if failover.len() == 2 {
            break;
        }
        if let Some(relay) = plan
            .relays
            .iter()
            .find(|relay| &relay.region == region && !chosen.contains(&&relay.place))
        {
            failover.push(&relay.place);
        }
    }

    let mut out = String::with_capacity(1024);
    out.push_str("{\"version\":1,\"valid_for\":");
    out.push_str(&plan.valid_for.to_string());
    for (key, place) in ["first", "second", "third"].iter().zip(&chosen) {
        out.push_str(&format!(",\"{key}\":"));
        put_place(&mut out, place);
    }
    out.push_str(",\"failover\":[");
    put_places(&mut out, &failover);
    out.push(']');
    if let (Asker::Born, Some(enroll)) = (asker, &plan.enroll) {
        out.push_str(",\"enroll\":");
        put_place(&mut out, enroll);
    }
    out.push_str(",\"directors\":[");
    put_places(&mut out, &plan.directors.iter().collect::<Vec<_>>());
    out.push(']');
    if let Some(time) = time {
        out.push_str(",\"time\":");
        out.push_str(&time.to_string());
    }
    out.push('}');
    out
}

fn put_places(out: &mut String, places: &[&Place]) {
    for (at, place) in places.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        put_place(out, place);
    }
}

fn put_place(out: &mut String, place: &Place) {
    out.push('{');
    let mut first = true;
    let mut key = |out: &mut String, key: &str| {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('"');
        out.push_str(key);
        out.push_str("\":");
    };
    if let Some(address) = place.address {
        key(out, "address");
        put_string(out, &address.to_string());
    }
    if let Some(address) = place.address6 {
        key(out, "address6");
        put_string(out, &address.to_string());
    }
    key(out, "name");
    put_string(out, &place.name);
    if let Some(core) = place.core {
        key(out, "core");
        out.push_str(&core.to_string());
    }
    out.push('}');
}

/// A JSON string: quotes, backslashes and control characters escaped.
fn put_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// How many new connections the director takes, counted before any
/// handshake work (`moqt_quic::gate`): beyond either limit a connection is
/// refused at once, and its asker tries the next director.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// From one address, a minute. Many devices may share one address
    /// behind a provider's NAT, so above the door's 30.
    pub per_address: u32,
    /// In all, a second.
    pub per_second: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            per_address: 60,
            per_second: 1000,
        }
    }
}

/// The director: its plan and its clock.
pub struct Director {
    plan: RefCell<Plan>,
    clock: moqt_quic::Clock,
    /// Spreads askers over the home region's relays.
    turn: Cell<usize>,
    /// The factory CA's name, to tell a birth certificate by its issuer.
    factory_subject: Vec<u8>,
    limits: Limits,
    gate: RefCell<moqt_quic::gate::Gate>,
}

impl Director {
    pub fn new(
        plan: Plan,
        factory: &[u8],
        clock: moqt_quic::Clock,
        limits: Limits,
    ) -> Result<Rc<Director>, String> {
        let (_, certificate) = x509_parser::parse_x509_certificate(factory)
            .map_err(|_| "the factory CA's certificate is unreadable".to_string())?;
        Ok(Rc::new(Director {
            plan: RefCell::new(plan),
            clock,
            turn: Cell::new(0),
            factory_subject: certificate.subject().as_raw().to_vec(),
            limits,
            gate: RefCell::new(moqt_quic::gate::Gate::new(
                limits.per_address,
                limits.per_second,
            )),
        }))
    }

    /// Takes a new plan, for the answers from now on.
    pub fn set_plan(&self, plan: Plan) {
        *self.plan.borrow_mut() = plan;
    }

    /// Who showed `certificate`, which TLS has checked against our roots.
    fn asker(&self, certificate: &[u8]) -> Option<Asker> {
        let (_, certificate) = x509_parser::parse_x509_certificate(certificate).ok()?;
        Some(if certificate.issuer().as_raw() == self.factory_subject {
            Asker::Born
        } else {
            Asker::Enrolled
        })
    }

    /// Serves askers on `endpoint` until it closes.
    pub async fn serve(self: Rc<Self>, endpoint: quinn::Endpoint) {
        while let Some(incoming) = endpoint.accept().await {
            let from = incoming.remote_address().ip();
            let said = self.gate.borrow_mut().admit(from);
            match said {
                moqt_quic::gate::Admit::Yes => {}
                moqt_quic::gate::Admit::AddressFull { first } => {
                    if first {
                        moqt_quic::esay!(
                            "director: {from} is at its limit of {} a minute",
                            self.limits.per_address
                        );
                    }
                    incoming.refuse();
                    continue;
                }
                moqt_quic::gate::Admit::TotalFull { report } => {
                    if report {
                        moqt_quic::esay!(
                            "director: at its limit of {} connections a second",
                            self.limits.per_second
                        );
                    }
                    incoming.refuse();
                    continue;
                }
            }
            let director = self.clone();
            tokio::task::spawn_local(async move {
                if let Ok(connection) = incoming.await {
                    director.answer_one(connection).await;
                }
            });
        }
    }

    async fn answer_one(&self, connection: quinn::Connection) {
        let shown = connection
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|chain| chain.first().map(|certificate| certificate.to_vec()));
        let Some(asker) = shown.as_deref().and_then(|shown| self.asker(shown)) else {
            connection.close(UNAUTHORIZED.into(), b"a certificate is needed");
            return;
        };
        let asked = tokio::time::timeout(REQUEST_WAIT, async {
            let (send, mut recv) = connection.accept_bi().await.ok()?;
            recv.read_to_end(MAX_REQUEST).await.ok()?;
            Some(send)
        })
        .await;
        let Ok(Some(mut send)) = asked else {
            connection.close(0u32.into(), b"no request");
            return;
        };
        let turn = self.turn.get();
        self.turn.set(turn.wrapping_add(1));
        let time = self.clock.synchronised().then(now_ms);
        let text = answer(&self.plan.borrow(), asker, turn, time);
        if send.write_all(text.as_bytes()).await.is_ok() && send.finish().is_ok() {
            // The asker closes once it has read the answer.
            let _ = tokio::time::timeout(REQUEST_WAIT, connection.closed()).await;
        }
    }
}

/// The application close code for an asker that showed no certificate.
pub const UNAUTHORIZED: u32 = 0x1;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

/// The director's QUIC configuration: its own certificate, whatever
/// `credentials` hold at each handshake, so a renewed one is shown at once,
/// and a certificate required of every asker, from the working
/// issuer or, for a device or relay not yet enrolled, from the factory CA.
pub fn server_config(
    credentials: &moqt_quic::Credentials,
    issuer: CertificateDer<'static>,
    factory: CertificateDer<'static>,
) -> Result<quinn::ServerConfig, ConfigError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer)?;
    roots.add(factory)?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(credentials.server_resolver());
    tls.ticketer = credentials.ticketer();
    tls.alpn_protocols = vec![alpn()];
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(10))?))
        .max_concurrent_uni_streams(0u32.into())
        .max_concurrent_bidi_streams(1u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: &str = "
        valid-for 600
        regions eu-central eu-west us-east
        relay c1.core-relay.relay-net eu-central 203.0.113.10:17443 [2001:db8::a]:17443 core 2
        relay c2.core-relay.relay-net eu-central 203.0.113.11:17443
        relay k4.relay.relay-net eu-central [2001:db8::4]:17443 # IPv6 only
        relay c7.core-relay.relay-net eu-west 192.0.2.20:17443
        relay c9.core-relay.relay-net us-east 192.0.2.40:17443 [2001:db8:40::a]:17443
        enroll e1.enroll.relay-net 198.51.100.50:17443
        director d1.director.relay-net 203.0.113.2:17443 [2001:db8::2]:17443
    ";

    #[test]
    fn a_plan_is_read_with_both_kinds_of_address_and_cores() {
        let plan = Plan::read(PLAN).unwrap();
        assert_eq!(plan.valid_for, 600);
        assert_eq!(plan.relays.len(), 5);
        let c1 = &plan.relays[0].place;
        assert_eq!(c1.address, Some("203.0.113.10:17443".parse().unwrap()));
        assert_eq!(c1.address6, Some("[2001:db8::a]:17443".parse().unwrap()));
        assert_eq!(c1.core, Some(2));
        assert_eq!(plan.relays[2].place.address, None);
        assert_eq!(plan.directors.len(), 1);
    }

    #[test]
    fn a_wrong_plan_says_where() {
        for (text, said) in [
            ("regions a\nrelay x.relay.n a", "line 2"),
            (
                "regions a\nrelay x.relay.n b 192.0.2.1:1",
                "not in the regions",
            ),
            (
                "regions a\nrelay x.relay.n a 192.0.2.1:1 192.0.2.2:1",
                "two addresses",
            ),
            ("relay x.relay.n a 192.0.2.1:1", "no regions"),
            ("regions a\nwhatever", "line 2"),
        ] {
            let error = Plan::read(text).unwrap_err();
            assert!(error.contains(said), "{text:?}: {error}");
        }
    }

    #[test]
    fn askers_are_spread_over_the_home_region_and_failovers_come_from_others() {
        let plan = Plan::read(PLAN).unwrap();
        let names = |turn| {
            let text = answer(&plan, Asker::Enrolled, turn, None);
            ["c1.", "c2.", "k4."]
                .iter()
                .map(|name| text.find(name).unwrap())
                .collect::<Vec<_>>()
        };
        // Each turn starts one further along.
        let first = names(0);
        let second = names(1);
        assert!(first[0] < first[1] && first[1] < first[2], "{first:?}");
        assert!(second[1] < second[2] && second[2] < second[0], "{second:?}");
        let text = answer(&plan, Asker::Enrolled, 0, None);
        let failover = &text[text.find("\"failover\"").unwrap()..];
        assert!(failover.find("c7.").unwrap() < failover.find("c9.").unwrap());
    }

    #[test]
    fn strings_are_escaped() {
        let mut out = String::new();
        put_string(&mut out, "a\"b\\c\u{1}");
        assert_eq!(out, "\"a\\\"b\\\\c\\u0001\"");
    }
}
