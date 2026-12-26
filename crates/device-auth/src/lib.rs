//! Device certificates.
//!
//! A device proves who it is with a key pair: an ECDSA P-256 key made in
//! its secure hardware at provisioning, and a certificate the issuer signs
//! directly, whose subject common name is the device's name on the tree,
//! such as `xx/acme/site7/4711`. The relay's TLS configuration checks the
//! certificate against the issuer during the QUIC handshake
//! (`moqt_quic::device_server_config`); this crate then reads the device's
//! name from the checked certificate ([`device_name`], [`peer_device`]).
//! Reconnects to the same relay are resumed with TLS 1.3 tickets, and the
//! device's identity comes back with the ticket.
//!
//! Reading the name needs only the subject of a certificate `rustls` has
//! already verified, so a small DER reader does it ([`subject_common_name`])
//! instead of a general X.509 library.
//!
//! Servers carry their role in the same name:
//! `<name>.<role>[.<region>...].<network>`, such as `l3.relay.relay-net`
//! or `c1.core-relay.eu-central.relay-net`, readable with any certificate
//! tool. What each role may do is fixed in code where it is checked. Any
//! other name is a device's; the issuer never gives a device a name that
//! ends in the network's name (`relay-net` unless set, `set_network`).

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod pki;

use quinn::rustls::pki_types::CertificateDer;

/// The device's name from its certificate: the subject's common name.
pub fn device_name(certificate: &[u8]) -> Option<String> {
    subject_common_name(certificate)
}

/// The device's name on a connection, if the peer showed a certificate
/// that is valid now (see [`peer_identity`]).
pub fn peer_device(connection: &quinn::Connection) -> Option<String> {
    device_name(&peer_certificate(connection)?)
}

/// When the certificate the peer showed ends, as Unix seconds, if it is
/// valid now (see [`peer_identity`]): no connection may outlive it.
pub fn peer_not_after(connection: &quinn::Connection) -> Option<i64> {
    Some(validity(&peer_certificate(connection)?)?.1)
}

/// The certificate the peer showed, if it is valid now. The TLS
/// configuration verified it against the issuer at the full handshake. A
/// connection resumed with a TLS 1.3 ticket skips that check, and
/// its certificate comes back with the ticket, so its validity is checked
/// here as well: once expired, it names nobody, ticket or not. Short
/// lifetimes stand in for revocation lists, which holds only
/// if an expired certificate locks its holder out.
pub fn peer_certificate(connection: &quinn::Connection) -> Option<CertificateDer<'static>> {
    let shown = connection.peer_identity()?;
    let chain = shown.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let certificate = chain.first()?.clone();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let (not_before, not_after) = validity(&certificate)?;
    let now = i64::try_from(now).ok()?;
    (not_before..=not_after)
        .contains(&now)
        .then_some(certificate)
}

/// The network's name when none is set: this project's.
pub const DEFAULT_NETWORK: &str = "relay-net";

/// The one UDP port a device reaches us on: the relays, the
/// directors and the enrollment service each listen on it by default, at
/// addresses of their own, told apart by their protocol names.
pub const PORT: u16 = 17443;

static NETWORK: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Sets the network's name for this process: the last label of every
/// server's name, and the start of the other names on the wire (the lists
/// in relay certificates, the lookup and enrollment protocols). A
/// deployment sets its own; every program of one network must set the
/// same. Set once, at start: refused once the name has been set or read,
/// so a process never uses two.
pub fn set_network(name: &str) -> Result<(), String> {
    let valid = (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if !valid {
        return Err(format!(
            "{name:?} is no network name: 1 to 63 lower-case letters, digits and inner hyphens"
        ));
    }
    NETWORK
        .set(name.to_string())
        .map_err(|_| format!("the network name is {} already", network()))
}

/// What a program says when started without `--network`: a deployment
/// names its network, never takes the default by accident.
pub const NETWORK_NEEDED: &str =
    "--network NAME is needed: the network's name, the same for every program of one network";

/// The network's name: as set, or `DEFAULT_NETWORK`, as tests and
/// measuring tools use; the programs require it set.
pub fn network() -> &'static str {
    NETWORK.get_or_init(|| DEFAULT_NETWORK.to_string())
}

/// A protocol name on the wire (ALPN) of this network, such as
/// `relay-net-lookup-1`.
pub fn alpn(protocol: &str) -> Vec<u8> {
    format!("{}-{protocol}", network()).into_bytes()
}

/// What a relay below may serve, as its certificate says: patterns
/// on the name tree, each a URI in the certificate's Subject Alternative
/// Name, such as `relay-net-serves:*/acme/**`. A relay certificate
/// without them may serve nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// Names it may serve: devices in its location feed, and what it
    /// publishes, announces and subscribes to.
    pub serves: Vec<String>,
    /// Names it may only listen to: it may subscribe to them and
    /// fetch them, and nothing else.
    pub hears: Vec<String>,
    /// Relays it may carry below itself, by name.
    pub relays: Vec<String>,
}

/// A name a relay may serve, as a URI in its certificate:
/// `<network>-serves:PATTERN`.
pub fn serves_prefix() -> String {
    format!("{}-serves:", network())
}

/// A name a relay may only listen to, as a URI in its certificate:
/// `<network>-hears:PATTERN`.
pub fn hears_prefix() -> String {
    format!("{}-hears:", network())
}

/// A relay a relay may carry below itself, as a URI in its certificate:
/// `<network>-relays:PATTERN`.
pub fn relays_prefix() -> String {
    format!("{}-relays:", network())
}

/// What a certificate in DER form lets a relay serve; `None` for a
/// certificate that cannot be read. URIs of other kinds are ignored.
pub fn scope(certificate: &[u8]) -> Option<Scope> {
    let mut scope = Scope::default();
    let (serves, hears, relays) = (serves_prefix(), hears_prefix(), relays_prefix());
    for uri in subject_alt_uris(certificate)? {
        if let Some(pattern) = uri.strip_prefix(serves.as_str()) {
            scope.serves.push(pattern.to_string());
        } else if let Some(pattern) = uri.strip_prefix(hears.as_str()) {
            scope.hears.push(pattern.to_string());
        } else if let Some(pattern) = uri.strip_prefix(relays.as_str()) {
            scope.relays.push(pattern.to_string());
        }
    }
    Some(scope)
}

/// What the peer on a connection may serve, if it showed a certificate
/// that is valid now.
pub fn peer_scope(connection: &quinn::Connection) -> Option<Scope> {
    scope(&peer_certificate(connection)?)
}

/// What a server may be. What each may do is fixed in code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRole {
    /// Holds devices and links to other core relays; the only relay that
    /// pushes to the location servers and looks devices up.
    CoreRelay,
    /// A relay below another: access, aggregation or on-premises.
    Relay,
    LocationServer,
    CallServer,
    Director,
    /// The issuer service: enrollment and renewal of certificates for
    /// devices and relays.
    Enroll,
    /// The deployment automation: asks the issuer for enrollment codes
    /// for new servers, and nothing else.
    Provisioner,
}

impl ServerRole {
    const ALL: [ServerRole; 7] = [
        ServerRole::CoreRelay,
        ServerRole::Relay,
        ServerRole::LocationServer,
        ServerRole::CallServer,
        ServerRole::Director,
        ServerRole::Enroll,
        ServerRole::Provisioner,
    ];

    /// The role's label in a server's name.
    pub fn label(self) -> &'static str {
        match self {
            ServerRole::CoreRelay => "core-relay",
            ServerRole::Relay => "relay",
            ServerRole::LocationServer => "location-server",
            ServerRole::CallServer => "call-server",
            ServerRole::Director => "director",
            ServerRole::Enroll => "enroll",
            ServerRole::Provisioner => "provisioner",
        }
    }

    pub fn from_label(label: &str) -> Option<ServerRole> {
        ServerRole::ALL
            .into_iter()
            .find(|role| role.label() == label)
    }
}

/// Who a certificate names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A device, by its name on the tree.
    Device(String),
    /// A server, by its role and its name, such as `l3`.
    Server { role: ServerRole, name: String },
}

/// A server's certificate name: `<name>.<role>.<network>`, with region
/// labels between role and suffix if wanted.
pub fn server_name(role: ServerRole, name: &str) -> String {
    format!("{name}.{}.{}", role.label(), network())
}

/// Who a certificate's common name names. A name that ends in the server
/// suffix but is no well-formed server name names nobody.
pub fn identity_of_name(common_name: &str) -> Option<Identity> {
    identity_of(common_name.to_string())
}

fn identity_of(common_name: String) -> Option<Identity> {
    // A device's name, by far the most common, is never split up.
    let server = common_name
        .strip_suffix(network())
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
    if !server {
        return Some(Identity::Device(common_name));
    }
    let labels: Vec<&str> = common_name.split('.').collect();
    let [name, role, ..] = labels[..] else {
        return None;
    };
    if labels.len() < 3 || name.is_empty() || name.contains('/') {
        return None;
    }
    Some(Identity::Server {
        role: ServerRole::from_label(role)?,
        name: name.to_string(),
    })
}

/// Who a certificate in DER form names.
pub fn identity(certificate: &[u8]) -> Option<Identity> {
    identity_of(subject_common_name(certificate)?)
}

/// Who the peer on a connection is, if it showed a certificate that is
/// valid now. A resumed connection's certificate is checked here, as the
/// TLS check did not run again (see [`peer_certificate`]).
pub fn peer_identity(connection: &quinn::Connection) -> Option<Identity> {
    identity(&peer_certificate(connection)?)
}

/// When a certificate in DER form is valid, as Unix seconds: not before and
/// not after, both included (RFC 5280 4.1.2.5).
pub fn validity(certificate: &[u8]) -> Option<(i64, i64)> {
    let (SEQUENCE, certificate, _) = element(certificate)? else {
        return None;
    };
    let (SEQUENCE, mut tbs, _) = element(certificate)? else {
        return None;
    };
    if tbs.first() == Some(&VERSION) {
        tbs = element(tbs)?.2;
    }
    // Serial, signature algorithm, issuer.
    for _ in 0..3 {
        tbs = element(tbs)?.2;
    }
    let (SEQUENCE, validity, _) = element(tbs)? else {
        return None;
    };
    let (tag, text, rest) = element(validity)?;
    let not_before = asn1_time(tag, text)?;
    let (tag, text, _) = element(rest)?;
    Some((not_before, asn1_time(tag, text)?))
}

/// A UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) as
/// Unix seconds, in the forms RFC 5280 4.1.2.5 allows.
fn asn1_time(tag: u8, text: &[u8]) -> Option<i64> {
    let number = |at: usize, digits: usize| -> Option<i64> {
        let part = text.get(at..at + digits)?;
        part.iter().try_fold(0i64, |value, byte| {
            byte.is_ascii_digit()
                .then(|| value * 10 + i64::from(byte - b'0'))
        })
    };
    let (year, at) = match (tag, text.len()) {
        (UTC_TIME, 13) => {
            let year = number(0, 2)?;
            (if year >= 50 { 1900 + year } else { 2000 + year }, 2)
        }
        (GENERALIZED_TIME, 15) => (number(0, 4)?, 4),
        _ => return None,
    };
    if text.last() != Some(&b'Z') {
        return None;
    }
    let (month, day) = (number(at, 2)?, number(at + 2, 2)?);
    let (hour, minute, second) = (number(at + 4, 2)?, number(at + 6, 2)?, number(at + 8, 2)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days since 1970-01-01 of a date in the proleptic Gregorian calendar
/// (H. Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// One DER element: its tag, its contents and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = if first < 0x80 {
        usize::from(first)
    } else {
        let bytes = usize::from(first & 0x7F);
        if bytes == 0 || bytes > 4 || rest.len() < bytes {
            return None;
        }
        let mut length = 0usize;
        for &byte in &rest[..bytes] {
            length = (length << 8) | usize::from(byte);
        }
        rest = &rest[bytes..];
        length
    };
    if rest.len() < length {
        return None;
    }
    Some((tag, &rest[..length], &rest[length..]))
}

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const VERSION: u8 = 0xA0;
const UTF8_STRING: u8 = 0x0C;
const PRINTABLE_STRING: u8 = 0x13;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
/// 2.5.4.3, the common name.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// 2.5.29.17, the Subject Alternative Name.
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// The extensions of a certificate, `[3]` (RFC 5280, 4.1).
const EXTENSIONS: u8 = 0xA3;
const BOOLEAN: u8 = 0x01;
const OCTET_STRING: u8 = 0x04;
/// A URI among the alternative names, `[6]` IA5String (RFC 5280, 4.2.1.6).
const URI: u8 = 0x86;

/// The URIs among a certificate's Subject Alternative Names, in DER form:
/// tbsCertificate past its fields to the extensions, the alternative
/// names among them. `None` if it cannot be read; none if it has none.
pub fn subject_alt_uris(certificate: &[u8]) -> Option<Vec<String>> {
    let (SEQUENCE, certificate, _) = element(certificate)? else {
        return None;
    };
    let (SEQUENCE, mut tbs, _) = element(certificate)? else {
        return None;
    };
    if tbs.first() == Some(&VERSION) {
        tbs = element(tbs)?.2;
    }
    // Serial, signature algorithm, issuer, validity, subject, key.
    for _ in 0..6 {
        tbs = element(tbs)?.2;
    }
    let mut uris = Vec::new();
    // Then the unique identifiers, if any, and the extensions.
    while !tbs.is_empty() {
        let (tag, contents, rest) = element(tbs)?;
        tbs = rest;
        if tag != EXTENSIONS {
            continue;
        }
        let (SEQUENCE, mut extensions, _) = element(contents)? else {
            return None;
        };
        while !extensions.is_empty() {
            let (SEQUENCE, extension, rest) = element(extensions)? else {
                return None;
            };
            extensions = rest;
            let (OID, oid, mut value) = element(extension)? else {
                return None;
            };
            if oid != SUBJECT_ALT_NAME {
                continue;
            }
            if value.first() == Some(&BOOLEAN) {
                value = element(value)?.2;
            }
            let (OCTET_STRING, names, _) = element(value)? else {
                return None;
            };
            let (SEQUENCE, mut names, _) = element(names)? else {
                return None;
            };
            while !names.is_empty() {
                let (tag, name, rest) = element(names)?;
                names = rest;
                if tag == URI {
                    uris.push(String::from_utf8(name.to_vec()).ok()?);
                }
            }
        }
    }
    Some(uris)
}

/// The subject's common name from a certificate in DER form: Certificate,
/// then tbsCertificate, past version, serial, signature algorithm, issuer
/// and validity, to the subject's attributes (RFC 5280, 4.1).
pub fn subject_common_name(certificate: &[u8]) -> Option<String> {
    let (SEQUENCE, certificate, _) = element(certificate)? else {
        return None;
    };
    let (SEQUENCE, mut tbs, _) = element(certificate)? else {
        return None;
    };
    if tbs.first() == Some(&VERSION) {
        tbs = element(tbs)?.2;
    }
    // Serial, signature algorithm, issuer, validity.
    for _ in 0..4 {
        tbs = element(tbs)?.2;
    }
    let (SEQUENCE, mut subject, _) = element(tbs)? else {
        return None;
    };
    let mut found = None;
    while !subject.is_empty() {
        let (SET, mut set, rest) = element(subject)? else {
            return None;
        };
        subject = rest;
        while !set.is_empty() {
            let (SEQUENCE, attribute, rest) = element(set)? else {
                return None;
            };
            set = rest;
            let (OID, oid, value) = element(attribute)? else {
                return None;
            };
            if oid != COMMON_NAME {
                continue;
            }
            let (UTF8_STRING | PRINTABLE_STRING, text, _) = element(value)? else {
                return None;
            };
            // A certificate with two common names names no device.
            if found.is_some() {
                return None;
            }
            found = Some(String::from_utf8(text.to_vec()).ok()?);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_read_as_unix_seconds() {
        assert_eq!(asn1_time(UTC_TIME, b"700101000000Z"), Some(0));
        assert_eq!(asn1_time(UTC_TIME, b"491231235959Z"), Some(2_524_607_999));
        assert_eq!(asn1_time(UTC_TIME, b"500101000000Z"), Some(-631_152_000));
        assert_eq!(asn1_time(UTC_TIME, b"000229120000Z"), Some(951_825_600));
        assert_eq!(
            asn1_time(GENERALIZED_TIME, b"20261114183000Z"),
            Some(1_794_681_000)
        );
        assert_eq!(
            asn1_time(GENERALIZED_TIME, b"40960101000000Z"),
            Some(67_090_118_400)
        );
        // Not in a form RFC 5280 allows.
        assert_eq!(asn1_time(UTC_TIME, b"2611141830Z"), None);
        assert_eq!(asn1_time(UTC_TIME, b"261114183000+0100"), None);
        assert_eq!(asn1_time(UTC_TIME, b"261314183000Z"), None);
        assert_eq!(asn1_time(GENERALIZED_TIME, b"261114183000Z"), None);
    }

    #[test]
    fn validity_is_read_from_a_real_certificate() {
        let issuer = pki::Issuer::new("test issuer").unwrap();
        let until = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_681_000);
        let leaf = issuer.client_until("xx/acme/4711", until).unwrap();
        let (not_before, not_after) = validity(&leaf.certificate).unwrap();
        assert_eq!(not_after, 1_794_681_000);
        assert!(not_before < not_after);
    }

    #[test]
    fn the_name_is_read_from_a_real_certificate() {
        let issuer = pki::Issuer::new("test issuer").unwrap();
        for name in ["xx/acme/site7/4711", "x", &"a/".repeat(200)] {
            let leaf = issuer.client(name).unwrap();
            assert_eq!(device_name(&leaf.certificate).as_deref(), Some(name));
        }
        // The issuer's own certificate names the issuer.
        assert_eq!(
            device_name(&issuer.certificate()).as_deref(),
            Some("test issuer")
        );
    }

    #[test]
    fn servers_are_named_by_role_and_devices_by_anything_else() {
        let issuer = pki::Issuer::new("test issuer").unwrap();
        let relay = issuer
            .server_role(ServerRole::Relay, "l3", "localhost")
            .unwrap();
        assert_eq!(
            identity(&relay.certificate),
            Some(Identity::Server {
                role: ServerRole::Relay,
                name: "l3".into()
            })
        );
        assert_eq!(
            identity_of_name("c1.core-relay.eu-central.relay-net"),
            Some(Identity::Server {
                role: ServerRole::CoreRelay,
                name: "c1".into()
            })
        );
        assert_eq!(
            identity_of_name("xx/acme/site7/4711"),
            Some(Identity::Device("xx/acme/site7/4711".into()))
        );
        // Server-like names that are not well formed name nobody.
        for broken in [
            "relay-net",
            "relay.relay-net",
            ".relay.relay-net",
            "l3.king.relay-net",
            "xx/acme.relay.relay-net",
        ] {
            assert_eq!(identity_of_name(broken), None, "{broken}");
        }
        for role in ServerRole::ALL {
            let name = server_name(role, "x1");
            assert_eq!(
                identity_of_name(&name),
                Some(Identity::Server {
                    role,
                    name: "x1".into()
                })
            );
        }
    }

    /// Measurement, not run by default: reading a device's name, and who a
    /// certificate names, per certificate. `cargo test --release -p
    /// device-auth -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_reading_names() {
        let issuer = pki::Issuer::new("test issuer").unwrap();
        let device = issuer.client("xx/acme/site7/4711").unwrap().certificate;
        let relay = issuer
            .server_role(ServerRole::Relay, "l3", "localhost")
            .unwrap()
            .certificate;
        let rounds = 1_000_000u32;
        let time = |read: &dyn Fn() -> bool| {
            let started = std::time::Instant::now();
            for _ in 0..rounds {
                assert!(std::hint::black_box(read()));
            }
            started.elapsed().as_secs_f64() * 1e9 / f64::from(rounds)
        };
        println!(
            "RESULT device_name_ns={:.0} identity_device_ns={:.0} identity_relay_ns={:.0}",
            time(&|| device_name(std::hint::black_box(&device)).is_some()),
            time(&|| identity(std::hint::black_box(&device)).is_some()),
            time(&|| identity(std::hint::black_box(&relay)).is_some()),
        );
    }

    #[test]
    fn broken_input_names_nothing() {
        let issuer = pki::Issuer::new("test issuer").unwrap();
        let leaf = issuer.client("xx/acme/site7/4711").unwrap();
        let der = leaf.certificate.to_vec();
        for cut in 0..der.len() {
            // Cut short, every prefix either names nothing or, past the
            // subject, still the right device.
            let name = device_name(&der[..cut]);
            assert!(name.is_none() || name.as_deref() == Some("xx/acme/site7/4711"));
        }
        assert_eq!(device_name(&[]), None);
        assert_eq!(device_name(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), None);
    }

    #[test]
    fn what_a_relay_may_serve_is_read_from_its_certificate() {
        let issuer = pki::Issuer::new("test issuer").unwrap();
        let host = server_name(ServerRole::Relay, "l3");
        let leaf = issuer
            .relay_serving("l3", &host, &["*/acme/**", "xx/globex/**"], &["l3a"])
            .unwrap();
        let der = leaf.certificate.to_vec();
        assert_eq!(
            scope(&der),
            Some(Scope {
                serves: vec!["*/acme/**".to_string(), "xx/globex/**".to_string()],
                hears: Vec::new(),
                relays: vec!["l3a".to_string()],
            })
        );
        // Still the relay it names, by role and name.
        assert_eq!(
            identity(&der),
            Some(Identity::Server {
                role: ServerRole::Relay,
                name: "l3".to_string()
            })
        );
        // A list only for listening is read apart from the others.
        let listening = Scope {
            serves: vec!["*/acme/**".to_string()],
            hears: vec!["fw/**".to_string()],
            relays: Vec::new(),
        };
        let leaf = issuer.relay_scoped("l5", &host, &listening, None).unwrap();
        assert_eq!(scope(&leaf.certificate), Some(listening));
        // A certificate without lists may serve nothing.
        let plain = issuer.server_role(ServerRole::Relay, "l4", "l4.relay.relay-net");
        assert_eq!(scope(&plain.unwrap().certificate), Some(Scope::default()));
        // Cut short anywhere, a certificate never grants more than it says.
        for cut in 0..der.len() {
            if let Some(read) = scope(&der[..cut]) {
                assert!(read.serves.len() <= 2 && read.relays.len() <= 1);
                for pattern in &read.serves {
                    assert!(["*/acme/**", "xx/globex/**"].contains(&pattern.as_str()));
                }
            }
        }
    }
}
