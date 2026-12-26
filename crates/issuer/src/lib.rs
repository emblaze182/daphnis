//! The certificate issuer for devices and relays.
//!
//! Two authorities. A factory CA, kept offline, signs one long-lived birth
//! certificate per device or relay shipped to a site, named by its serial.
//! The working issuer signs the short-lived certificates that relays check,
//! and is never rotated on purpose: a spare stands by only for the
//! worst case, a stolen issuer key.
//!
//! This crate has the working issuer's checks and signing, and the init
//! method: a device or relay with no valid certificate connects
//! to the enrollment service directly over QUIC, shows its birth
//! certificate and sends a request for a key it made itself; it gets a
//! certificate for the name its serial maps to, and no other; the direct
//! service accepts birth certificates only.
//!
//! Renewal with the current certificate goes over MoQT through the relays:
//! the requester publishes its request on `<namespace>/cert-request`
//! and waits on `<namespace>/cert` for the answer. The request proves the
//! current key itself: it comes in an envelope with the
//! current certificate and a signature with its key
//! (`moqt_location::envelope`), as the namespace alone would let a relay
//! below ask for any device it serves. The issuer service watches its prefixes for those tracks alone
//! at every core relay of its region (`serve_renewals`);
//! `renew_over` is the requester's side.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod renew;
pub mod status;
pub use renew::{name_of, renew_over, serve_renewals, watch_relay, RELAY_NAMESPACE};

use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams, DnType,
    DnValue, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, SanType,
};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use x509_parser::prelude::FromDer;

/// The protocol name of the direct enrollment (ALPN):
/// `<network>-enroll-1` (`device_auth::set_network`).
pub fn alpn() -> Vec<u8> {
    moqt_location::enroll::alpn()
}

/// The largest certificate request taken.
const MAX_REQUEST: usize = 4096;

/// An authority: the working issuer, or the factory CA.
pub struct Authority {
    /// Rebuilt from the stored certificate, for signing: the same name and
    /// key, so what it signs verifies against the stored one.
    certificate: Certificate,
    key: KeyPair,
    /// The certificate as stored and handed out.
    der: Vec<u8>,
}

impl Authority {
    /// Loads the authority from `<dir>/<stem>.der` and `<dir>/<stem>.key.pem`,
    /// or makes it there with `name` and a lifetime of `years` if neither
    /// file is there. One without the other is an error: a new authority
    /// would replace a key or a certificate that everything given out hangs
    /// on. The key file is written readable by its owner only.
    pub fn load_or_make(dir: &Path, stem: &str, name: &str, years: i64) -> std::io::Result<Self> {
        let der_path = dir.join(format!("{stem}.der"));
        let key_path = dir.join(format!("{stem}.key.pem"));
        let there = der_path.try_exists()?;
        if there != key_path.try_exists()? {
            let (missing, kept) = if there {
                (&key_path, &der_path)
            } else {
                (&der_path, &key_path)
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "{} is missing, though {} is there: put it back from the backup, \
                     or move the other away as well for a new authority",
                    missing.display(),
                    kept.display()
                ),
            ));
        }
        if there {
            let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?).map_err(invalid)?;
            let der = fs::read(&der_path)?;
            let params = CertificateParams::from_ca_cert_der(&CertificateDer::from(der.clone()))
                .map_err(invalid)?;
            let certificate = params.self_signed(&key).map_err(invalid)?;
            return Ok(Authority {
                certificate,
                key,
                der,
            });
        }
        let authority = Authority::new(name, years).map_err(invalid)?;
        fs::create_dir_all(dir)?;
        fs::write(&der_path, authority.der())?;
        write_private(&key_path, authority.key.serialize_pem().as_bytes())?;
        Ok(authority)
    }

    /// A new authority, kept in memory, as for tests.
    pub fn new(name: &str, years: i64) -> Result<Self, rcgen::Error> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.distinguished_name.push(DnType::CommonName, name);
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(365 * years);
        let certificate = params.self_signed(&key)?;
        let der = certificate.der().to_vec();
        Ok(Authority {
            certificate,
            key,
            der,
        })
    }

    /// The authority's certificate, which the other side trusts.
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// A birth certificate for `serial` (the factory tool): long-lived, its
    /// common name the serial, and the chip's unique ID, if given, as its
    /// X.520 serialNumber (2.5.4.5). Returns it with its private key
    /// (PKCS#8), which goes to the device or relay and nowhere else.
    pub fn birth_certificate(
        &self,
        serial: &str,
        unique_id: Option<&str>,
        years: i64,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        if !serial_ok(serial) {
            return Err(format!(
                "{serial:?} is no serial: 1 to 64 lower-case letters and digits"
            ));
        }
        let key = KeyPair::generate().map_err(|error| error.to_string())?;
        let mut params =
            CertificateParams::new(Vec::<String>::new()).map_err(|error| error.to_string())?;
        params.distinguished_name.push(DnType::CommonName, serial);
        if let Some(unique_id) = unique_id {
            let value = unique_id
                .try_into()
                .map_err(|_| "unique ID not printable".to_string())?;
            params.distinguished_name.push(
                DnType::CustomDnType(vec![2, 5, 4, 5]),
                DnValue::PrintableString(value),
            );
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + time::Duration::days(365 * years);
        let certificate = params
            .signed_by(&key, &self.certificate, &self.key)
            .map_err(|error| error.to_string())?;
        Ok((certificate.der().to_vec(), key.serialize_der()))
    }

    /// A server certificate from this authority: `<name>.<role>.<network>`,
    /// as its name and among its DNS names, and the DNS names given.
    pub fn server_certificate(
        &self,
        role: device_auth::ServerRole,
        name: &str,
        hosts: &[String],
        days: i64,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
        self.server_certificate_for(role, name, hosts, time::Duration::days(days))
    }

    /// A server certificate as `server_certificate` makes it, valid for
    /// `lifetime` from now.
    fn server_certificate_for(
        &self,
        role: device_auth::ServerRole,
        name: &str,
        hosts: &[String],
        lifetime: time::Duration,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let common_name = device_auth::server_name(role, name);
        params.subject_alt_names = server_dns_names(&common_name, hosts)?;
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        // Server and client: the issuer service is a server to the devices
        // it enrolls and a client of the relays it watches.
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.not_before = OffsetDateTime::now_utc() - time::Duration::days(1);
        params.not_after = OffsetDateTime::now_utc() + lifetime;
        let certificate = params.signed_by(&key, &self.certificate, &self.key)?;
        Ok((
            certificate.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        ))
    }
}

/// The DNS names of a server's certificate: its full name, by which the
/// network's own ends reach it, then `hosts`, each once.
fn server_dns_names(full_name: &str, hosts: &[String]) -> Result<Vec<SanType>, rcgen::Error> {
    let mut names = vec![SanType::DnsName(full_name.try_into()?)];
    for host in hosts {
        let host = SanType::DnsName(host.as_str().try_into()?);
        if !names.contains(&host) {
            names.push(host);
        }
    }
    Ok(names)
}

fn invalid(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
}

/// Writes a file only its owner may read.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)
}

/// A serial: what a birth certificate is named by. 1 to 64 lower-case
/// letters and digits, such as a device's Ethernet MAC in hex.
pub fn serial_ok(serial: &str) -> bool {
    (1..=64).contains(&serial.len())
        && serial
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_lowercase())
}

/// What the issuer gives, and to whom.
pub struct Rules {
    /// The name a serial gets: `{serial}` stands for it, such as
    /// `xx/acme/{serial}`.
    pub birth_name: String,
    /// How long a certificate lives (30 days for devices).
    pub lifetime: Duration,
    /// The same name enrolled from another place within this time: a
    /// clone, refused and reported.
    pub clone_window: Duration,
    /// How long a local relay's certificate lives (30 days, as
    /// it can be cut off from the core for long).
    pub relay_lifetime: Duration,
    /// How long the certificate of a core relay, or of a relay that carries
    /// relays below (a concentrator), lives (7 days for now,
    /// configured).
    pub server_lifetime: Duration,
    /// How long the door's own certificate lives (30 days, as
    /// other servers'). The door makes a new one after half of it
    /// (`keep_door`).
    pub door_lifetime: Duration,
    /// How long an enrollment code is valid (minutes).
    pub code_validity: Duration,
    /// The door's limits: connections a minute from one address,
    /// room for a site's devices behind one address, and a second in all.
    pub door_per_address: u32,
    pub door_per_second: u32,
    /// The key exchanges the door takes, as a relay does: the hybrid
    /// and P-256 until every device has moved.
    pub door_key_exchange: moqt_quic::KeyExchange,
}

impl Default for Rules {
    fn default() -> Rules {
        Rules {
            birth_name: "{serial}".to_string(),
            lifetime: Duration::from_secs(30 * 24 * 3600),
            clone_window: Duration::from_secs(600),
            relay_lifetime: Duration::from_secs(30 * 24 * 3600),
            server_lifetime: Duration::from_secs(7 * 24 * 3600),
            door_lifetime: Duration::from_secs(30 * 24 * 3600),
            code_validity: Duration::from_secs(15 * 60),
            door_per_address: 30,
            door_per_second: 100,
            door_key_exchange: moqt_quic::KeyExchange::HybridOrP256,
        }
    }
}

/// A certificate given out.
#[derive(Debug, Clone)]
pub struct Issued {
    pub certificate: Vec<u8>,
    pub name: String,
    pub not_after: OffsetDateTime,
}

/// The issuer: the working issuer, the factory CA's certificate (its key
/// stays offline), the rules, and a directory with the list of serials
/// and names never given a certificate again (`blocked.txt`, one per line,
/// `#` for comments, read on every request) and the log of every
/// certificate given (`enrolled.log`).
pub struct Enrollment {
    issuer: Authority,
    factory: Vec<u8>,
    rules: Rules,
    dir: PathBuf,
    /// Each name's last birth enrollment: when, and from which address.
    recent: Mutex<HashMap<String, (Instant, String)>>,
    /// Each name's last renewal: when, and through which relay. Apart from
    /// births, as the places are of another kind.
    renewed: Mutex<HashMap<String, (Instant, String)>>,
    /// Each name's last key given a certificate, so a renewal needs a new
    /// one. In memory: after a restart, the first renewal of a name is not
    /// checked against its key.
    keys: Mutex<HashMap<String, Vec<u8>>>,
    /// The renewal requests heard lately, by their SHA-256, and when.
    heard: Mutex<HashMap<[u8; 32], Instant>>,
    /// Signs enrollment codes: kept in `codes.key`, made there on
    /// first start.
    code_key: ring::hmac::Key,
    /// The numbers of codes used, until they expire.
    used: Mutex<HashMap<String, i64>>,
    /// When the last alert of a block list that cannot be read was raised;
    /// none since it was last read.
    list_unread: Mutex<Option<Instant>>,
    /// The door's counts against its limits (`moqt_quic::gate`).
    gate: Mutex<moqt_quic::gate::Gate>,
    /// The door's handshakes since the start, by the key exchange they
    /// chose.
    pub handshakes: moqt_quic::KeyExchangeCounts,
}

/// The shortest time between two renewals of one name.
const RENEW_MIN: Duration = Duration::from_secs(60);

/// How long after an alert that the block list cannot be read the next one
/// comes, while it stays so: every device that asks is refused then, and
/// asks again.
const LIST_ALERT_AGAIN: Duration = Duration::from_secs(3600);

impl Enrollment {
    pub fn new(issuer: Authority, factory: Vec<u8>, rules: Rules, dir: PathBuf) -> Enrollment {
        let gate = moqt_quic::gate::Gate::new(rules.door_per_address, rules.door_per_second);
        Enrollment {
            issuer,
            factory,
            rules,
            recent: Mutex::new(HashMap::new()),
            renewed: Mutex::new(HashMap::new()),
            keys: Mutex::new(HashMap::new()),
            heard: Mutex::new(HashMap::new()),
            code_key: code_key(&dir),
            used: Mutex::new(HashMap::new()),
            list_unread: Mutex::new(None),
            gate: Mutex::new(gate),
            handshakes: moqt_quic::KeyExchangeCounts::default(),
            dir,
        }
    }

    /// Whether the door takes one more connection from `from`, by its
    /// limits; counted before any handshake work.
    pub fn admit(&self, from: std::net::IpAddr) -> bool {
        let said = self
            .gate
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .admit(from);
        match said {
            moqt_quic::gate::Admit::Yes => true,
            moqt_quic::gate::Admit::AddressFull { first } => {
                if first {
                    moqt_quic::esay!(
                        "enrollment door: {from} is at its limit of {} a minute",
                        self.rules.door_per_address
                    );
                }
                false
            }
            moqt_quic::gate::Admit::TotalFull { report } => {
                if report {
                    status::alert(
                        &self.dir,
                        &format!(
                            "the enrollment door is at its limit of {} connections a second",
                            self.rules.door_per_second
                        ),
                    );
                }
                false
            }
        }
    }

    pub fn issuer(&self) -> &Authority {
        &self.issuer
    }

    pub fn factory(&self) -> &[u8] {
        &self.factory
    }

    /// The init method: `shown` is the birth certificate the
    /// requester authenticated with, its chain to the factory CA and its
    /// key checked by TLS; `request` its PKCS#10 request for a new key;
    /// `place` where it came from, for the clone check. Gives a
    /// certificate for the name its serial maps to, and no other.
    pub fn birth(&self, shown: &[u8], request: &[u8], place: &str) -> Result<Issued, String> {
        let (_, certificate) =
            x509_parser::parse_x509_certificate(shown).map_err(|_| "certificate unreadable")?;
        if certificate.issuer().as_raw() != subject_raw(&self.factory) {
            return Err("not a birth certificate from our factory CA".into());
        }
        let serial = common_name(certificate.subject());
        if !serial_ok(&serial) {
            return Err(format!("birth certificate with a bad serial {serial:?}"));
        }
        let name = self.rules.birth_name.replace("{serial}", &serial);
        self.not_blocked(&serial, &name)?;
        let shown_key = certificate.public_key().subject_public_key.data.to_vec();
        let (asked, key) = self.checked_request(request, &shown_key)?;
        if asked != name {
            return Err(format!("asked for {asked:?}, may only have {name:?}"));
        }
        self.not_a_clone(&self.recent, &name, place)?;
        self.sign(request, &name, key, "birth", place)
    }

    /// Whether this very request was heard already, by another way, in the
    /// time a requester waits for its answer. It has that answer coming: a
    /// second one could only refuse the key just given a certificate, and
    /// might arrive first.
    fn heard_before(&self, envelope: &[u8]) -> bool {
        let digest = ring::digest::digest(&ring::digest::SHA256, envelope);
        let digest: [u8; 32] = digest.as_ref().try_into().expect("32 bytes");
        let mut heard = self
            .heard
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        heard.retain(|_, at| now.duration_since(*at) < moqt_location::renewal::WAIT);
        heard.insert(digest, now).is_some()
    }

    /// Renewal over MoQT: `name` is the namespace the request came
    /// from; `envelope` the request with the proof of the current key
    /// ([`Enrollment::proven`]); `place` the core relay it came
    /// through, for the clone check. Only names a serial maps to are
    /// renewed, so no one gets a name below its own; the request must ask
    /// for that name, with a key not given a certificate before, and at
    /// most once a minute.
    pub fn renew(&self, name: &str, envelope: &[u8], place: &str) -> Result<Issued, String> {
        let Some(serial) = self.serial_of(name) else {
            return Err(format!("{name:?} is no name this issuer renews"));
        };
        self.not_blocked(serial, name)?;
        let request = self.proven(envelope, name)?;
        let last_key = self
            .keys
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(name)
            .cloned()
            .unwrap_or_default();
        let (asked, key) = self.checked_request(request, &last_key)?;
        if asked != name {
            return Err(format!("asked for {asked:?}, may only have {name:?}"));
        }
        self.not_too_soon(name, place)?;
        // Through another relay within the window: a clone, reported.
        self.not_a_clone(&self.renewed, name, place)?;
        self.sign(request, name, key, "renewal", place)
    }

    /// A server's first certificate, as the PKI tool makes it: its role and name, its DNS names, and for a relay
    /// what it may serve and which relays it may carry below.
    /// Recorded, so that its renewals give it the same. Returns the
    /// certificate and its key (PKCS#8), both in DER form.
    pub fn issue_server(
        &self,
        role: device_auth::ServerRole,
        name: &str,
        hosts: &[String],
        serves: &[String],
        relays: &[String],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        self.issue_entry(&Entry {
            role,
            name: name.to_string(),
            hosts: hosts.to_vec(),
            serves: serves.to_vec(),
            hears: Vec::new(),
            relays: relays.to_vec(),
        })
    }

    /// A server's first certificate as `issue_server` makes it, from an
    /// entry as the inventory has them: with what a relay may only listen
    /// to as well.
    pub fn issue_entry(&self, entry: &Entry) -> Result<(Vec<u8>, Vec<u8>), String> {
        let (role, name) = (entry.role, entry.name.as_str());
        let record = self.server_record(role, name)?;
        let key = KeyPair::generate().map_err(|error| error.to_string())?;
        let (params, not_after) = self.server_params(entry)?;
        let certificate = params
            .signed_by(&key, &self.issuer.certificate, &self.issuer.key)
            .map_err(|error| error.to_string())?;
        let der = certificate.der().to_vec();
        write_record(&record, &der)?;
        let common_name = device_auth::server_name(role, name);
        let key_raw = key.public_key_raw().to_vec();
        self.note(&common_name, key_raw, "first", "the PKI tool", not_after);
        Ok((der, key.serialize_der()))
    }

    /// What a server's certificate says, from its entry: its role and
    /// name, DNS names (its full name among them) and lists, valid from an
    /// hour ago for its role's lifetime. Only servers that renew themselves
    /// over MoQT.
    fn server_params(&self, entry: &Entry) -> Result<(CertificateParams, OffsetDateTime), String> {
        if !moqt_location::renewal::renews_over_moqt(entry.role) {
            return Err(format!(
                "a {} does not renew over MoQT, so it gets no certificate here",
                entry.role.label()
            ));
        }
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        let common_name = device_auth::server_name(entry.role, &entry.name);
        params
            .distinguished_name
            .push(DnType::CommonName, common_name.as_str());
        let mut names = server_dns_names(&common_name, &entry.hosts)
            .map_err(|error| format!("no DNS name: {error}"))?;
        let listed = |prefix: String, patterns: &[String]| -> Vec<String> {
            patterns
                .iter()
                .map(|pattern| format!("{prefix}{pattern}"))
                .collect()
        };
        let mut uris = listed(device_auth::serves_prefix(), &entry.serves);
        uris.extend(listed(device_auth::hears_prefix(), &entry.hears));
        uris.extend(listed(device_auth::relays_prefix(), &entry.relays));
        for uri in uris {
            names.push(SanType::URI(
                uri.clone()
                    .try_into()
                    .map_err(|_| format!("bad URI {uri:?}"))?,
            ));
        }
        params.subject_alt_names = names;
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        let not_after = now + self.relay_lifetime(entry.role, !entry.relays.is_empty());
        params.not_after = not_after;
        Ok((params, not_after))
    }

    /// The inventory's entry for a server (`inventory.txt`, read at every
    /// use): what its certificate is to say.
    pub fn entry(&self, role: device_auth::ServerRole, name: &str) -> Result<Entry, String> {
        self.listed(role, name)?.ok_or_else(|| {
            format!(
                "{} is not in the inventory",
                device_auth::server_name(role, name)
            )
        })
    }

    /// The inventory's entry for a server, if it has one; an error only
    /// when the inventory cannot be read. One that is not there is empty.
    fn listed(&self, role: device_auth::ServerRole, name: &str) -> Result<Option<Entry>, String> {
        let text = status::read_optional(&self.dir.join("inventory.txt"))?;
        Ok(read_inventory(&text)?
            .into_iter()
            .find(|entry| entry.role == role && entry.name == name))
    }

    /// An enrollment code for a new server: bound to its role and
    /// name, which must be in the inventory, valid for `code_validity`,
    /// used once. Signed with the issuer's code key (`codes.key`), so the
    /// issuer keeps nothing for it but, once used, its number until it
    /// expires.
    pub fn enrollment_code(
        &self,
        role: device_auth::ServerRole,
        name: &str,
    ) -> Result<String, String> {
        self.entry(role, name)?;
        let expires = OffsetDateTime::now_utc().unix_timestamp()
            + i64::try_from(self.rules.code_validity.as_secs()).unwrap_or(i64::MAX / 2);
        let mut nonce = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .map_err(|_| "no randomness")?;
        let body = format!("{}:{name}:{expires}:{}", role.label(), hex(&nonce));
        let tag = ring::hmac::sign(&self.code_key, body.as_bytes());
        Ok(format!("{body}:{}", hex(tag.as_ref())))
    }

    /// Enrollment with a code: a new server, with no certificate
    /// yet, sends a code and a request for the key it made itself, and
    /// gets the certificate its inventory entry says, for that key. The
    /// request must ask for the server's name. A code is taken once,
    /// before it expires.
    pub fn enroll_with_code(
        &self,
        code: &str,
        request: &[u8],
        place: &str,
    ) -> Result<Issued, String> {
        let fields: Vec<&str> = code.trim().split(':').collect();
        let [label, name, expires, nonce, tag] = fields[..] else {
            return Err("not a code".into());
        };
        let body = format!("{label}:{name}:{expires}:{nonce}");
        let tag = unhex(tag).ok_or("not a code")?;
        // Checked in constant time.
        if ring::hmac::verify(&self.code_key, body.as_bytes(), &tag).is_err() {
            return Err("not a code of this issuer".into());
        }
        let expires: i64 = expires.parse().map_err(|_| "not a code")?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if now > expires {
            return Err("code expired".into());
        }
        let role = device_auth::ServerRole::from_label(label).ok_or("not a code")?;
        let entry = self.entry(role, name)?;
        let common_name = device_auth::server_name(role, name);
        self.not_blocked(name, &common_name)?;
        let (asked, key) = self.checked_request(request, &[])?;
        if asked != common_name {
            return Err(format!(
                "asked for {asked:?}, may only have {common_name:?}"
            ));
        }
        {
            let mut used = self
                .used
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            used.retain(|_, until| *until >= now);
            if used.insert(nonce.to_string(), expires).is_some() {
                status::alert(
                    &self.dir,
                    &format!("code for {common_name} used again, from {place}"),
                );
                return Err("code used already".into());
            }
        }
        let (params, not_after) = self.server_params(&entry)?;
        let der = request.to_vec().into();
        let mut request = CertificateSigningRequestParams::from_der(&der)
            .map_err(|error| format!("bad request: {error}"))?;
        request.params = params;
        let certificate = request
            .signed_by(&self.issuer.certificate, &self.issuer.key)
            .map_err(|error| format!("signing: {error}"))?;
        let der = certificate.der().to_vec();
        write_record(&self.server_record(role, name)?, &der)?;
        self.note(&common_name, key, "code enrollment", place, not_after);
        Ok(Issued {
            certificate: der,
            name: common_name,
            not_after,
        })
    }

    /// A server's renewal over MoQT: `role` and `name` come
    /// from the namespace the request came from, `.relay/<role>/<name>`;
    /// `envelope` is the request with the proof of the current key
    /// ([`Enrollment::proven`]); `place` the relay it came through, for the
    /// clone check. The new certificate says
    /// what the server's line in the inventory says now or, for a
    /// server with no line, what the last one this issuer gave it said:
    /// its role, names and what it may serve, for the key in the request;
    /// the request only brings the key, which must be new, and asks for
    /// the server's name.
    /// At most once a minute. A server this issuer never gave a
    /// certificate is refused.
    pub fn renew_server(
        &self,
        role: device_auth::ServerRole,
        name: &str,
        envelope: &[u8],
        place: &str,
    ) -> Result<Issued, String> {
        use device_auth::Identity;
        let record = self.server_record(role, name)?;
        let last =
            fs::read(&record).map_err(|_| format!("no {} {name:?} known here", role.label()))?;
        let (_, parsed) =
            x509_parser::parse_x509_certificate(&last).map_err(|_| "record unreadable")?;
        let common_name = common_name(parsed.subject());
        match device_auth::identity_of_name(&common_name) {
            Some(Identity::Server {
                role: recorded,
                name: named,
            }) if named == name && recorded == role => {}
            _ => return Err(format!("the record of {name:?} is no {}'s", role.label())),
        }
        self.not_blocked(name, &common_name)?;
        let request = self.proven(envelope, &common_name)?;
        let last_key = parsed.public_key().subject_public_key.data.to_vec();
        let (asked, key) = self.checked_request(request, &last_key)?;
        if asked != common_name {
            return Err(format!(
                "asked for {asked:?}, may only have {common_name:?}"
            ));
        }
        self.not_too_soon(&common_name, place)?;
        self.not_a_clone(&self.renewed, &common_name, place)?;
        // What the inventory says now, for a server with a line there,
        // so that a changed line reaches a running server. An
        // inventory that cannot be read gives nothing: what the
        // certificate is to say is then not known.
        let listed = self.listed(role, name).map_err(|error| {
            status::alert(
                &self.dir,
                &format!("no renewal for {common_name}: the inventory cannot be read, {error}"),
            );
            error
        })?;
        let der = request.to_vec().into();
        let mut request = CertificateSigningRequestParams::from_der(&der)
            .map_err(|error| format!("bad request: {error}"))?;
        let (params, not_after) = match listed {
            Some(entry) => self.server_params(&entry)?,
            // No line: what its last certificate said.
            None => {
                let carries =
                    device_auth::scope(&last).is_some_and(|scope| !scope.relays.is_empty());
                let lifetime = self.relay_lifetime(role, carries);
                let mut params = CertificateParams::from_ca_cert_der(&CertificateDer::from(last))
                    .map_err(|error| format!("record: {error}"))?;
                // A certificate from before the issuer added the full name.
                let full_name = server_dns_names(&common_name, &[])
                    .map_err(|error| format!("record: {error}"))?;
                if !params.subject_alt_names.contains(&full_name[0]) {
                    params.subject_alt_names.extend(full_name);
                }
                params.is_ca = IsCa::NoCa;
                params.key_identifier_method = KeyIdMethod::Sha256;
                params.serial_number = None;
                let now = OffsetDateTime::now_utc();
                params.not_before = now - time::Duration::hours(1);
                let not_after = now + lifetime;
                params.not_after = not_after;
                (params, not_after)
            }
        };
        request.params = params;
        let certificate = request
            .signed_by(&self.issuer.certificate, &self.issuer.key)
            .map_err(|error| format!("signing: {error}"))?;
        let der = certificate.der().to_vec();
        write_record(&record, &der)?;
        self.note(&common_name, key, "server renewal", place, not_after);
        Ok(Issued {
            certificate: der,
            name: common_name,
            not_after,
        })
    }

    /// The provisioner's renewal at the door: `shown` is its
    /// current certificate, checked by TLS; `request` asks for its name,
    /// with a new key. The new certificate says what the shown one said,
    /// valid the servers' lifetime. At most once a minute.
    pub fn renew_provisioner(
        &self,
        shown: &[u8],
        request: &[u8],
        place: &str,
    ) -> Result<Issued, String> {
        use device_auth::{Identity, ServerRole};
        let Some(Identity::Server {
            role: ServerRole::Provisioner,
            name,
        }) = device_auth::identity(shown)
        else {
            return Err("not the provisioner".into());
        };
        let (_, parsed) =
            x509_parser::parse_x509_certificate(shown).map_err(|_| "certificate unreadable")?;
        let common_name = common_name(parsed.subject());
        self.not_blocked(&name, &common_name)?;
        let shown_key = parsed.public_key().subject_public_key.data.to_vec();
        let (asked, key) = self.checked_request(request, &shown_key)?;
        if asked != common_name {
            return Err(format!(
                "asked for {asked:?}, may only have {common_name:?}"
            ));
        }
        self.not_too_soon(&common_name, place)?;
        let der = request.to_vec().into();
        let mut request = CertificateSigningRequestParams::from_der(&der)
            .map_err(|error| format!("bad request: {error}"))?;
        let mut params = CertificateParams::from_ca_cert_der(&CertificateDer::from(shown.to_vec()))
            .map_err(|error| format!("certificate: {error}"))?;
        params.is_ca = IsCa::NoCa;
        params.key_identifier_method = KeyIdMethod::Sha256;
        params.serial_number = None;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        let not_after = now + self.rules.server_lifetime;
        params.not_after = not_after;
        request.params = params;
        let certificate = request
            .signed_by(&self.issuer.certificate, &self.issuer.key)
            .map_err(|error| format!("signing: {error}"))?;
        let der = certificate.der().to_vec();
        self.renewed
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(common_name.clone(), (Instant::now(), place.to_string()));
        self.note(&common_name, key, "provisioner renewal", place, not_after);
        Ok(Issued {
            certificate: der,
            name: common_name,
            not_after,
        })
    }

    /// Where a server's last certificate is kept, per role, as two
    /// servers of one name are two servers: `servers/<role>/<name>.der`.
    fn server_record(&self, role: device_auth::ServerRole, name: &str) -> Result<PathBuf, String> {
        let fine = (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        if !fine {
            return Err(format!("{name:?} is no server name"));
        }
        if !moqt_location::renewal::renews_over_moqt(role) {
            return Err(format!("a {} does not renew over MoQT", role.label()));
        }
        let dir = self.dir.join("servers").join(role.label());
        fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        Ok(dir.join(format!("{name}.der")))
    }

    /// Local relays live long, servers short.
    fn relay_lifetime(&self, role: device_auth::ServerRole, carries_relays: bool) -> Duration {
        match role {
            device_auth::ServerRole::Relay if !carries_relays => self.rules.relay_lifetime,
            _ => self.rules.server_lifetime,
        }
    }

    /// Renewed through the same relay within the minute: refused.
    fn not_too_soon(&self, name: &str, place: &str) -> Result<(), String> {
        let renewed_lately = self
            .renewed
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(name)
            .is_some_and(|(at, before)| at.elapsed() < RENEW_MIN && before == place);
        if renewed_lately {
            return Err("renewed a moment ago".into());
        }
        Ok(())
    }

    /// The serial in a name made by the birth pattern, if it is one.
    fn serial_of<'a>(&self, name: &'a str) -> Option<&'a str> {
        let (before, after) = self.rules.birth_name.split_once("{serial}")?;
        let serial = name.strip_prefix(before)?.strip_suffix(after)?;
        serial_ok(serial).then_some(serial)
    }

    /// The request in a renewal envelope, once the envelope proves the
    /// current key, or the first
    /// check that failed: `format`; `certificate`, unless the current
    /// certificate is from the working issuer and valid now; `name`, unless
    /// it and the request name `name`; `request`, unless the request reads
    /// and its own signature holds; `time`, unless the requester's clock is
    /// within `CLOCK_SKEW` of ours; `signature`, unless the current key
    /// signed the envelope; `same key`, unless the request is for a new
    /// key.
    fn proven<'a>(&self, envelope: &'a [u8], name: &str) -> Result<&'a [u8], String> {
        use moqt_location::envelope::{self, CLOCK_SKEW};
        let opened = envelope::open(envelope)?;
        let (_, current) =
            x509_parser::parse_x509_certificate(opened.certificate).map_err(|_| "certificate")?;
        let (_, issuer) =
            x509_parser::parse_x509_certificate(&self.issuer.der).map_err(|_| "certificate")?;
        let ours = current.issuer().as_raw() == issuer.subject().as_raw()
            && current.verify_signature(Some(issuer.public_key())).is_ok();
        if !ours || !current.validity().is_valid() {
            return Err("certificate".into());
        }
        let (_, request) =
            x509_parser::certification_request::X509CertificationRequest::from_der(opened.request)
                .map_err(|_| "request")?;
        request.verify_signature().map_err(|_| "request")?;
        let info = &request.certification_request_info;
        if common_name(current.subject()) != name || common_name(&info.subject) != name {
            return Err("name".into());
        }
        if opened.time.abs_diff(envelope::now()) > CLOCK_SKEW {
            return Err("time".into());
        }
        let current_key = &current.public_key().subject_public_key.data;
        if !envelope::verify(current_key, &opened.signed(), opened.signature) {
            return Err("signature".into());
        }
        if info.subject_pki.subject_public_key.data == *current_key {
            return Err("same key".into());
        }
        Ok(opened.request)
    }

    /// The request's name and key, once its signature, and so its key, is
    /// checked, and its key is not the one shown.
    fn checked_request(
        &self,
        request: &[u8],
        shown_key: &[u8],
    ) -> Result<(String, Vec<u8>), String> {
        if request.len() > MAX_REQUEST {
            return Err("request too large".into());
        }
        let (_, parsed) =
            x509_parser::certification_request::X509CertificationRequest::from_der(request)
                .map_err(|_| "request unreadable")?;
        parsed
            .verify_signature()
            .map_err(|_| "request signature wrong")?;
        let info = &parsed.certification_request_info;
        let key = info.subject_pki.subject_public_key.data.to_vec();
        if key == shown_key {
            return Err("the new certificate needs a new key".into());
        }
        Ok((common_name(&info.subject), key))
    }

    /// One name enrolling from two places within the clone window: refused
    /// and reported.
    fn not_a_clone(
        &self,
        recent: &Mutex<HashMap<String, (Instant, String)>>,
        name: &str,
        place: &str,
    ) -> Result<(), String> {
        let mut recent = recent.lock().unwrap_or_else(|poison| poison.into_inner());
        let now = Instant::now();
        let window = self.rules.clone_window;
        recent.retain(|_, (at, _)| now.duration_since(*at) < window);
        if let Some((_, before)) = recent.get(name) {
            if before != place {
                status::alert(
                    &self.dir,
                    &format!(
                        "{name} enrolling from {before} and {place} within {} min: a clone?",
                        window.as_secs() / 60
                    ),
                );
                return Err("enrolled from another place a moment ago".into());
            }
        }
        recent.insert(name.to_string(), (now, place.to_string()));
        Ok(())
    }

    /// Refuses a serial or name on the block list. A list that is there but
    /// cannot be read refuses everyone, with an alert: who is on it is then
    /// not known. One that is not there blocks no one.
    fn not_blocked(&self, serial: &str, name: &str) -> Result<(), String> {
        let read = status::read_optional(&self.dir.join("blocked.txt"));
        let list = {
            let mut said = self
                .list_unread
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            match read {
                Ok(list) => {
                    *said = None;
                    list
                }
                Err(error) => {
                    if said.is_none_or(|at| at.elapsed() >= LIST_ALERT_AGAIN) {
                        *said = Some(Instant::now());
                        status::alert(
                            &self.dir,
                            &format!(
                                "no certificate for anyone: the block list cannot be read, {error}"
                            ),
                        );
                    }
                    return Err("the block list cannot be read".into());
                }
            }
        };
        let on_it = list
            .lines()
            .map(|line| line.split('#').next().unwrap_or("").trim())
            .any(|line| !line.is_empty() && (line == serial || line == name));
        if on_it {
            return Err(format!("{name} is blocked"));
        }
        Ok(())
    }

    /// Signs the request for `name` alone, whatever else it asks for: no
    /// other names, no authority, client use only.
    fn sign(
        &self,
        request: &[u8],
        name: &str,
        key: Vec<u8>,
        kind: &str,
        place: &str,
    ) -> Result<Issued, String> {
        // A device never gets a name that reads as a server's, which
        // `device-auth` relies on.
        if !matches!(
            device_auth::identity_of_name(name),
            Some(device_auth::Identity::Device(_))
        ) {
            return Err(format!("{name:?} reads as a server's name, not a device's"));
        }
        let der = request.to_vec().into();
        let mut request = CertificateSigningRequestParams::from_der(&der)
            .map_err(|error| format!("bad request: {error}"))?;
        let mut subject = rcgen::DistinguishedName::new();
        subject.push(DnType::CommonName, name);
        request.params.distinguished_name = subject;
        request.params.subject_alt_names = Vec::new();
        request.params.is_ca = IsCa::NoCa;
        request.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let now = OffsetDateTime::now_utc();
        request.params.not_before = now - time::Duration::hours(1);
        let not_after = now + self.rules.lifetime;
        request.params.not_after = not_after;
        let certificate = request
            .signed_by(&self.issuer.certificate, &self.issuer.key)
            .map_err(|error| format!("signing: {error}"))?;
        self.note(name, key, kind, place, not_after);
        Ok(Issued {
            certificate: certificate.der().to_vec(),
            name: name.to_string(),
            not_after,
        })
    }

    /// Notes a certificate given: its key, so the next one needs a new
    /// one, and a line in the log.
    fn note(&self, name: &str, key: Vec<u8>, kind: &str, place: &str, not_after: OffsetDateTime) {
        self.keys
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(name.to_string(), key);
        status::log_given(&self.dir, kind, name, place, not_after.unix_timestamp());
    }

    /// The enrollment service's QUIC configuration: its own certificate
    /// from the working issuer, `<name>.enroll.<network>` and `hosts`,
    /// made now and valid for the door's lifetime, and a birth
    /// certificate from the factory CA required of every client; it takes
    /// the key exchanges of the rules.
    pub fn server_config(
        &self,
        name: &str,
        hosts: &[String],
    ) -> Result<quinn::ServerConfig, String> {
        use quinn::rustls;
        let provider = moqt_quic::provider(self.rules.door_key_exchange);
        // Birth certificates from the factory CA; the provisioner's from
        // the working issuer; a new server with a code shows none.
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.factory.clone()))
            .map_err(|error| error.to_string())?;
        roots
            .add(CertificateDer::from(self.issuer.der.clone()))
            .map_err(|error| error.to_string())?;
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .allow_unauthenticated()
        .build()
        .map_err(|error| error.to_string())?;
        let lifetime = time::Duration::try_from(self.rules.door_lifetime)
            .map_err(|error| format!("the door's lifetime: {error}"))?;
        let (certificate, key) = self
            .issuer
            .server_certificate_for(device_auth::ServerRole::Enroll, name, hosts, lifetime)
            .map_err(|error| error.to_string())?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| error.to_string())?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![certificate], key)
            .map_err(|error| error.to_string())?;
        tls.alpn_protocols = vec![alpn()];
        tls.max_early_data_size = 0;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
            .map_err(|error| error.to_string())?;
        let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_idle_timeout(Some(
                quinn::IdleTimeout::try_from(Duration::from_secs(10)).map_err(|e| e.to_string())?,
            ))
            .max_concurrent_uni_streams(0u32.into())
            .max_concurrent_bidi_streams(1u32.into());
        config.transport_config(Arc::new(transport));
        Ok(config)
    }
}

/// Gives the door on `endpoint` a new certificate of its own whenever half
/// the life of the one it shows has passed, for as long as it
/// runs: its key never leaves memory, so nothing renews it from outside.
/// Connections already open keep theirs. A certificate that cannot be
/// made is reported and tried again sooner.
pub async fn keep_door(
    endpoint: quinn::Endpoint,
    enrollment: Arc<Enrollment>,
    name: String,
    hosts: Vec<String>,
) {
    let half = enrollment.rules.door_lifetime / 2;
    let mut wait = half;
    loop {
        tokio::time::sleep(wait).await;
        match enrollment.server_config(&name, &hosts) {
            Ok(config) => {
                endpoint.set_server_config(Some(config));
                wait = half;
            }
            Err(error) => {
                status::alert(
                    &enrollment.dir,
                    &format!("the door's certificate could not be made anew: {error}"),
                );
                wait = half / 10;
            }
        }
    }
}

/// Serves the init method on `endpoint` until it closes: per connection,
/// one bidirectional stream with the request in, and back 0 and the
/// certificate, or 1 and the reason.
pub async fn serve(endpoint: quinn::Endpoint, enrollment: Arc<Enrollment>) {
    while let Some(incoming) = endpoint.accept().await {
        if !enrollment.admit(incoming.remote_address().ip()) {
            incoming.refuse();
            continue;
        }
        let enrollment = enrollment.clone();
        tokio::spawn(async move {
            let from = incoming.remote_address();
            match incoming.await {
                Ok(connection) => {
                    enrollment.handshakes.count(&connection);
                    answer(&enrollment, connection).await
                }
                Err(error) => moqt_quic::esay!("enrollment handshake from {from} failed: {error}"),
            }
        });
    }
}

async fn answer(enrollment: &Enrollment, connection: quinn::Connection) {
    let from = connection.remote_address();
    let shown = device_auth::peer_certificate(&connection);
    let wait = Duration::from_secs(10);
    let Ok(Ok((mut send, mut recv))) = tokio::time::timeout(wait, connection.accept_bi()).await
    else {
        return;
    };
    let Ok(Ok(request)) = tokio::time::timeout(wait, recv.read_to_end(MAX_REQUEST)).await else {
        return;
    };
    let place = from.ip().to_string();
    let reply = match door(enrollment, shown.as_deref(), &request, &place) {
        Ok((what, answer)) => {
            moqt_quic::esay!("{what} from {from}");
            let mut reply = vec![0u8];
            reply.extend(answer);
            reply
        }
        Err(why) => {
            moqt_quic::esay!("enrollment from {from} refused: {why}");
            let mut reply = vec![1u8];
            reply.extend(why.as_bytes());
            reply
        }
    };
    let _ = send.write_all(&reply).await;
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
}

/// One server in the inventory, `inventory.txt` in the issuer's directory:
/// what its certificate says. A line is `ROLE NAME`, then any of `host
/// NAME`, `serves PATTERN`, `hears PATTERN` and `relays PATTERN`;
/// `#` starts a comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub role: device_auth::ServerRole,
    pub name: String,
    pub hosts: Vec<String>,
    pub serves: Vec<String>,
    /// What a relay may only listen to.
    pub hears: Vec<String>,
    pub relays: Vec<String>,
}

/// Reads an inventory; a line that cannot be read is an error, with its
/// number.
pub fn read_inventory(text: &str) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let words: Vec<&str> = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .collect();
        if words.is_empty() {
            continue;
        }
        let bad = |why: &str| format!("inventory line {}: {why}", number + 1);
        let [role, name, rest @ ..] = &words[..] else {
            return Err(bad("ROLE NAME first"));
        };
        let role = device_auth::ServerRole::from_label(role).ok_or_else(|| bad("unknown role"))?;
        let mut entry = Entry {
            role,
            name: name.to_string(),
            hosts: Vec::new(),
            serves: Vec::new(),
            hears: Vec::new(),
            relays: Vec::new(),
        };
        for pair in rest.chunks(2) {
            let [what, value] = pair else {
                return Err(bad("a word without a value"));
            };
            match *what {
                "host" => entry.hosts.push(value.to_string()),
                "serves" => entry.serves.push(value.to_string()),
                "hears" => entry.hears.push(value.to_string()),
                "relays" => entry.relays.push(value.to_string()),
                _ => return Err(bad("host, serves, hears or relays")),
            }
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// The key that signs enrollment codes, from `codes.key`, made there if
/// missing. Without a directory to keep it, one for this run.
fn code_key(dir: &Path) -> ring::hmac::Key {
    let path = dir.join("codes.key");
    let bytes = fs::read(&path)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .unwrap_or_else(|| {
            let mut bytes = vec![0u8; 32];
            let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes);
            let _ = write_private(&path, &bytes);
            bytes
        });
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// What the door does with a request, by what the
/// client showed: a birth certificate from the factory CA enrolls with its
/// request; the provisioner's certificate asks `code ROLE NAME` for an
/// enrollment code, unless it is blocked; no certificate, or one that has
/// ended, sends `enroll CODE`, a line feed and its request. Any other
/// certificate is not for this door: a device or relay with a valid one
/// renews over MoQT. Gives what was done, and the certificate or the code.
fn door(
    enrollment: &Enrollment,
    shown: Option<&[u8]>,
    request: &[u8],
    place: &str,
) -> Result<(String, Vec<u8>), String> {
    use device_auth::{Identity, ServerRole};
    let Some(shown) = shown else {
        let at = request
            .iter()
            .position(|&byte| byte == b'\n')
            .ok_or("enroll CODE, a line feed and the request")?;
        let line = std::str::from_utf8(&request[..at]).map_err(|_| "not a code")?;
        let code = line.strip_prefix("enroll ").ok_or("enroll CODE first")?;
        let issued = enrollment.enroll_with_code(code, &request[at + 1..], place)?;
        return Ok((
            format!("enrolled {} with a code", issued.name),
            issued.certificate,
        ));
    };
    let (_, certificate) =
        x509_parser::parse_x509_certificate(shown).map_err(|_| "certificate unreadable")?;
    if certificate.issuer().as_raw() == subject_raw(&enrollment.factory) {
        let issued = enrollment.birth(shown, request, place)?;
        return Ok((format!("enrolled {}", issued.name), issued.certificate));
    }
    match device_auth::identity(shown) {
        Some(Identity::Server {
            role: ServerRole::Provisioner,
            name: provisioner,
        }) => {
            if let Some(request) = request.strip_prefix(b"renew\n") {
                let issued = enrollment.renew_provisioner(shown, request, place)?;
                return Ok((
                    format!("renewed provisioner {}", issued.name),
                    issued.certificate,
                ));
            }
            let text = std::str::from_utf8(request).map_err(|_| "code ROLE NAME")?;
            let words: Vec<&str> = text.split_whitespace().collect();
            let ["code", role, name] = words[..] else {
                return Err("code ROLE NAME".into());
            };
            let role = ServerRole::from_label(role).ok_or("unknown role")?;
            let full_name = device_auth::server_name(ServerRole::Provisioner, &provisioner);
            enrollment.not_blocked(&provisioner, &full_name)?;
            let code = enrollment.enrollment_code(role, name)?;
            Ok((
                format!(
                    "code for {} to provisioner {provisioner}",
                    device_auth::server_name(role, name)
                ),
                code.into_bytes(),
            ))
        }
        _ => Err("not for this door: with a valid certificate, renew over MoQT".into()),
    }
}

/// Replaces a relay's record as a whole: written aside, then moved over.
fn write_record(record: &Path, der: &[u8]) -> Result<(), String> {
    let aside = record.with_extension("der.new");
    fs::write(&aside, der)
        .and_then(|()| fs::rename(&aside, record))
        .map_err(|error| format!("record: {error}"))
}

fn subject_raw(der: &[u8]) -> Vec<u8> {
    x509_parser::parse_x509_certificate(der)
        .map(|(_, certificate)| certificate.subject().as_raw().to_vec())
        .unwrap_or_default()
}

fn common_name(name: &x509_parser::x509::X509Name) -> String {
    name.iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .unwrap_or("")
        .to_string()
}
