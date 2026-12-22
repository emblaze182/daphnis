//! A location server: keeps where every device is, in memory, from
//! the location-update tracks that relays push to it. It keeps no
//! list of relays: any relay that connects and pushes its track is known
//! by the name in it, for as long as its session lasts.
//!
//! Usage: location-server [-f FILE] --network NAME
//!                        [--listen ADDRESS] [--lookup-listen ADDRESS]
//!                        [--fill-from ADDRESS[,ADDRESS]]
//!                        [--other-region ADDRESS[,ADDRESS]]...
//!                        [--location-trust FILE]
//!                        [--location-server-name NAME]
//!                        [--self-signed FILE] [--cert FILE --key FILE]
//!                        [--max-waiting N] [--stats SECONDS]
//!                        [--issuer FILE] [--reload SECONDS]
//!                        [--expiry-margin SECONDS] [--wind-down SECONDS]
//!                        [--renew SECONDS --renew-at ADDRESS
//!                         --renew-name NAME]
//!                        [--enroll-code FILE --enroll-at ADDRESS
//!                         --enroll-name NAME --name NAME]
//!                        [--key-exchange NAME]
//!
//! `--network` is the network's name, required, the same for every
//! program of one network: it ends every server's name, as in
//! `ls1.location-server.relay-net`, and starts the lookup protocol's,
//! `<network>-lookup-4`.
//!
//! `--self-signed FILE` makes a certificate for `localhost` at start and
//! writes it to FILE in DER form, for relays to trust. `--cert` and
//! `--key` take a certificate and a PKCS#8 key in DER form instead. When a
//! relay's session ends, its devices are dropped, unless it has connected
//! again meanwhile.
//!
//! `--lookup-listen` is where telesto and core relays ask where a device
//! is (`moqt_location::lookup`), port 4461 by default, with the same
//! certificate. `--max-waiting` limits the waiting lookups of one asker
//! (10,000 by default). The table's figures are printed each stats period.
//!
//! `--fill-from` names the region's other location servers, where relays
//! push to them. A server that starts takes the whole table from the first
//! of them that has it, over a connection of its own, and then what changes,
//! until every relay pushes to it. A device it does not know is meanwhile
//! answered "busy" instead of "not found", so that the asker turns to
//! another server: until it has the table, or for 90 s if none of the others
//! can give it. Without `--fill-from` a server is filled by the relays alone,
//! as they connect again.
//!
//! `--other-region`, once for each other region, names the location servers
//! there. This one follows what that region's relays push to one of them, so
//! that it knows every device of every region; when that one is lost it
//! follows the next, and keeps what it knew meanwhile, for a day at most.
//!
//! It connects to other location servers as a relay does: their certificates
//! show `--location-server-name` (`localhost` by default) and are from the
//! issuer in `--issuer`, or trusted through `--location-trust`.
//!
//! `--key-exchange` is what both endpoints take, as a relay does:
//! `hybrid-or-p256` (the default), ML-KEM-768 with P-256, which is
//! post-quantum, and P-256 alone; `hybrid`, P-256 turned off; or `p256`.
//! Only our own servers connect here, and they offer the hybrid first. The
//! figures of each stats period end with the handshakes on both endpoints
//! since the start by the key exchange they chose, as
//! `handshakes_hybrid=N handshakes_p256=N`.
//!
//! `--issuer` makes the location server check roles in certificates:
//! peers show a certificate from this issuer (DER form); only a
//! core relay may push a location-update track, under its own name, only
//! telesto and core relays may look devices up, and only another location
//! server is given the whole table.
//!
//! Its certificate is renewed as a relay's is ((6)): a
//! `--cert` file written anew is taken while it runs, looked at every
//! `--reload` seconds (10; the key written first); no connection outlives
//! the certificate it was opened with: once renewed, relays' pushes are
//! told GOAWAY and move make before break, lookup connections are closed
//! at a moment no lookup waits, at random before the old certificate
//! ends and no later than `--expiry-margin` (600 s) before; a peer whose
//! certificate ends is asked within `--wind-down` (86,400 s) before.
//! `--renew SECONDS` renews it over MoQT once a third of its life has
//! passed, retrying within SECONDS, through the core relay at
//! `--renew-at` whose certificate names `--renew-name`, on
//! `.relay/location-server/<name>`; the new certificate is written to the
//! `--cert` and `--key` files and taken at once. It needs `--issuer`.
//! `--enroll-code FILE` enrolls a new location server once with a code
//! from the provisioner, at the issuer's door at `--enroll-at`
//! whose certificate names `--enroll-name`, as `--name`, when the `--cert`
//! file is not there yet. It needs `--issuer`.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use moqt_location::renewal::read_files;
use moqt_location::LocationServer;
use moqt_quic::{server_config_from, transport, Credentials};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::Endpoint;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// Addresses with commas between them.
fn addresses(value: &str) -> Result<Vec<SocketAddr>, std::net::AddrParseError> {
    value.split(',').map(str::parse).collect()
}

fn main() -> Result<(), Failure> {
    // A panic ends the program at once.
    moqt_quic::panics::end_program();
    let mut network_given = false;
    let mut listen: SocketAddr = "[::]:4460".parse()?;
    let mut lookup_listen: SocketAddr = "[::]:4461".parse()?;
    let mut max_waiting = moqt_location::lookup::MAX_WAITING;
    let mut self_signed = None;
    let mut certificate_file = None;
    let mut key_file = None;
    let mut stats = 10u64;
    let mut issuer = None;
    let mut reload = 10u64;
    let mut margin = Duration::from_secs(600);
    let mut window = Duration::from_secs(86400);
    let mut renew: Option<Duration> = None;
    let mut renew_at: Option<SocketAddr> = None;
    let mut renew_name = None;
    let mut enroll_code = None;
    let mut enroll_at: Option<SocketAddr> = None;
    let mut enroll_name = None;
    let mut name = None;
    let mut key_exchange = moqt_quic::KeyExchange::HybridOrP256;
    let mut fill_from: Vec<SocketAddr> = Vec::new();
    let mut other_regions: Vec<Vec<SocketAddr>> = Vec::new();
    let mut location_server_name = "localhost".to_string();
    let mut location_trust = None;
    let arguments = moqt_quic::options::arguments(std::env::args().skip(1))?;
    moqt_quic::options::take_each(arguments, |option, value| -> Result<(), Failure> {
        match option {
            "--listen" => listen = value.parse()?,
            "--network" => {
                device_auth::set_network(value)?;
                network_given = true;
            }
            "--lookup-listen" => lookup_listen = value.parse()?,
            "--max-waiting" => max_waiting = value.parse()?,
            "--self-signed" => self_signed = Some(value.clone()),
            "--cert" => certificate_file = Some(value.clone()),
            "--key" => key_file = Some(value.clone()),
            "--stats" => stats = value.parse()?,
            "--issuer" => issuer = Some(CertificateDer::from(std::fs::read(value)?)),
            "--reload" => reload = value.parse()?,
            "--expiry-margin" => margin = Duration::from_secs(value.parse()?),
            "--wind-down" => window = Duration::from_secs(value.parse()?),
            "--renew" => renew = Some(Duration::from_secs(value.parse()?)),
            "--renew-at" => renew_at = Some(value.parse()?),
            "--renew-name" => renew_name = Some(value.clone()),
            "--enroll-code" => enroll_code = Some(value.clone()),
            "--enroll-at" => enroll_at = Some(value.parse()?),
            "--enroll-name" => enroll_name = Some(value.clone()),
            "--name" => name = Some(value.clone()),
            "--key-exchange" => key_exchange = value.parse()?,
            "--fill-from" => fill_from.extend(addresses(value)?),
            "--other-region" => other_regions.push(addresses(value)?),
            "--location-server-name" => location_server_name = value.clone(),
            "--location-trust" => {
                location_trust = Some(CertificateDer::from(std::fs::read(value)?));
            }
            other => return Err(format!("unknown option {other}").into()),
        }
        Ok(())
    })?;
    if !network_given {
        return Err(device_auth::NETWORK_NEEDED.into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    // A new location server enrolls once with its code.
    if let (Some(code_file), Some(certificate), Some(key)) =
        (&enroll_code, &certificate_file, &key_file)
    {
        if read_files(certificate.as_ref(), key.as_ref())?.is_none() {
            let issuer = issuer.clone().ok_or("--enroll-code needs --issuer")?;
            let at = enroll_at.ok_or("--enroll-code needs --enroll-at")?;
            let door = enroll_name
                .clone()
                .ok_or("--enroll-code needs --enroll-name")?;
            let name = name.clone().ok_or("--enroll-code needs --name")?;
            let common_name =
                device_auth::server_name(device_auth::ServerRole::LocationServer, &name);
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(issuer)?;
            let code = std::fs::read_to_string(code_file)?;
            let (certificate_der, key_der) = runtime.block_on(moqt_location::renewal::enroll(
                at,
                &door,
                roots,
                &code,
                &common_name,
            ))?;
            moqt_location::renewal::write_files(
                std::path::Path::new(certificate),
                std::path::Path::new(key),
                &certificate_der,
                &key_der,
            )?;
            moqt_quic::say!("enrolled with a code as {common_name}");
        }
    }

    let (certificate, key) = match (self_signed, &certificate_file, &key_file) {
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
    let credentials = Credentials::new(
        CertificateDer::from(certificate),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )?;
    let renewing = match renew {
        Some(retry) => {
            let issuer = issuer.clone().ok_or("--renew needs --issuer")?;
            let to = renew_at.ok_or("--renew needs --renew-at")?;
            let server_name = renew_name.clone().ok_or("--renew needs --renew-name")?;
            let (Some(certificate), Some(key)) = (&certificate_file, &key_file) else {
                return Err("--renew needs --cert and --key".into());
            };
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(issuer.clone())?;
            let limits = transport(8, 8, Duration::from_secs(30), None)?;
            Some(moqt_location::renewal::Renewal {
                credentials: credentials.clone(),
                ask_at: moqt_location::renewal::AskAt::Fixed(to, server_name),
                config: moqt_quic::client_config_from(roots, limits, &credentials)?,
                files: Some((certificate.into(), key.into())),
                retry,
                issuer,
            })
        }
        None => None,
    };
    let others = if fill_from.is_empty() && other_regions.is_empty() {
        None
    } else {
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(
            location_trust
                .or(issuer.clone())
                .ok_or("--fill-from and --other-region need --issuer or --location-trust")?,
        )?;
        // One gone without a word is noticed while nothing changes.
        let limits = transport(4, 4, Duration::from_secs(10), Some(Duration::from_secs(3)))?;
        let config = moqt_quic::client_config_from(roots, limits, &credentials)?;
        // From an IPv6 socket those with an IPv4 address are reached too.
        let mut all = fill_from.iter().chain(other_regions.iter().flatten());
        let any: SocketAddr = if all.any(SocketAddr::is_ipv6) {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        };
        Some((any, config))
    };
    // Each relay holds one request and one subgroup stream at a time.
    let limits = transport(4, 4, Duration::from_secs(30), None)?;
    let config = server_config_from(&credentials, limits, issuer.clone(), key_exchange)?;
    let lookup_config =
        moqt_location::lookup::server_config_from(&credentials, issuer.clone(), key_exchange)?;

    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async {
        let endpoint = Endpoint::server(config, listen)?;
        moqt_quic::say!("location-server listening on {}", endpoint.local_addr()?);
        let lookups = Endpoint::server(lookup_config, lookup_listen)?;
        moqt_quic::say!("location-server lookups on {}", lookups.local_addr()?);
        let server = match issuer {
            Some(_) => LocationServer::checking(),
            None => LocationServer::new(),
        };
        server.set_credentials(credentials.clone(), margin, window);
        if let Some((any, config)) = others {
            let endpoint = Endpoint::client(any)?;
            let name = location_server_name;
            let within = moqt_location::FILL_TIME;
            if !fill_from.is_empty() {
                tokio::task::spawn_local(server.fill_from(
                    endpoint.clone(),
                    config.clone(),
                    fill_from,
                    name.clone(),
                    within,
                ));
            }
            if !other_regions.is_empty() {
                let following =
                    server.follow_regions(endpoint, config, other_regions, name, within);
                tokio::task::spawn_local(following);
            }
        }
        tokio::task::spawn_local(moqt_quic::panics::at("main".to_string()));
        {
            let server = server.clone();
            tokio::task::spawn_local(async move { server.serve(endpoint).await });
        }
        {
            let server = server.clone();
            tokio::task::spawn_local(
                async move { server.serve_lookups(lookups, max_waiting).await },
            );
        }
        if let (Some(certificate), Some(key)) = (certificate_file, key_file) {
            tokio::task::spawn_local(moqt_location::renewal::take_renewed_files(
                credentials.clone(),
                certificate.into(),
                key.into(),
                reload,
            ));
        }
        if let Some(renewal) = renewing {
            if let moqt_location::renewal::AskAt::Fixed(to, server_name) = &renewal.ask_at {
                moqt_quic::say!("renewing the certificate over MoQT through {server_name} at {to}");
            }
            tokio::task::spawn_local(moqt_location::renewal::keep_renewed(renewal));
        }
        let mut tick = tokio::time::interval(Duration::from_secs(stats.max(1)));
        loop {
            tick.tick().await;
            let handshakes = server.handshakes();
            moqt_quic::say!(
                "{:?} reconnects={} moved={} closed_at_expiry={} handshakes_hybrid={} \
                 handshakes_p256={}",
                server.stats(),
                server.reconnects(),
                server.moved(),
                server.closed_at_expiry(),
                handshakes.hybrid.load(Ordering::Relaxed),
                handshakes.p256.load(Ordering::Relaxed)
            );
        }
    })
}
