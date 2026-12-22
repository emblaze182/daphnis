//! The certificate issuer.
//!
//! Usage: issuer serve [-f FILE] --network NAME --dir DIR --factory FILE
//!                     [--listen ADDRESS] [--name NAME] [--host HOST ...]
//!                     [--relay NAME=ADDRESS ... --watch PREFIX ...]
//!                     [--birth-name TEMPLATE] [--days N]
//!                     [--relay-days N] [--server-days N]
//!                     [--door-per-address N] [--door-per-second N]
//!                     [--key-exchange NAME]
//!        issuer birth --network NAME --factory-dir DIR [--force]
//!                     SERIAL[/UNIQUE-ID] ...
//!        issuer server --network NAME --dir DIR --role ROLE
//!                     --name NAME --out DIR [--host HOST ...]
//!                     [--serves PATTERN ...] [--hears PATTERN ...]
//!                     [--relays PATTERN ...]
//!                     [--relay-days N] [--server-days N]
//!        issuer provisioner --network NAME --dir DIR --name NAME --out DIR
//!                     [--server-days N]
//!        issuer code --network NAME --at ADDRESS --door NAME --trust FILE
//!                     --cert FILE --key FILE --role ROLE --name NAME
//!        issuer status --network NAME --dir DIR [--birth-name TEMPLATE]
//!                     [--left PERCENT] [--alert-hours N] [--all yes]
//!        issuer renew --network NAME --at ADDRESS --door NAME --trust FILE
//!                     --cert FILE --key FILE [--force yes]
//!        issuer block --network NAME --dir DIR [--reason TEXT]
//!                     [--birth-name TEMPLATE] NAME
//!
//! `serve` runs the init method: devices and relays without a
//! valid certificate connect over QUIC on `--listen` ([::]:17443, the
//! one port, at the issuer host's own address), show
//! their birth certificate from the factory CA (`--factory`, its
//! certificate only; the key stays offline) and get a certificate from
//! the working issuer for `--birth-name` with `{serial}` replaced by the
//! serial in their birth certificate ("{serial}"), valid `--days` (30).
//! The working issuer is kept in `--dir` as `issuer.der` and
//! `issuer.key.pem`, made there on first start; `--dir` also holds
//! `blocked.txt` (serials and names never given a certificate again) and
//! `enrolled.log`. The service shows `<NAME>.enroll.<network>` (`--name`,
//! "test") and `--host` names, from the working issuer, which every
//! device and relay trusts. `--network` is the network's name, required,
//! the same for every program of one network: it ends every
//! server's name and starts the names of the protocols, here
//! `<network>-enroll-1`.
//!
//! The door takes at most `--door-per-address` (30) connections a minute
//! from one address and `--door-per-second` (100) in all; the
//! rest are refused before the handshake, and reaching the total raises
//! an alert for `status`, at most once a minute.
//!
//! `--key-exchange` is what the door takes, as a relay does:
//! `hybrid-or-p256` (the default), ML-KEM-768 with P-256, which is
//! post-quantum, and P-256 alone, so devices not yet moved to the hybrid
//! enroll; `hybrid`, P-256 turned off; or `p256`. Once a minute, when they
//! have changed, it says the door's handshakes since the start by the key
//! exchange they chose, as `handshakes_hybrid=N handshakes_p256=N`, on
//! standard output.
//!
//! `--relay` and `--watch` serve renewal over MoQT: the
//! issuer connects to each core relay given (every core relay of its
//! region: a device's tracks go up to its own core relay only), as
//! `<NAME>.core-relay.<network>`, watches each prefix there for the
//! `cert-request` tracks alone, and answers each on the requester's
//! `cert`. It shows the relays a certificate it gives itself, as
//! `<--name>.enroll.<network>`, and connects again after a second when a
//! session ends.
//!
//! `--watch .relay` serves servers' renewals too: a server
//! renews on `.relay/<role>/<name>` and gets what the last certificate
//! this issuer gave it said, for its new key, valid `--relay-days` (30)
//! for a local relay and `--server-days` (7) for every other server: a
//! core relay, a relay that carries relays below, a location
//! server, a call server, a director; `server` takes the same two.
//!
//! `server` (or `relay`, as before) makes a server's first certificate
//! from the working issuer in `--dir`, as the PKI tool does:
//! for a role that renews over MoQT (`relay`, `core-relay`,
//! `location-server`, `call-server`, `director`), `<name>.<role>.<network>`,
//! the DNS names given (the server's own name among them where others
//! connect to it), for a relay what it may serve and which relays it may
//! carry, written to `--out` as `<name>.der` and `<name>.key.der`,
//! and recorded in `--dir`'s `servers/<role>/`, which renewals copy.
//!
//! Enrollment codes: a new server enrolls once with a code at the
//! `serve` door, showing no certificate, and gets what its line in
//! `--dir`'s `inventory.txt` says (`ROLE NAME`, then `host NAME`, `serves
//! PATTERN`, `hears PATTERN` and `relays PATTERN` as needed; every role
//! that renews over MoQT). A server with a line there is also renewed with what the line
//! says at that time, so a changed line reaches a running server at its
//! next renewal; a server with no line is renewed with what its last
//! certificate said, as is every server while there is no inventory. One
//! that is there and cannot be read gives no renewal and an alert.
//! `provisioner` makes the deployment automation's certificate,
//! `<name>.provisioner.<network>`, valid `--server-days` (7), written to
//! `--out`; with it, `code` asks the door
//! at `--at`, whose certificate names `--door` and comes from the working
//! issuer in `--trust`, for a server's code and prints it: single use,
//! valid 15 minutes, for that server's role and name, which must be in
//! the inventory. The code is a secret: pass it to the new server as one
//! (the relay's `--enroll-code FILE`).
//!
//! `status` reads `--dir` and prints how many certificates the
//! issuer gave and what needs a look: a certificate with less than
//! `--left` percent (25) of its life left and no renewal, one ended and
//! not blocked, an alert of the last `--alert-hours` (24: a name renewing
//! from two places, a code used again, in `alerts.log`), and servers in
//! the inventory with no certificate yet. `--all yes` lists every
//! certificate. `--birth-name` as for `serve`, so a blocked serial is
//! known by its name. Exits with 0 when nothing needs a look, 2 when
//! something does, 1 when it could not read the directory: for
//! monitoring. Run it where the issuer runs, not at the factory station.
//!
//! `renew` renews the provisioner's own certificate at the door, for the
//! automation to run daily: once a third of its life has passed, or at
//! once with `--force yes`, it makes a new key, asks with its current
//! certificate, and writes the new key to `--key`, then the certificate to
//! `--cert`. Before then it prints when it is due.
//!
//! `block` puts NAME on `--dir`'s never-renewed list (`blocked.txt`),
//! with the reason and the date: a device's name or serial, a server's
//! name or full name. Its certificate is renewed no more and ends by
//! itself, which `block` prints; running sessions go on until then.
//! Blocking twice changes nothing. To lift a block, delete its line.
//!
//! `birth` is the factory tool: makes the factory CA in `--factory-dir`
//! once (`factory.der`, `factory.key.pem`; keep this directory offline)
//! and, per serial, `<serial>.der` and `<serial>.key.der` (PKCS#8), a
//! birth certificate valid for 20 years. A serial that has one already is
//! refused, as two boards with one serial would take each other's place;
//! `--force` makes it again, for the same board on purpose. A unique ID
//! after the serial goes into the certificate's serialNumber.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use issuer::{serial_ok, write_private, Authority, Enrollment, Rules};
use moqt_location::renewal::{read_files, write_files};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

type Failure = Box<dyn std::error::Error>;

const BIRTH_YEARS: i64 = 20;
const ISSUER_YEARS: i64 = 20;
const FACTORY_YEARS: i64 = 30;

fn main() -> Result<(), Failure> {
    // A panic ends the program at once.
    moqt_quic::panics::end_program();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("birth") => birth(&args[1..]),
        Some("relay" | "server") => relay(&args[1..]),
        Some("provisioner") => provisioner(&args[1..]),
        Some("code") => code(&args[1..]),
        Some("status") => status(&args[1..]),
        Some("block") => block(&args[1..]),
        Some("renew") => renew(&args[1..]),
        _ => Err("usage: issuer serve ... | issuer birth ... (see the source's header)".into()),
    }
}

fn serve(args: &[String]) -> Result<(), Failure> {
    let mut network_given = false;
    let mut dir = None;
    let mut factory = None;
    let mut listen = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, device_auth::PORT));
    let mut name = "test".to_string();
    let mut hosts = Vec::new();
    let mut rules = Rules::default();
    let mut relays: Vec<(String, SocketAddr)> = Vec::new();
    let mut watch: Vec<moqt::Namespace> = Vec::new();
    let arguments = moqt_quic::options::arguments(args.iter().cloned())?;
    moqt_quic::options::take_each(arguments, |option, value| -> Result<(), Failure> {
        match option {
            "--dir" => dir = Some(PathBuf::from(value)),
            "--factory" => factory = Some(PathBuf::from(value)),
            "--listen" => listen = value.parse()?,
            "--name" => name = value.clone(),
            "--host" => hosts.push(value.clone()),
            "--network" => {
                device_auth::set_network(value)?;
                network_given = true;
            }
            "--birth-name" => rules.birth_name = value.clone(),
            "--days" => rules.lifetime = days(value)?,
            "--relay-days" => rules.relay_lifetime = days(value)?,
            "--server-days" => rules.server_lifetime = days(value)?,
            "--door-per-address" => rules.door_per_address = value.parse()?,
            "--door-per-second" => rules.door_per_second = value.parse()?,
            "--key-exchange" => rules.door_key_exchange = value.parse()?,
            "--relay" => {
                let (relay, address) = value.split_once('=').ok_or("--relay NAME=ADDRESS")?;
                relays.push((relay.to_string(), address.parse()?));
            }
            "--watch" => watch.push(moqt::Namespace::new(value.split('/'))),
            _ => return Err(format!("unknown option {option}").into()),
        }
        Ok(())
    })?;
    if !network_given {
        return Err(device_auth::NETWORK_NEEDED.into());
    }
    let dir = dir.ok_or("--dir is needed")?;
    let factory = std::fs::read(factory.ok_or("--factory is needed")?)?;
    if !rules.birth_name.contains("{serial}") {
        return Err("--birth-name must contain {serial}".into());
    }
    let issuer_name = format!("{} issuer", device_auth::network());
    let issuer = Authority::load_or_make(&dir, "issuer", &issuer_name, ISSUER_YEARS)?;
    let enrollment = Arc::new(Enrollment::new(issuer, factory, rules, dir));
    let config = enrollment.server_config(&name, &hosts)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if relays.is_empty() != watch.is_empty() {
        return Err("--relay and --watch go together".into());
    }
    tokio::task::LocalSet::new().block_on(&runtime, async move {
        let endpoint = quinn::Endpoint::server(config, listen)?;
        moqt_quic::esay!("enrollment on udp {listen}, birth certificates only");
        tokio::task::spawn_local(moqt_quic::panics::at("main".to_string()));
        for (relay, address) in relays {
            let (enrollment, watch, name) = (enrollment.clone(), watch.clone(), name.clone());
            tokio::task::spawn_local(issuer::watch_relay(enrollment, name, relay, address, watch));
        }
        tokio::task::spawn_local(issuer::keep_door(
            endpoint.clone(),
            enrollment.clone(),
            name,
            hosts,
        ));
        {
            let enrollment = enrollment.clone();
            tokio::task::spawn_local(async move { enrollment.handshakes.say_each_minute().await });
        }
        issuer::serve(endpoint, enrollment).await;
        Ok(())
    })
}

fn birth(args: &[String]) -> Result<(), Failure> {
    let mut network_given = false;
    let mut dir = None;
    let mut force = false;
    let mut serials = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--factory-dir" => dir = args.next().map(PathBuf::from),
            "--force" => force = true,
            "--network" => {
                let name = args.next().ok_or("--network needs a value")?;
                device_auth::set_network(name)?;
                network_given = true;
            }
            _ => serials.push(arg.clone()),
        }
    }
    if !network_given {
        return Err(device_auth::NETWORK_NEEDED.into());
    }
    let dir = dir.ok_or("--factory-dir is needed")?;
    let factory_name = format!("{} factory CA", device_auth::network());
    let factory = Authority::load_or_make(&dir, "factory", &factory_name, FACTORY_YEARS)?;
    for arg in serials {
        let (serial, unique_id) = match arg.split_once('/') {
            Some((serial, unique_id)) => (serial.to_string(), Some(unique_id.to_lowercase())),
            None => (arg.clone(), None),
        };
        let serial = serial.to_lowercase().replace(':', "");
        if !serial_ok(&serial) {
            return Err(format!("{serial:?} is no serial").into());
        }
        let certificate_path = dir.join(format!("{serial}.der"));
        if certificate_path.exists() && !force {
            return Err(format!(
                "serial {serial} has a birth certificate already ({}); another board with \
                 the same serial? --force if it is the same board",
                certificate_path.display()
            )
            .into());
        }
        let (certificate, key) =
            factory.birth_certificate(&serial, unique_id.as_deref(), BIRTH_YEARS)?;
        std::fs::write(&certificate_path, &certificate)?;
        write_private(&key_path(&dir, &serial), &key)?;
        writeln!(
            std::io::stdout(),
            "birth certificate for {serial}: {}",
            certificate_path.display()
        )?;
    }
    Ok(())
}

fn relay(args: &[String]) -> Result<(), Failure> {
    let mut network_given = false;
    let (mut dir, mut out, mut role, mut name) = (None, None, None, None);
    let (mut hosts, mut serves, mut relays) = (Vec::new(), Vec::new(), Vec::new());
    let mut hears = Vec::new();
    let mut rules = Rules::default();
    let mut args = args.iter();
    while let Some(option) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("{option} needs a value"))?;
        match option.as_str() {
            "--network" => {
                device_auth::set_network(value)?;
                network_given = true;
            }
            "--dir" => dir = Some(PathBuf::from(value)),
            "--out" => out = Some(PathBuf::from(value)),
            "--role" => {
                role = Some(
                    device_auth::ServerRole::from_label(value)
                        .filter(|role| moqt_location::renewal::renews_over_moqt(*role))
                        .ok_or(
                            "--role relay, core-relay, location-server, call-server or director",
                        )?,
                )
            }
            "--name" => name = Some(value.clone()),
            "--host" => hosts.push(value.clone()),
            "--serves" => serves.push(value.clone()),
            "--hears" => hears.push(value.clone()),
            "--relays" => relays.push(value.clone()),
            "--relay-days" => rules.relay_lifetime = days(value)?,
            "--server-days" => rules.server_lifetime = days(value)?,
            _ => return Err(format!("unknown option {option}").into()),
        }
    }
    if !network_given {
        return Err(device_auth::NETWORK_NEEDED.into());
    }
    let dir = dir.ok_or("--dir is needed")?;
    let out = out.ok_or("--out is needed")?;
    let role = role.ok_or("--role is needed")?;
    let name = name.ok_or("--name is needed")?;
    let issuer_name = format!("{} issuer", device_auth::network());
    let issuer = Authority::load_or_make(&dir, "issuer", &issuer_name, ISSUER_YEARS)?;
    let enrollment = Enrollment::new(issuer, Vec::new(), rules, dir);
    let (certificate, key) = enrollment.issue_entry(&issuer::Entry {
        role,
        name: name.clone(),
        hosts,
        serves,
        hears,
        relays,
    })?;
    std::fs::create_dir_all(&out)?;
    let certificate_path = out.join(format!("{name}.der"));
    write_private(&key_path(&out, &name), &key)?;
    std::fs::write(&certificate_path, &certificate)?;
    writeln!(
        std::io::stdout(),
        "certificate for {}: {}",
        device_auth::server_name(role, &name),
        certificate_path.display()
    )?;
    Ok(())
}

/// Options as `--name value` pairs, the network set from `--network`.
fn options(args: &[String]) -> Result<std::collections::HashMap<String, String>, Failure> {
    let mut found = std::collections::HashMap::new();
    for pair in args.chunks(2) {
        let [option, value] = pair else {
            return Err(format!("{} needs a value", pair[0]).into());
        };
        found.insert(option.clone(), value.clone());
    }
    let network = found.get("--network").ok_or(device_auth::NETWORK_NEEDED)?;
    device_auth::set_network(network)?;
    Ok(found)
}

fn provisioner(args: &[String]) -> Result<(), Failure> {
    let found = options(args)?;
    let need = |option: &str| -> Result<String, Failure> {
        Ok(found
            .get(option)
            .cloned()
            .ok_or(format!("{option} is needed"))?)
    };
    let dir = PathBuf::from(need("--dir")?);
    let out = PathBuf::from(need("--out")?);
    let name = need("--name")?;
    let days = match found.get("--server-days") {
        Some(value) => {
            let given = days(value).map_err(|error| format!("--server-days: {error}"))?;
            given.as_secs() / 86400
        }
        None => 7,
    };
    let issuer_name = format!("{} issuer", device_auth::network());
    let issuer = Authority::load_or_make(&dir, "issuer", &issuer_name, ISSUER_YEARS)?;
    let (certificate, key) = issuer.server_certificate(
        device_auth::ServerRole::Provisioner,
        &name,
        &[],
        i64::try_from(days)?,
    )?;
    let key = match key {
        quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
        _ => return Err("a key not in PKCS#8".into()),
    };
    std::fs::create_dir_all(&out)?;
    write_private(&key_path(&out, &name), &key)?;
    let certificate_path = out.join(format!("{name}.der"));
    std::fs::write(&certificate_path, &certificate)?;
    let ends = device_auth::validity(&certificate).map_or(0, |(_, ends)| ends);
    issuer::status::log_given(
        &dir,
        "provisioner",
        &device_auth::server_name(device_auth::ServerRole::Provisioner, &name),
        "the PKI tool",
        ends,
    );
    writeln!(
        std::io::stdout(),
        "provisioner {}: {}",
        device_auth::server_name(device_auth::ServerRole::Provisioner, &name),
        certificate_path.display()
    )?;
    Ok(())
}

fn code(args: &[String]) -> Result<(), Failure> {
    let found = options(args)?;
    let need = |option: &str| -> Result<String, Failure> {
        Ok(found
            .get(option)
            .cloned()
            .ok_or(format!("{option} is needed"))?)
    };
    let at: SocketAddr = need("--at")?.parse()?;
    let door = need("--door")?;
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(quinn::rustls::pki_types::CertificateDer::from(
        std::fs::read(need("--trust")?)?,
    ))?;
    let certificate_file = need("--cert")?;
    let (certificate, key) = read_files(certificate_file.as_ref(), need("--key")?.as_ref())?
        .ok_or_else(|| format!("{certificate_file}: no such file"))?;
    let role = device_auth::ServerRole::from_label(&need("--role")?).ok_or("unknown --role")?;
    let name = need("--name")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let code = runtime.block_on(moqt_location::enroll::code_for(
        at,
        &door,
        roots,
        (
            quinn::rustls::pki_types::CertificateDer::from(certificate),
            quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        ),
        role,
        &name,
    ))?;
    writeln!(std::io::stdout(), "{code}")?;
    Ok(())
}

/// The longest lifetime to be given, a hundred years: the dates of a
/// certificate end with the year 9999, and adding to one past that panics.
const DAYS_MAX: u64 = 36_500;

/// A lifetime given in whole days, at least one.
fn days(value: &str) -> Result<Duration, Failure> {
    let days: u64 = value.parse()?;
    if !(1..=DAYS_MAX).contains(&days) {
        return Err(format!("a lifetime of 1 to {DAYS_MAX} days").into());
    }
    Ok(Duration::from_secs(days * 24 * 3600))
}

fn key_path(dir: &Path, serial: &str) -> PathBuf {
    dir.join(format!("{serial}.key.der"))
}

fn status(args: &[String]) -> Result<(), Failure> {
    let found = options(args)?;
    let dir = PathBuf::from(found.get("--dir").ok_or("--dir is needed")?);
    let mut settings = issuer::status::Settings::default();
    if let Some(template) = found.get("--birth-name") {
        settings.birth_name = template.clone();
    }
    if let Some(percent) = found.get("--left") {
        settings.left_percent = match percent.parse::<u8>() {
            Ok(percent @ 0..=100) => percent.into(),
            _ => return Err("--left: a share of 0 to 100 percent".into()),
        };
    }
    if let Some(hours) = found.get("--alert-hours") {
        // 32 bits of hours fit 64 bits of seconds.
        let hours: u32 = hours
            .parse()
            .map_err(|error| format!("--alert-hours: {error}"))?;
        settings.alerts_for = i64::from(hours) * 3600;
    }
    let all = found.get("--all").is_some_and(|all| all == "yes");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let report = issuer::status::report(&dir, now, &settings)?;
    write!(std::io::stdout(), "{}", report.render(now, all))?;
    if report.problems() > 0 {
        std::process::exit(2);
    }
    Ok(())
}

fn block(args: &[String]) -> Result<(), Failure> {
    let (name, options_given) = args.split_last().ok_or("a name to block is needed")?;
    let found = options(options_given)?;
    let dir = PathBuf::from(found.get("--dir").ok_or("--dir is needed")?);
    let reason = found.get("--reason").cloned().unwrap_or_default();
    let mut settings = issuer::status::Settings::default();
    if let Some(template) = found.get("--birth-name") {
        settings.birth_name = template.clone();
    }
    if !issuer::status::block(&dir, name, &reason)? {
        writeln!(std::io::stdout(), "{name} is blocked already")?;
        return Ok(());
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let report = issuer::status::report(&dir, now, &settings)?;
    write!(
        std::io::stdout(),
        "{}",
        issuer::status::blocked_means(&report, name, &settings, now)
    )?;
    Ok(())
}

fn renew(args: &[String]) -> Result<(), Failure> {
    let found = options(args)?;
    let need = |option: &str| -> Result<String, Failure> {
        Ok(found
            .get(option)
            .cloned()
            .ok_or(format!("{option} is needed"))?)
    };
    let at: SocketAddr = need("--at")?.parse()?;
    let door = need("--door")?;
    let (cert_file, key_file) = (
        PathBuf::from(need("--cert")?),
        PathBuf::from(need("--key")?),
    );
    let (current, current_key) = read_files(&cert_file, &key_file)?
        .ok_or_else(|| format!("{}: no such file", cert_file.display()))?;
    let (born, ends) = device_auth::validity(&current).ok_or("the certificate is unreadable")?;
    let due = born + (ends - born) / 3;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let force = found.get("--force").is_some_and(|force| force == "yes");
    if now < due && !force {
        writeln!(
            std::io::stdout(),
            "not due: renews from {due} (Unix seconds), a third of its life"
        )?;
        return Ok(());
    }
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(quinn::rustls::pki_types::CertificateDer::from(
        std::fs::read(need("--trust")?)?,
    ))?;
    let shown = (
        quinn::rustls::pki_types::CertificateDer::from(current.clone()),
        quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(current_key.into()),
    );
    let name = device_auth::subject_common_name(&current).ok_or("the certificate has no name")?;
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name.as_str());
    let request = params.serialize_request(&key)?.der().to_vec();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let certificate = runtime.block_on(moqt_location::enroll::renew_at_door(
        at, &door, roots, shown, &request,
    ))?;
    if device_auth::identity(&certificate) != device_auth::identity(&current) {
        return Err("the new certificate names another server".into());
    }
    write_files(&cert_file, &key_file, &certificate, &key.serialize_der())?;
    let ends = device_auth::validity(&certificate).map_or(0, |(_, ends)| ends);
    writeln!(
        std::io::stdout(),
        "renewed {name}, valid until {ends} (Unix seconds)"
    )?;
    Ok(())
}
