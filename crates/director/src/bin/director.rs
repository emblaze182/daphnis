//! The director as a program.
//!
//! Usage: director [-f FILE] --network NAME --cert FILE --key FILE
//!                 --issuer FILE --factory FILE --plan FILE
//!                 --announce ADDRESS ... [--join ADDRESS ...]
//!                 [--listen ADDRESS] [--reload SECONDS]
//!                 [--per-address N] [--per-second N] [--silent-after SECONDS]
//!                 [--out-above PERCENT] [--penalty-from PERCENT]
//!                 [--penalty-max MS] [--near MS]
//!                 [--renew SECONDS --renew-at ADDRESS --renew-name NAME]
//!                 [--enroll-code FILE --enroll-at ADDRESS
//!                  --enroll-name NAME --name NAME]
//!                 [--key-exchange NAME]
//!
//! Answers on `--listen` (`[::]:17443`, the one port) with the
//! protocol `<network>-direct-1`. `--cert` and `--key` are its own
//! certificate, `<name>.director.<network>`, and PKCS#8 key, in DER.
//! Askers show a certificate from the working issuer (`--issuer`) or a
//! birth certificate from the factory CA (`--factory`), both in DER.
//! `--plan` gives the region order and the enrollment service
//! (`director::Plan::read`); the relays report themselves over
//! MoQT on the same port, and one silent for `--silent-after` seconds (15)
//! is given to no asker. `--announce`, given for IPv4 and IPv6, is where
//! askers and relays are to reach this director, which every answer gives
//! with the other directors known. A new director starts with
//! `--join ADDRESS`, an active director's address: it joins there with its
//! certificate, the active one tells its relays, and they report to the new
//! one too. On SIGTERM or Ctrl-C it says on its track that it leaves, so
//! that its relays drop it at once, and stops a moment later. The plan is
//! read again every `--reload` seconds
//! (10) when it has changed. The time goes into an answer only while the
//! kernel says this host's clock is synchronised. New
//! connections beyond `--per-address` (60) a minute from one address or
//! `--per-second` (1000) in all are refused before the handshake.
//!
//! `--key-exchange` is what it takes, as a relay does: `hybrid-or-p256`
//! (the default), ML-KEM-768 with P-256, which is post-quantum, and P-256
//! alone, so devices not yet moved to the hybrid are answered;
//! `hybrid`, P-256 turned off; or `p256`. Once a minute, when they have
//! changed, it says its handshakes since the start by the key exchange they
//! chose, askers', relays' and other directors' together, as
//! `handshakes_hybrid=N handshakes_p256=N`.
//!
//! Its certificate is renewed as every server's is: a `--cert`
//! file written anew is taken while it runs, looked at every `--reload`
//! seconds (the key written first); an asker's connection lasts one
//! answer, so none outlives the old one.
//!
//! It chooses by the round-trip times the relays report from the asker's
//! network, plus a penalty for load: none up to `--penalty-from` percent
//! (70), rising to `--penalty-max` milliseconds (200) at a full core; a
//! relay core above `--out-above` percent (90) is given to no asker; relays
//! within `--near` milliseconds (5) of the best are taken in turn
//! (`director::answer`).
//!
//! `--renew SECONDS` renews its certificate over
//! MoQT once a third of its life has passed, retrying within SECONDS,
//! through the core relay at `--renew-at` whose certificate names
//! `--renew-name`, on `.relay/director/<name>`; the new certificate is
//! written to the `--cert` and `--key` files and taken at once.
//! `--enroll-code FILE` enrolls a new director once with a code from the
//! provisioner, at the enrollment service at `--enroll-at` whose
//! certificate names `--enroll-name`, as `--name`, when the `--cert` file
//! is not there yet.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use director::{Director, Plan};
use moqt_location::renewal::read_files;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// A share in percent, 0 to 100.
fn percent(value: &str) -> Result<u32, Failure> {
    match value.parse()? {
        share @ 0..=100 => Ok(share),
        _ => Err(format!("{value} is no percentage from 0 to 100").into()),
    }
}

/// How long a director that leaves goes on after saying so, for the word
/// to reach its relays.
const LEAVING: Duration = Duration::from_millis(500);

fn main() -> Result<(), Failure> {
    // A panic ends the program at once.
    moqt_quic::panics::end_program();
    let mut network_given = false;
    let mut listen = SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, device_auth::PORT));
    let (mut cert, mut key, mut issuer, mut factory, mut plan_file) =
        (None, None, None, None, None);
    let mut reload = 10u64;
    let mut limits = director::Limits::default();
    let mut renew: Option<Duration> = None;
    let mut renew_at: Option<SocketAddr> = None;
    let mut renew_name = None;
    let mut enroll_code: Option<PathBuf> = None;
    let mut enroll_at: Option<SocketAddr> = None;
    let mut enroll_name = None;
    let mut name = None;
    let mut announce: Vec<SocketAddr> = Vec::new();
    let mut join: Vec<SocketAddr> = Vec::new();
    let mut key_exchange = moqt_quic::KeyExchange::HybridOrP256;
    let arguments = moqt_quic::options::arguments(std::env::args().skip(1))?;
    moqt_quic::options::take_each(arguments, |option, value| -> Result<(), Failure> {
        match option {
            "--network" => {
                device_auth::set_network(value)?;
                network_given = true;
            }
            "--listen" => listen = value.parse()?,
            "--cert" => cert = Some(PathBuf::from(value)),
            "--key" => key = Some(PathBuf::from(value)),
            "--issuer" => issuer = Some(PathBuf::from(value)),
            "--factory" => factory = Some(PathBuf::from(value)),
            "--plan" => plan_file = Some(PathBuf::from(value)),
            "--reload" => reload = value.parse()?,
            "--per-address" => limits.per_address = value.parse()?,
            "--per-second" => limits.per_second = value.parse()?,
            "--silent-after" => limits.silent_after = Duration::from_secs(value.parse()?),
            "--out-above" => limits.out_above = percent(value)?,
            "--penalty-from" => limits.penalty_from = percent(value)?,
            "--penalty-max" => limits.penalty_max = Duration::from_millis(value.parse()?),
            "--near" => limits.near = Duration::from_millis(value.parse()?),
            "--renew" => renew = Some(Duration::from_secs(value.parse()?)),
            "--renew-at" => renew_at = Some(value.parse()?),
            "--renew-name" => renew_name = Some(value.clone()),
            "--enroll-code" => enroll_code = Some(PathBuf::from(value)),
            "--enroll-at" => enroll_at = Some(value.parse()?),
            "--enroll-name" => enroll_name = Some(value.clone()),
            "--name" => name = Some(value.clone()),
            "--announce" => announce.push(value.parse()?),
            "--join" => join.push(value.parse()?),
            "--key-exchange" => key_exchange = value.parse()?,
            _ => return Err(format!("unknown option {option}").into()),
        }
        Ok(())
    })?;
    if !network_given {
        return Err(device_auth::NETWORK_NEEDED.into());
    }
    if announce.is_empty() {
        return Err(
            "--announce ADDRESS is needed: where askers and relays are to reach this director"
                .into(),
        );
    }
    let read = |file: Option<PathBuf>, option: &str| -> Result<Vec<u8>, Failure> {
        let file = file.ok_or_else(|| format!("{option} FILE is needed"))?;
        std::fs::read(&file).map_err(|error| format!("{}: {error}", file.display()).into())
    };
    let issuer = read(issuer, "--issuer")?;
    let certificate_file = cert.ok_or("--cert FILE is needed")?;
    let key_file = key.ok_or("--key FILE is needed")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let trusted = || -> Result<quinn::rustls::RootCertStore, Failure> {
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(issuer.clone()))?;
        Ok(roots)
    };

    // A new director enrolls once with its code.
    if let Some(code_file) = &enroll_code {
        if read_files(&certificate_file, &key_file)?.is_none() {
            let at = enroll_at.ok_or("--enroll-code needs --enroll-at")?;
            let door = enroll_name
                .clone()
                .ok_or("--enroll-code needs --enroll-name")?;
            let name = name.clone().ok_or("--enroll-code needs --name")?;
            let common_name = device_auth::server_name(device_auth::ServerRole::Director, &name);
            let code = std::fs::read_to_string(code_file)?;
            let (certificate_der, key_der) = runtime.block_on(moqt_location::renewal::enroll(
                at,
                &door,
                trusted()?,
                &code,
                &common_name,
            ))?;
            moqt_location::renewal::write_files(
                &certificate_file,
                &key_file,
                &certificate_der,
                &key_der,
            )?;
            moqt_quic::say!("enrolled with a code as {common_name}");
        }
    }
    let (certificate, key) = read_files(&certificate_file, &key_file)?
        .ok_or_else(|| format!("{}: no such file", certificate_file.display()))?;
    let own_name = match device_auth::identity(&certificate) {
        Some(device_auth::Identity::Server {
            role: role @ device_auth::ServerRole::Director,
            name,
        }) => device_auth::server_name(role, &name),
        _ => return Err("--cert is no director's certificate".into()),
    };
    let credentials = moqt_quic::Credentials::new(
        CertificateDer::from(certificate),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )?;
    let renewing = match renew {
        Some(retry) => {
            let to = renew_at.ok_or("--renew needs --renew-at")?;
            let server_name = renew_name.clone().ok_or("--renew needs --renew-name")?;
            let limits = moqt_quic::transport(8, 8, Duration::from_secs(30), None)?;
            Some(moqt_location::renewal::Renewal {
                credentials: credentials.clone(),
                ask_at: moqt_location::renewal::AskAt::Fixed(to, server_name),
                config: moqt_quic::client_config_from(trusted()?, limits, &credentials)?,
                files: Some((certificate_file.clone(), key_file.clone())),
                retry,
                issuer: CertificateDer::from(issuer.clone()),
            })
        }
        None => None,
    };
    let factory = read(factory, "--factory")?;
    let plan_file = plan_file.ok_or("--plan FILE is needed")?;
    let plan_text = std::fs::read_to_string(&plan_file)?;
    let plan = Plan::read(&plan_text).map_err(|why| format!("{}: {why}", plan_file.display()))?;
    moqt_quic::say!(
        "plan: {} regions, enrollment {}",
        plan.regions.len(),
        if plan.enroll.is_some() {
            "given"
        } else {
            "not given"
        }
    );
    let joining = match join.is_empty() {
        true => None,
        false => Some(moqt_quic::client_config_for_any(
            trusted()?,
            moqt_quic::transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5)))?,
            &credentials,
            device_auth::ServerRole::Director,
        )?),
    };
    let config = director::server_config(
        &credentials,
        CertificateDer::from(issuer),
        CertificateDer::from(factory.clone()),
        key_exchange,
    )?;
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let endpoint = quinn::Endpoint::server(config, listen)?;
        moqt_quic::say!("director listening on {}", endpoint.local_addr()?);
        let director = Director::new(plan, &factory, moqt_quic::Clock::Kernel, limits)?;
        director.set_own(own_name.clone(), announce.clone());
        moqt_quic::say!("{own_name} at {announce:?}");
        tokio::task::spawn_local(moqt_quic::panics::at("main".to_string()));
        tokio::task::spawn_local(director.clone().serve(endpoint.clone()));
        {
            let director = director.clone();
            tokio::task::spawn_local(async move { director.handshakes.say_each_minute().await });
        }
        if let Some(config) = joining {
            for at in &join {
                moqt_quic::say!("joining the director at {at}");
                tokio::task::spawn_local(director.clone().join(
                    endpoint.clone(),
                    config.clone(),
                    *at,
                ));
            }
        }
        tokio::task::spawn_local(moqt_location::renewal::take_renewed_files(
            credentials.clone(),
            certificate_file.clone(),
            key_file.clone(),
            reload,
        ));
        if let Some(renewal) = renewing {
            if let moqt_location::renewal::AskAt::Fixed(to, server_name) = &renewal.ask_at {
                moqt_quic::say!("renewing the certificate over MoQT through {server_name} at {to}");
            }
            tokio::task::spawn_local(moqt_location::renewal::keep_renewed(renewal));
        }
        let mut last = plan_text;
        let mut tick = tokio::time::interval(Duration::from_secs(reload.max(1)));
        let mut stop = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = stop.recv() => break,
                _ = tokio::signal::ctrl_c() => break,
            }
            let Ok(text) = std::fs::read_to_string(&plan_file) else {
                continue;
            };
            if text == last {
                continue;
            }
            match Plan::read(&text) {
                Ok(plan) => {
                    moqt_quic::say!("plan: {} regions", plan.regions.len());
                    director.set_plan(plan);
                }
                Err(why) => moqt_quic::say!("plan not changed: {why}"),
            }
            last = text;
        }
        // Relays and the director joined drop this one at once.
        director.leave();
        tokio::time::sleep(LEAVING).await;
        endpoint.close(0u32.into(), b"director stopping");
        endpoint.wait_idle().await;
        moqt_quic::say!("director stopped");
        Ok::<(), Failure>(())
    })
}
