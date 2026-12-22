//! A relay's sessions and certificate expiry, over
//! real QUIC on loopback. No session outlives a certificate it was opened
//! with, the relay's or the peer's, as TLS checks certificates only at the
//! handshake. Once the relay has a new certificate, the sessions on the
//! old one are asked to reconnect (GOAWAY to the same relay), at random
//! over the time left, those in a call once the call is over; a session
//! whose own certificate is about to expire is asked in the window before
//! its expiry; one still there at the expiry is closed.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt::{KeyValue, Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_location::device_options;
use moqt_quic::{
    client_config, device_client_config, implementation_option, server_config_from, transport,
    Credentials, Session,
};
use moqt_relay::{Limits, Relay};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, SystemTime};
use tokio::task::{spawn_local, LocalSet};
use tokio::time::Instant;

const WAIT: Duration = Duration::from_secs(15);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn limits() -> quinn::TransportConfig {
    transport(64, 64, WAIT, Some(WAIT / 5)).unwrap()
}

struct Net {
    issuer: Issuer,
    relay: Relay,
    address: SocketAddr,
    credentials: Credentials,
}

/// Relay r1 whose certificate expires `expires_in` from now; with
/// `checking`, it checks device certificates from the same issuer.
fn start(expires_in: Duration, limits_given: Limits, checking: bool) -> Net {
    let issuer = Issuer::new("test issuer").unwrap();
    let leaf = issuer
        .server_role_until(
            ServerRole::CoreRelay,
            "r1",
            "localhost",
            SystemTime::now() + expires_in,
        )
        .unwrap();
    let credentials = Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap();
    let device_issuer = checking.then(|| issuer.certificate());
    let config = server_config_from(
        &credentials,
        limits(),
        device_issuer,
        moqt_quic::KeyExchange::HybridOrP256,
    )
    .unwrap();
    let endpoint = Endpoint::server(config, loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = if checking {
        Relay::with_device_certificates(limits_given, "r1")
    } else {
        Relay::with_locations(limits_given, "r1")
    };
    relay.set_credentials(credentials.clone());
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    Net {
        issuer,
        relay,
        address,
        credentials,
    }
}

impl Net {
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.certificate()).unwrap();
        roots
    }

    /// Gives the relay a new certificate, valid for a year.
    fn renew(&self) {
        let leaf = self
            .issuer
            .server_role(ServerRole::CoreRelay, "r1", "localhost")
            .unwrap();
        self.credentials
            .replace(leaf.certificate.clone(), leaf.private_key())
            .unwrap();
    }

    /// Gives the relay a new certificate that ends `expires_in` from now.
    fn renew_for(&self, expires_in: Duration) {
        let leaf = self
            .issuer
            .server_role_until(
                ServerRole::CoreRelay,
                "r1",
                "localhost",
                SystemTime::now() + expires_in,
            )
            .unwrap();
        self.credentials
            .replace(leaf.certificate.clone(), leaf.private_key())
            .unwrap();
    }

    async fn session_with(&self, config: ClientConfig, name: &str) -> Session {
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut options = device_options(name.as_bytes(), 1);
        options.push(implementation_option());
        within(Session::start(connection, Role::Client, options))
            .await
            .unwrap()
    }

    async fn session_options(
        &self,
        config: ClientConfig,
        options: Vec<moqt::SetupOption>,
    ) -> Session {
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        within(Session::start(connection, Role::Client, options))
            .await
            .unwrap()
    }

    async fn device(&self, name: &str) -> Session {
        self.session_with(client_config(self.roots(), limits()).unwrap(), name)
            .await
    }

    async fn device_with(&self, leaf: &Leaf, name: &str) -> Session {
        let config = device_client_config(
            self.roots(),
            limits(),
            Some((leaf.certificate.clone(), leaf.private_key())),
            moqt_quic::KeyExchange::P256,
        )
        .unwrap();
        self.session_with(config, name).await
    }
}

/// When a session is told GOAWAY, and whether to the same relay.
fn told(session: &Session) -> Rc<Cell<Option<(Instant, bool)>>> {
    let at = Rc::new(Cell::new(None));
    let (session, noting) = (session.clone(), at.clone());
    spawn_local(async move {
        if let Ok(goaway) = session.goaway_received().await {
            noting.set(Some((Instant::now(), goaway.uri.is_empty())));
        }
    });
    at
}

fn ns(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

fn margin(margin: Duration) -> Limits {
    Limits {
        expiry_margin: margin,
        ..Limits::default()
    }
}

#[tokio::test]
async fn once_renewed_the_sessions_on_the_old_certificate_are_asked_at_random_before_it_ends() {
    run(async {
        let net = start(
            Duration::from_secs(8),
            margin(Duration::from_secs(1)),
            false,
        );
        let mut devices = Vec::new();
        for number in 0..10 {
            let session = net.device(&format!("xx/acme/d{number}")).await;
            devices.push((told(&session), session));
        }
        until(|| net.relay.stats().devices == 10).await;
        // Without a newer certificate, a reconnect gains nothing.
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert!(devices.iter().all(|(told, _)| told.get().is_none()));

        let old_ends = net.credentials.not_after();
        let renewed = Instant::now();
        let left = Duration::from_secs(
            u64::try_from(old_ends).unwrap()
                - SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
        );
        net.renew();
        until(|| devices.iter().all(|(told, _)| told.get().is_some())).await;
        let mut at: Vec<Duration> = devices
            .iter()
            .map(|(told, _)| {
                let (at, same) = told.get().unwrap();
                assert!(same, "to the same relay");
                at - renewed
            })
            .collect();
        at.sort();
        // All before the old certificate ends, less the margin, and spread.
        assert!(at[9] <= left, "{at:?} within {left:?}");
        assert!(at[9] - at[0] >= Duration::from_millis(1000), "{at:?}");
        assert_eq!(net.relay.stats().sent_to_reconnect, 10);
    })
    .await;
}

#[tokio::test]
async fn a_session_still_there_when_the_certificate_ends_is_closed() {
    run(async {
        let net = start(
            Duration::from_secs(3),
            margin(Duration::from_secs(1)),
            false,
        );
        let device = net.device("xx/acme/d1").await;
        let told = told(&device);
        let started = Instant::now();
        within(device.closed()).await;
        let after = started.elapsed();
        assert!(
            after >= Duration::from_secs(1) && after <= Duration::from_secs(5),
            "{after:?}"
        );
        assert!(told.get().is_none(), "nothing to reconnect to");
        assert_eq!(net.relay.stats().closed_at_expiry, 1);
    })
    .await;
}

#[tokio::test]
async fn a_session_in_a_call_is_asked_once_the_call_is_over() {
    run(async {
        // The old certificate ends 6 s from now, asked within the first
        // second after the renewal.
        let net = start(
            Duration::from_secs(6),
            margin(Duration::from_secs(5)),
            false,
        );
        let idle = net.device("xx/acme/idle").await;
        let caller = net.device("xx/acme/b").await;
        let callee = net.device("xx/acme/a").await;
        let (idle_told, caller_told, callee_told) = (told(&idle), told(&caller), told(&callee));
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        let held = {
            let callee = callee.clone();
            spawn_local(async move {
                callee
                    .subscribe(ns("xx/acme/b"), b"talk".to_vec(), waiting)
                    .await
            })
        };
        until(|| net.relay.stats().waiting == 1).await;
        let publication = within(caller.publish(
            ns("xx/acme/b"),
            b"talk".to_vec(),
            5,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        let heard = Rc::new(RefCell::new(0u32));
        {
            let (callee, heard) = (callee.clone(), heard.clone());
            spawn_local(async move {
                while callee.read_datagram().await.is_ok() {
                    *heard.borrow_mut() += 1;
                }
            });
        }
        let stop = Rc::new(Cell::new(false));
        let speaking = {
            let (caller, stop) = (caller.clone(), stop.clone());
            spawn_local(async move {
                let mut group = 0;
                while !stop.get() {
                    let mut out = Vec::new();
                    ObjectDatagram {
                        track_alias: 5,
                        group,
                        object: 0,
                        priority: None,
                        properties: None,
                        end_of_group: false,
                        content: ObjectContent::Payload(b"voice"),
                    }
                    .encode(&mut out)
                    .unwrap();
                    let _ = caller.send_datagram(out.into(), None);
                    group += 1;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        until(|| *heard.borrow() > 10).await;

        net.renew();
        until(|| idle_told.get().is_some()).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            caller_told.get().is_none() && callee_told.get().is_none(),
            "during the call"
        );
        assert!(caller.connection().close_reason().is_none());

        // The call ends; then both are asked, before the old certificate ends.
        stop.set(true);
        within(speaking).await.unwrap();
        let ended = Instant::now();
        within(publication.done(moqt::publish_done::TRACK_ENDED, 0, "call over"))
            .await
            .unwrap();
        until(|| caller_told.get().is_some() && callee_told.get().is_some()).await;
        assert!(caller_told.get().unwrap().0 >= ended);
        assert!(callee_told.get().unwrap().0 >= ended);
    })
    .await;
}

#[tokio::test]
async fn a_session_whose_own_certificate_ends_is_asked_before_and_closed_at_its_end() {
    run(async {
        let limits = Limits {
            expiry_margin: Duration::from_secs(1),
            wind_down: Duration::from_secs(60),
            ..Limits::default()
        };
        let net = start(Duration::from_secs(3600), limits, true);
        let name = "xx/acme/4711";
        let leaf = net
            .issuer
            .client_until(name, SystemTime::now() + Duration::from_secs(4))
            .unwrap();
        let device = net.device_with(&leaf, name).await;
        let told = told(&device);
        let started = Instant::now();
        // Asked to reconnect within the window, here at once, but stays.
        until(|| told.get().is_some()).await;
        assert!(told.get().unwrap().1, "to the same relay");
        within(device.closed()).await;
        let after = started.elapsed();
        assert!(
            after >= Duration::from_secs(2) && after <= Duration::from_secs(6),
            "{after:?}"
        );
        assert_eq!(net.relay.stats().closed_at_expiry, 1);
    })
    .await;
}

/// A session picked at the latest moment is still asked, the
/// margin before the end: the second without a call that comes before
/// the asking fits in before the margin. Here the window is the margin
/// and that second, so the latest moment is the only one left to pick;
/// before, a pick in the window's later part was asked late or not at
/// all.
#[tokio::test]
async fn a_session_asked_at_the_latest_moment_is_asked_before_the_margin() {
    run(async {
        let limits = Limits {
            expiry_margin: Duration::from_secs(1),
            wind_down: Duration::from_secs(2),
            ..Limits::default()
        };
        let net = start(Duration::from_secs(3600), limits, true);
        let name = "xx/acme/4711";
        let leaf = net
            .issuer
            .client_until(name, SystemTime::now() + Duration::from_secs(6))
            .unwrap();
        let device = net.device_with(&leaf, name).await;
        let told = told(&device);
        within(device.closed()).await;
        let (at, same) = told.get().expect("closed without being asked");
        assert!(same, "to the same relay");
        // The margin of a second, less some room for a busy machine.
        let (_, ends) = device_auth::validity(&leaf.certificate).unwrap();
        let before = moqt_quic::instant_of(ends + 60) - Duration::from_secs(60) - at;
        assert!(
            before >= Duration::from_millis(700),
            "asked {before:?} before the end"
        );
    })
    .await;
}

/// Sends voice: one datagram every 5 ms, the sequence number as group,
/// until told to stop. Returns how many it sent.
fn speak(
    session: &Session,
    track_alias: u64,
    stop: Rc<Cell<bool>>,
) -> tokio::task::JoinHandle<u64> {
    let session = session.clone();
    spawn_local(async move {
        let mut sent = 0;
        let mut ticks = tokio::time::interval(Duration::from_millis(5));
        while !stop.get() {
            ticks.tick().await;
            let mut out = Vec::new();
            ObjectDatagram {
                track_alias,
                group: sent,
                object: 0,
                priority: None,
                properties: None,
                end_of_group: false,
                content: ObjectContent::Payload(b"voice"),
            }
            .encode(&mut out)
            .unwrap();
            if session.send_datagram(out.into(), None).is_ok() {
                sent += 1;
            }
        }
        sent
    })
}

/// A relay below told to link again a second time, while it still
/// moves from its first link to its second, moves on to the third. Before,
/// the third link came up and was never made the relay above: the relay
/// stayed on the second, which had been told to go.
#[tokio::test]
async fn a_relay_below_told_twice_in_a_row_ends_on_its_newest_link() {
    run(async {
        // Core relay c with a margin longer than its certificates live, so
        // each renewal asks at once.
        let core = start(
            Duration::from_secs(30),
            margin(Duration::from_secs(3600)),
            false,
        );
        let local = Relay::with_locations(Limits::default(), "l");
        let rules = moqt_relay::links::HopRules {
            sample: Duration::from_millis(50),
            drain: Duration::from_secs(1),
            settle: Duration::from_secs(2),
            retry: Duration::from_millis(100),
            ..moqt_relay::links::HopRules::default()
        };
        local.hold_links(
            vec![moqt_relay::links::Link {
                name: "a".to_string(),
                endpoint: Endpoint::client(loopback()).unwrap(),
                config: client_config(core.roots(), limits()).unwrap(),
                quiet: None,
                address: core.address,
                server_name: "localhost".to_string(),
            }],
            rules,
        );
        until(|| local.links().iter().any(|link| link.active)).await;

        // The first renewal: l links again and starts to move, which
        // takes the drain time at least. The second comes inside it.
        core.renew_for(Duration::from_secs(40));
        until(|| core.relay.stats().sent_to_reconnect == 1).await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        core.renew();
        until(|| core.relay.stats().sent_to_reconnect == 2).await;

        // It ends on the link it holds now, with both moves made.
        until(|| local.stats().hops == 2).await;
        until(|| local.links().iter().any(|link| link.active)).await;
    })
    .await;
}

/// A UDP path to `to`, each way late by `delay`. While `shut`, no new
/// connection gets through: no packet up with a long header.
fn slow_path(to: SocketAddr, delay: Duration, shut: Rc<Cell<bool>>) -> SocketAddr {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(tokio::net::UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let client: Rc<Cell<SocketAddr>> = Rc::new(Cell::new(to));
    for (from, out, up) in [(front.clone(), back.clone(), true), (back, front, false)] {
        let (client, shut) = (client.clone(), shut.clone());
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, sender)) = from.recv_from(&mut buffer).await {
                if up {
                    client.set(sender);
                }
                if up && shut.get() && buffer[0] & 0x80 != 0 {
                    continue;
                }
                let (out, bytes) = (out.clone(), buffer[..length].to_vec());
                let target = if up { to } else { client.get() };
                spawn_local(async move {
                    tokio::time::sleep(delay).await;
                    let _ = out.send_to(&bytes, target).await;
                });
            }
        });
    }
    address
}

#[tokio::test]
async fn a_relay_below_with_one_link_connects_again_and_moves_make_before_break() {
    a_call_through_a_renewal(None).await;
}

/// The relay first moves the call to its standby link. The link left
/// was closed as soon as it had linked again, before a slower standby had
/// the call, which ended with it.
#[tokio::test]
async fn a_renewal_with_a_slower_standby_link_keeps_the_call() {
    a_call_through_a_renewal(Some(Duration::from_millis(40))).await;
}

/// A call through a relay below: a server at `core` may speak to a listener
/// at the relay at `local`.
async fn call_down(
    core: &Net,
    local: SocketAddr,
) -> (
    Session,
    Session,
    moqt_quic::Publication,
    moqt_quic::Subscription,
) {
    let server = core.device("xx/acme/server").await;
    let listener = {
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(
                client_config(core.roots(), limits()).unwrap(),
                local,
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        let mut options = device_options(b"xx/acme/l1", 1);
        options.push(implementation_option());
        within(Session::start(connection, Role::Client, options))
            .await
            .unwrap()
    };
    let waiting = Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    };
    let held = {
        let listener = listener.clone();
        spawn_local(async move {
            listener
                .subscribe(ns("xx/acme/l1"), b"in".to_vec(), waiting)
                .await
        })
    };
    let publication = loop {
        let published = within(server.publish(
            ns("xx/acme/l1"),
            b"in".to_vec(),
            1,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await;
        match published {
            Ok(publication) => break publication,
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    };
    let subscription = within(held).await.unwrap().unwrap();
    (server, listener, publication, subscription)
}

/// A call down a link whose relay above renews its certificate: nothing
/// is lost. With `standby`, the relay below holds a second link to it that
/// takes so much longer each way.
async fn a_call_through_a_renewal(standby: Option<Duration>) {
    run(async {
        // Core relay c, whose certificate ends 8 s from now; local relay l
        // with a single link to it.
        let core = start(
            Duration::from_secs(8),
            margin(Duration::from_secs(1)),
            false,
        );
        let endpoint = Endpoint::server(
            server_config_from(
                &core.credentials,
                limits(),
                None,
                moqt_quic::KeyExchange::HybridOrP256,
            )
            .unwrap(),
            loopback(),
        )
        .unwrap();
        let local_address = endpoint.local_addr().unwrap();
        let local = Relay::with_locations(Limits::default(), "l");
        {
            let serving = local.clone();
            spawn_local(async move { serving.serve(endpoint).await });
        }
        let rules = moqt_relay::links::HopRules {
            sample: Duration::from_millis(50),
            drain: Duration::from_millis(200),
            settle: Duration::from_secs(2),
            retry: Duration::from_millis(100),
            ..moqt_relay::links::HopRules::default()
        };
        let link = |name: &str, address| moqt_relay::links::Link {
            name: name.to_string(),
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: client_config(core.roots(), limits()).unwrap(),
            quiet: None,
            address,
            server_name: "localhost".to_string(),
        };
        let mut links = vec![link("a", core.address)];
        links.extend(standby.map(|delay| link("b", slow_path(core.address, delay, Rc::default()))));
        local.hold_links(links, rules);
        until(|| local.links()[0].active).await;
        until(|| local.links().iter().all(|link| link.up)).await;

        let (server, listener, publication, _subscription) = call_down(&core, local_address).await;
        let heard = Rc::new(RefCell::new(std::collections::BTreeMap::<u64, u32>::new()));
        {
            let (listener, heard) = (listener.clone(), heard.clone());
            spawn_local(async move {
                while let Ok(datagram) = listener.read_datagram().await {
                    let object = ObjectDatagram::decode(&datagram).unwrap();
                    *heard.borrow_mut().entry(object.group).or_insert(0) += 1;
                }
            });
        }
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&server, 1, stop.clone());

        // c renews: l is asked to reconnect, links again and moves the call
        // over, before c's old certificate ends.
        core.renew();
        let links = local.links().len() as u64;
        until(|| core.relay.stats().sent_to_reconnect == links).await;
        until(|| local.stats().hops >= 1).await;
        // Past the settle time of the last hop.
        tokio::time::sleep(Duration::from_millis(if links > 1 { 3000 } else { 300 })).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let heard = heard.borrow();
        let missing: Vec<u64> = (0..sent).filter(|seq| !heard.contains_key(seq)).collect();
        assert!(missing.is_empty(), "of {sent}: missing {missing:?}");
        // The link; the server is still in its call.
        assert_eq!(core.relay.stats().sent_to_reconnect, links);
        assert_eq!(core.relay.stats().closed_at_expiry, 0);
        assert!(local.links().iter().any(|link| link.active));
        drop(publication);
    })
    .await;
}

/// A relay below is told to link again, and loses the new link before the
/// call moved there, with no way to open another. It goes on over the link it
/// was told to leave, which still carries: the hop closed that one.
#[tokio::test]
async fn a_new_link_lost_before_anything_moved_leaves_the_call_on_the_old_one() {
    run(async {
        let core = start(
            Duration::from_secs(60),
            margin(Duration::from_secs(3600)),
            false,
        );
        let config = server_config_from(
            &core.credentials,
            limits(),
            None,
            moqt_quic::KeyExchange::HybridOrP256,
        );
        let endpoint = Endpoint::server(config.unwrap(), loopback()).unwrap();
        let local_address = endpoint.local_addr().unwrap();
        let local = Relay::with_locations(Limits::default(), "l");
        let serving = local.clone();
        spawn_local(async move { serving.serve(endpoint).await });
        let rules = moqt_relay::links::HopRules {
            drain: Duration::from_millis(200),
            settle: Duration::from_secs(1),
            retry: Duration::from_millis(100),
            ..moqt_relay::links::HopRules::default()
        };
        let shut = Rc::new(Cell::new(false));
        let link = moqt_relay::links::Link {
            name: "a".to_string(),
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: client_config(core.roots(), limits()).unwrap(),
            quiet: None,
            address: slow_path(core.address, Duration::ZERO, shut.clone()),
            server_name: "localhost".to_string(),
        };
        local.hold_links(vec![link], rules);
        until(|| local.links()[0].active).await;
        let (server, listener, _publication, _subscription) = call_down(&core, local_address).await;

        // Nobody speaks, so the call stays where it is: a track moves at the
        // first object that comes over the new link.
        core.renew();
        until(|| core.relay.stats().sent_to_reconnect == 1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        shut.set(true);
        assert!(local.close_link("a"), "linked again");
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&server, 1, stop.clone());
        let heard = Rc::new(Cell::new(0));
        {
            let heard = heard.clone();
            spawn_local(async move {
                while listener.read_datagram().await.is_ok() {
                    heard.set(heard.get() + 1);
                }
            });
        }
        // Past the settle and the drain time.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(local.upstream_connected());
        // It links again once it can, and the call goes along.
        shut.set(false);
        until(|| local.links()[0].active).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(heard.get(), sent);
    })
    .await;
}

/// A mobile relay, which holds no standby, loses the new link while it still
/// leaves the old one, and nobody is in a call. It is back on the link it was
/// told to leave, and does not stay there: it links again at once.
#[tokio::test]
async fn a_mobile_relay_back_on_a_link_it_was_told_to_leave_links_again() {
    run(async {
        let core = start(
            Duration::from_secs(60),
            margin(Duration::from_secs(3600)),
            false,
        );
        let local = Relay::with_locations(Limits::default(), "l");
        let rules = moqt_relay::links::HopRules {
            drain: Duration::from_secs(1),
            retry: Duration::from_millis(100),
            on_demand: Some(Duration::from_millis(200)),
            ..moqt_relay::links::HopRules::default()
        };
        let link = moqt_relay::links::Link {
            name: "a".to_string(),
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: client_config(core.roots(), limits()).unwrap(),
            quiet: None,
            address: core.address,
            server_name: "localhost".to_string(),
        };
        local.hold_links(vec![link], rules);
        until(|| local.links()[0].active).await;
        core.renew();
        until(|| core.relay.stats().sent_to_reconnect == 1).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(local.links()[0].active && local.close_link("a"));
        until(|| !local.links()[0].active).await;
        assert!(local.upstream_connected());
        let linked = async {
            while !local.links()[0].active {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let linked = tokio::time::timeout(Duration::from_secs(3), linked).await;
        assert!(linked.is_ok(), "it stays where it was told to leave");
    })
    .await;
}

/// Measurement, not run by default: `DEVICES` devices (2,000 unless set)
/// at a relay whose certificate ends `LEFT` seconds (60) after it is
/// renewed, with the margin `MARGIN` (10). Each device follows GOAWAY back
/// to the same relay, make before break. Prints how the reconnects spread
/// over the time left: the most in one second, and when the last came.
/// `cargo test --release -p moqt-relay --test renewal -- --ignored
/// --nocapture`
#[tokio::test]
#[ignore]
async fn measure_the_reconnects_after_a_renewal() {
    run(async {
        let number = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let (count, left, margin_s) = (
            number("DEVICES", 2000),
            number("LEFT", 60),
            number("MARGIN", 10),
        );
        let net = Rc::new(start(
            Duration::from_secs(left + 120),
            margin(Duration::from_secs(margin_s)),
            false,
        ));
        let reconnects: Rc<RefCell<Vec<Instant>>> = Rc::default();
        for device in 0..count {
            let (net, reconnects) = (net.clone(), reconnects.clone());
            let name = format!("xx/acme/d{device}");
            let first = net.device(&name).await;
            spawn_local(async move {
                let mut current = first;
                loop {
                    let Ok(goaway) = current.goaway_received().await else {
                        return;
                    };
                    assert!(goaway.uri.is_empty());
                    let next = net.device(&name).await;
                    reconnects.borrow_mut().push(Instant::now());
                    current.close(0, "reconnected");
                    current = next;
                }
            });
        }
        tokio::time::timeout(Duration::from_secs(120), async {
            while net.relay.stats().devices < count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("devices connected");
        // Renewed when the old certificate has `left` seconds to go.
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let wait = net.credentials.not_after() as f64 - left as f64 - now;
        assert!(wait > 0.0, "connecting took too long");
        tokio::time::sleep(Duration::from_secs_f64(wait)).await;
        let renewed = Instant::now();
        net.renew();
        tokio::time::timeout(Duration::from_secs(left + 30), async {
            while (reconnects.borrow().len() as u64) < count {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("every device reconnected");
        let mut per_second = std::collections::BTreeMap::<u64, u64>::new();
        for at in reconnects.borrow().iter() {
            *per_second.entry((*at - renewed).as_secs()).or_default() += 1;
        }
        let peak = per_second.values().max().copied().unwrap_or(0);
        let last = reconnects
            .borrow()
            .iter()
            .map(|at| *at - renewed)
            .max()
            .unwrap_or_default();
        let stats = net.relay.stats();
        println!(
            "RESULT devices={count} left_s={left} margin_s={margin_s} reconnects={} \
             peak_per_second={peak} seconds_used={} last_s={:.1} closed_at_expiry={}",
            reconnects.borrow().len(),
            per_second.len(),
            last.as_secs_f64(),
            stats.closed_at_expiry,
        );
    })
    .await;
}

/// A call at the relay: `caller` publishes `xx/acme/b/talk`, which
/// `callee` listens to; voice runs until the flag is set. Gives the
/// publication, the flag, and what the callee heard by sequence number.
async fn call(
    net: &Net,
    caller: &Session,
    callee: &Session,
) -> (
    moqt_quic::Publication,
    Rc<Cell<bool>>,
    Rc<RefCell<std::collections::BTreeMap<u64, u32>>>,
    Rc<RefCell<Session>>,
    tokio::task::JoinHandle<u64>,
) {
    let waiting = Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    };
    let before = net.relay.stats().waiting;
    let held = {
        let callee = callee.clone();
        spawn_local(async move {
            callee
                .subscribe(ns("xx/acme/b"), b"talk".to_vec(), waiting)
                .await
        })
    };
    until(|| net.relay.stats().waiting > before).await;
    let publication = within(caller.publish(
        ns("xx/acme/b"),
        b"talk".to_vec(),
        5,
        Parameters::default(),
        vec![KeyValue::Int(0x3800, 7)],
    ))
    .await
    .unwrap();
    std::mem::forget(within(held).await.unwrap().unwrap());
    let heard = Rc::new(RefCell::new(std::collections::BTreeMap::new()));
    {
        let (callee, heard) = (callee.clone(), heard.clone());
        spawn_local(async move {
            while let Ok(datagram) = callee.read_datagram().await {
                let object = ObjectDatagram::decode(&datagram).unwrap();
                *heard.borrow_mut().entry(object.group).or_insert(0u32) += 1;
            }
        });
    }
    // The caller speaks over whichever session it holds now.
    let speaking_over = Rc::new(RefCell::new(caller.clone()));
    let stop = Rc::new(Cell::new(false));
    let speaking = {
        let (over, stop) = (speaking_over.clone(), stop.clone());
        spawn_local(async move {
            let mut sent = 0;
            let mut ticks = tokio::time::interval(Duration::from_millis(5));
            while !stop.get() {
                ticks.tick().await;
                let mut out = Vec::new();
                ObjectDatagram {
                    track_alias: 5,
                    group: sent,
                    object: 0,
                    priority: None,
                    properties: None,
                    end_of_group: false,
                    content: ObjectContent::Payload(b"voice"),
                }
                .encode(&mut out)
                .unwrap();
                if over.borrow().send_datagram(out.into(), None).is_ok() {
                    sent += 1;
                }
            }
            sent
        })
    };
    until(|| heard.borrow().len() > 10).await;
    (publication, stop, heard, speaking_over, speaking)
}

fn missing(heard: &RefCell<std::collections::BTreeMap<u64, u32>>, sent: u64) -> Vec<u64> {
    let heard = heard.borrow();
    (0..sent).filter(|seq| !heard.contains_key(seq)).collect()
}

#[tokio::test]
async fn a_call_outlives_its_certificate_until_it_ends() {
    run(async {
        let limits = Limits {
            expiry_margin: Duration::from_secs(1),
            longest_call: Duration::from_secs(60),
            ..Limits::default()
        };
        let net = start(Duration::from_secs(3), limits, false);
        let idle = net.device("xx/acme/idle").await;
        let caller = net.device("xx/acme/b").await;
        let callee = net.device("xx/acme/a").await;
        let (publication, stop, heard, _, speaking) = call(&net, &caller, &callee).await;
        // The idle one goes when the certificate ends; the call goes on.
        within(idle.closed()).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            caller.connection().close_reason().is_none(),
            "the call is not cut"
        );
        assert!(callee.connection().close_reason().is_none());
        // The call ends: then both go.
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let lost = missing(&heard, sent);
        assert!(lost.is_empty(), "of {sent}: missing {lost:?}");
        within(publication.done(moqt::publish_done::TRACK_ENDED, 0, "call over"))
            .await
            .unwrap();
        within(caller.closed()).await;
        within(callee.closed()).await;
        assert_eq!(net.relay.stats().closed_at_expiry, 3);
    })
    .await;
}

#[tokio::test]
async fn a_call_outlives_its_certificate_no_longer_than_the_longest_call() {
    run(async {
        let limits = Limits {
            expiry_margin: Duration::from_secs(1),
            longest_call: Duration::from_secs(2),
            ..Limits::default()
        };
        // Before the certificate, whose time runs while the devices connect;
        // its end is a whole second.
        let started = Instant::now();
        let net = start(Duration::from_secs(3), limits, false);
        let caller = net.device("xx/acme/b").await;
        let callee = net.device("xx/acme/a").await;
        let (_publication, _stop, _, _, _) = call(&net, &caller, &callee).await;
        within(caller.closed()).await;
        let after = started.elapsed();
        assert!(after >= Duration::from_secs(4), "{after:?}");
        assert!(after <= Duration::from_secs(8), "{after:?}");
    })
    .await;
}

/// Sends signal `number` on its own subgroup stream: group `number`, one
/// object, as signals go.
async fn signal(session: &Session, track_alias: u64, number: u64) {
    let header = moqt::SubgroupHeader {
        track_alias,
        group: number,
        subgroup: moqt::SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = within(session.open_subgroup(header)).await.unwrap();
    writer
        .write(&moqt::SubgroupObject {
            object: 0,
            properties: None,
            content: ObjectContent::Payload(b"signal"),
        })
        .await
        .unwrap();
    writer.finish();
}

#[tokio::test]
async fn a_device_that_can_moves_its_call_to_a_new_session_at_the_same_relay() {
    run(async {
        let net = start(Duration::from_secs(3600), Limits::default(), true);
        let name = "xx/acme/b";
        let leaf = net.issuer.client(name).unwrap();
        let config = || {
            device_client_config(
                net.roots(),
                limits(),
                Some((leaf.certificate.clone(), leaf.private_key())),
                moqt_quic::KeyExchange::P256,
            )
            .unwrap()
        };
        // It says it can move.
        let moving = |count| {
            vec![
                KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, count),
                KeyValue::Int(moqt_location::MOVE_OPTION, 1),
                implementation_option(),
            ]
        };
        let old = net.session_options(config(), moving(1)).await;
        // The far end: a server.
        let server_leaf = net
            .issuer
            .server_role(ServerRole::CallServer, "rs1", "localhost")
            .unwrap();
        let server_config = moqt_quic::server_client_config(
            net.roots(),
            limits(),
            server_leaf.certificate.clone(),
            server_leaf.private_key(),
        )
        .unwrap();
        let server = net
            .session_options(server_config, vec![implementation_option()])
            .await;
        // Voice from the device, as datagrams.
        let (_publication, stop, heard, speaking_over, speaking) = call(&net, &old, &server).await;

        // Signals from the device, each on its own subgroup stream.
        let signals_heard = Rc::new(RefCell::new(Vec::<u64>::new()));
        {
            let (server, heard) = (server.clone(), signals_heard.clone());
            spawn_local(async move {
                while let Ok(mut stream) = server.accept_subgroup().await {
                    let group = stream.header.group;
                    if let Ok(Some(_)) = stream.next().await {
                        heard.borrow_mut().push(group);
                    }
                }
            });
        }
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        let held = {
            let server = server.clone();
            let waiting = waiting.clone();
            spawn_local(async move {
                server
                    .subscribe(ns(name), b"signals".to_vec(), waiting)
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _signals = within(old.publish(
            ns(name),
            b"signals".to_vec(),
            7,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        std::mem::forget(within(held).await.unwrap().unwrap());
        for number in 0..5 {
            signal(&old, 7, number).await;
        }

        // Voice from the far end to the device, which it listens to.
        let incoming = Rc::new(RefCell::new(std::collections::BTreeMap::<u64, u32>::new()));
        let listen = |session: &Session| {
            let held = {
                let session = session.clone();
                let waiting = waiting.clone();
                spawn_local(
                    async move { session.subscribe(ns(name), b"in".to_vec(), waiting).await },
                )
            };
            let (session, incoming) = (session.clone(), incoming.clone());
            spawn_local(async move {
                let _subscription = held.await;
                while let Ok(datagram) = session.read_datagram().await {
                    let object = ObjectDatagram::decode(&datagram).unwrap();
                    // What it hears twice while it has both, it drops by
                    // number, as the device does.
                    *incoming.borrow_mut().entry(object.group).or_insert(0) += 1;
                }
            });
        };
        listen(&old);
        tokio::time::sleep(Duration::from_millis(100)).await;
        let far = within(server.publish(
            ns(name),
            b"in".to_vec(),
            9,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        let far_stop = Rc::new(Cell::new(false));
        let far_speaking = speak(&server, 9, far_stop.clone());

        // A second session, before the old one is left: the old stays.
        let new = net.session_options(config(), moving(2)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            old.connection().close_reason().is_none(),
            "the old one stays"
        );
        // It subscribes again: both hear the far end for a moment.
        listen(&new);
        // Each track it publishes moves over, make before break: voice
        // and signals alike.
        let _moved = within(new.publish(
            ns(name),
            b"talk".to_vec(),
            5,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        *speaking_over.borrow_mut() = new.clone();
        let _signals_moved = within(new.publish(
            ns(name),
            b"signals".to_vec(),
            7,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        for number in 5..10 {
            signal(&new, 7, number).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        old.close(0, "moved");
        tokio::time::sleep(Duration::from_millis(300)).await;
        for number in 10..12 {
            signal(&new, 7, number).await;
        }
        stop.set(true);
        far_stop.set(true);
        let sent = within(speaking).await.unwrap();
        let far_sent = within(far_speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let lost = missing(&heard, sent);
        assert!(
            lost.is_empty(),
            "voice from the device, of {sent}: missing {lost:?}"
        );
        let mut signals = signals_heard.borrow().clone();
        signals.sort();
        assert_eq!(signals, (0..12).collect::<Vec<_>>(), "every signal, once");
        let lost = missing(&incoming, far_sent);
        assert!(
            lost.is_empty(),
            "voice to the device, of {far_sent}: missing {lost:?}"
        );
        assert!(new.connection().close_reason().is_none());
        assert_eq!(net.relay.stats().devices_moved, 1);
        drop(far);
    })
    .await;
}

#[tokio::test]
async fn an_older_session_left_behind_is_closed_once_it_carries_no_call() {
    run(async {
        let net = start(Duration::from_secs(3600), Limits::default(), true);
        let name = "xx/acme/b";
        let leaf = net.issuer.client(name).unwrap();
        let config = || {
            device_client_config(
                net.roots(),
                limits(),
                Some((leaf.certificate.clone(), leaf.private_key())),
                moqt_quic::KeyExchange::P256,
            )
            .unwrap()
        };
        let moving = |count| {
            vec![
                KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, count),
                KeyValue::Int(moqt_location::MOVE_OPTION, 1),
                implementation_option(),
            ]
        };
        let old = net.session_options(config(), moving(1)).await;
        let _new = net.session_options(config(), moving(2)).await;
        // Idle, and the device forgot it: the relay ends it.
        within(old.closed()).await;
    })
    .await;
}
