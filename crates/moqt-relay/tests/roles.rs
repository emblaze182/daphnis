//! The whole network with roles in certificates, over real
//! QUIC on loopback: every server shows a certificate with its role and
//! name from one issuer, every device one with its name, and everyone
//! checks. A location server; core relays c1 and c2, which push to it,
//! look devices up and link to each other as peers; l2 below c1 and l3
//! below c2. A device at l3 calls a device at l2. Every server's
//! certificate names it as a host by its own name, such as
//! `c2.core-relay.relay-net`, and is reached by that name.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt::{
    KeyValue, Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{Addresses, LocationServer};
use moqt_quic::{
    device_client_config, device_server_config, implementation_option, server_client_config,
    transport, Session,
};
use moqt_relay::rules::{RelayScopes, Rules};
use moqt_relay::{Limits, Locator, Relay};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(10);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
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

struct Pki {
    issuer: Issuer,
}

impl Pki {
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.certificate()).unwrap();
        roots
    }

    fn leaf(&self, role: ServerRole, name: &str) -> Leaf {
        let host = device_auth::server_name(role, name);
        self.issuer.server_role(role, name, &host).unwrap()
    }

    /// How a server connects out, showing its certificate.
    fn client(&self, leaf: &Leaf) -> ClientConfig {
        let limits = transport(64, 64, WAIT, Some(WAIT / 5)).unwrap();
        server_client_config(
            self.roots(),
            limits,
            leaf.certificate.clone(),
            leaf.private_key(),
        )
        .unwrap()
    }

    /// How a server takes connections, checking certificates.
    fn server(&self, leaf: &Leaf) -> quinn::ServerConfig {
        let limits = transport(8, 8, WAIT, None).unwrap();
        device_server_config(
            vec![leaf.certificate.clone()],
            leaf.private_key(),
            limits,
            self.issuer.certificate(),
        )
        .unwrap()
    }
}

/// The location server's name, as its certificate gives it.
fn ls1() -> String {
    device_auth::server_name(ServerRole::LocationServer, "ls1")
}

struct Locations {
    server: LocationServer,
    pushed: SocketAddr,
    lookups: SocketAddr,
}

fn location_server(pki: &Pki) -> Locations {
    let own = pki.leaf(ServerRole::LocationServer, "ls1");
    let server = LocationServer::checking();
    let pushed = Endpoint::server(pki.server(&own), loopback()).unwrap();
    let pushed_at = pushed.local_addr().unwrap();
    let config = lookup::checking_server_config(
        vec![own.certificate.clone()],
        own.private_key(),
        pki.issuer.certificate(),
    )
    .unwrap();
    let lookups = Endpoint::server(config, loopback()).unwrap();
    let lookups_at = lookups.local_addr().unwrap();
    let serving = server.clone();
    spawn_local(async move { serving.serve(pushed).await });
    let serving = server.clone();
    spawn_local(async move { serving.serve_lookups(lookups, 100).await });
    Locations {
        server,
        pushed: pushed_at,
        lookups: lookups_at,
    }
}

struct Named {
    relay: Relay,
    address: SocketAddr,
    leaf: Leaf,
    /// The name it is reached by.
    host: String,
}

/// A relay that checks certificates, with its own of `role`. Siblings may
/// hear each other.
fn relay(pki: &Pki, role: ServerRole, name: &str) -> Named {
    named(pki, role, name, pki.leaf(role, name))
}

/// A relay below whose certificate lets it serve `serves`.
fn relay_serving(pki: &Pki, name: &str, serves: &[&str]) -> Named {
    let host = device_auth::server_name(ServerRole::Relay, name);
    let leaf = pki.issuer.relay_serving(name, &host, serves, &[]).unwrap();
    named(pki, ServerRole::Relay, name, leaf)
}

fn named(pki: &Pki, role: ServerRole, name: &str, leaf: Leaf) -> Named {
    let endpoint = Endpoint::server(pki.server(&leaf), loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_device_certificates(Limits::default(), name);
    relay.set_rules(Rules::parse("** subscribe {parent}/**").unwrap());
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    Named {
        relay,
        address,
        leaf,
        host: device_auth::server_name(role, name),
    }
}

/// Makes a core relay of `core`: it pushes to the location server, says
/// there where it is reached, and looks devices up there.
fn locate(pki: &Pki, locations: &Locations, core: &Named, reached_at: Addresses) {
    core.relay.push_locations(
        Endpoint::client(loopback()).unwrap(),
        pki.client(&core.leaf),
        &[locations.pushed],
        &ls1(),
        reached_at,
    );
    let lookups = LookupClient::new(
        Endpoint::client(loopback()).unwrap(),
        lookup::identified_client_config(
            pki.roots(),
            core.leaf.certificate.clone(),
            core.leaf.private_key(),
        )
        .unwrap(),
        vec![locations.lookups],
        &ls1(),
    );
    core.relay.set_locator(Locator {
        lookups,
        own: None,
        endpoint: Endpoint::client(loopback()).unwrap(),
        config: pki.client(&core.leaf),
        server_name: "localhost".to_string(),
        across: Vec::new(),
    });
}

async fn link(pki: &Pki, below: &Named, above: &Named) {
    let relay = below.relay.clone();
    let (config, address) = (pki.client(&below.leaf), above.address);
    let host = above.host.clone();
    spawn_local(async move {
        let endpoint = Endpoint::client(loopback()).unwrap();
        let _ = relay
            .connect_upstream(&endpoint, config, address, &host)
            .await;
    });
    until(|| below.relay.upstream_connected()).await;
}

/// A device with its certificate.
async fn device(pki: &Pki, at: &Named, name: &str) -> Session {
    let leaf = pki.issuer.client(name).unwrap();
    let limits = transport(8, 8, WAIT, None).unwrap();
    let config = device_client_config(
        pki.roots(),
        limits,
        Some((leaf.certificate.clone(), leaf.private_key())),
        moqt_quic::KeyExchange::P256,
    )
    .unwrap();
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(config, at.address, &at.host)
        .unwrap()
        .await
        .unwrap();
    let options = vec![
        KeyValue::Int(
            moqt_location::CONNECT_COUNT_OPTION,
            moqt_location::next_connect_count(0),
        ),
        implementation_option(),
    ];
    within(Session::start(connection, Role::Client, options))
        .await
        .unwrap()
}

fn ns(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

#[tokio::test]
async fn a_call_crosses_the_network_with_every_certificate_checked() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        let c2 = relay(&pki, ServerRole::CoreRelay, "c2");
        // Where c1 is, another relay has the internal address c2 says it
        // has: its certificate tells them apart.
        let another = relay(&pki, ServerRole::CoreRelay, "c3");
        locate(&pki, &locations, &c1, Addresses::default());
        let reached_at = Addresses {
            internal: vec![another.address],
            public: vec![c2.address],
        };
        locate(&pki, &locations, &c2, reached_at);
        let l2 = relay_serving(&pki, "l2", &["xx/acme/**"]);
        let l3 = relay_serving(&pki, "l3", &["xx/acme/**"]);
        link(&pki, &l2, &c1).await;
        link(&pki, &l3, &c2).await;
        until(|| locations.server.stats().devices == 2).await;

        let caller_name = "xx/acme/site7/b";
        let caller = device(&pki, &l3, caller_name).await;
        until(|| {
            locations
                .server
                .locate(caller_name.as_bytes())
                .is_some_and(|located| &*located.relay == "c2")
        })
        .await;
        let callee = device(&pki, &l2, "xx/acme/site7/a").await;
        let holding = callee.clone();
        let held = spawn_local(async move {
            let waiting = Parameters {
                rendezvous_timeout: Some(1 << 40),
                ..Parameters::default()
            };
            holding
                .subscribe(ns(caller_name), b"to-a".to_vec(), waiting)
                .await
        });
        // c1 looks the caller up and links to c2 as a peer.
        until(|| c2.relay.stats().waiting == 1).await;
        let _publication = within(caller.publish(
            ns(caller_name),
            b"to-a".to_vec(),
            6,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        let header = SubgroupHeader {
            track_alias: 6,
            group: 0,
            subgroup: SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: true,
            first_object: true,
        };
        let mut writer = within(caller.open_subgroup(header)).await.unwrap();
        let object = SubgroupObject {
            object: 0,
            properties: None,
            content: ObjectContent::Payload(b"checked all the way"),
        };
        writer.write(&object).await.unwrap();
        writer.finish();
        let mut stream = within(callee.accept_subgroup()).await.unwrap();
        let object = within(stream.next()).await.unwrap().unwrap();
        assert!(matches!(
            object.object.content,
            ObjectContent::Payload(b"checked all the way")
        ));
        // Nobody was refused on the way.
        for named in [&c1, &c2, &l2, &l3] {
            assert_eq!(named.relay.stats().devices_refused, 0);
        }
    })
    .await;
}

/// A relay below links up only to the relay it named: a server whose
/// certificate is valid for that name as a host, but names another role,
/// is refused.
#[tokio::test]
async fn a_relay_below_refuses_a_relay_above_of_another_role() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let c1 = device_auth::server_name(ServerRole::CoreRelay, "c1");
        // A call server's certificate, valid for c1's name.
        let impostor = pki
            .issuer
            .server_role(ServerRole::CallServer, "rs", &c1)
            .unwrap();
        let endpoint = Endpoint::server(pki.server(&impostor), loopback()).unwrap();
        let address = endpoint.local_addr().unwrap();
        let above = Relay::with_device_certificates(Limits::default(), "c1");
        let serving = above.clone();
        spawn_local(async move { serving.serve(endpoint).await });

        let l2 = relay(&pki, ServerRole::Relay, "l2");
        let linked = within(l2.relay.connect_upstream(
            &Endpoint::client(loopback()).unwrap(),
            pki.client(&l2.leaf),
            address,
            &c1,
        ))
        .await;
        assert!(linked.is_err(), "linked to a call server as a relay above");
        assert!(!l2.relay.upstream_connected());
    })
    .await;
}

/// A device's waiting subscription to its own incoming track.
fn wait_in(
    session: &Session,
    name: &str,
) -> tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>> {
    let (session, namespace) = (session.clone(), ns(name));
    spawn_local(async move {
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        session.subscribe(namespace, b"in".to_vec(), waiting).await
    })
}

/// A relay below serves only what its certificate names:
/// a device outside it is never located through it, and nothing outside
/// it is asked for above.
#[tokio::test]
async fn a_relay_below_serves_only_what_its_certificate_names() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        locate(&pki, &locations, &c1, Addresses::default());
        let l2 = relay_serving(&pki, "l2", &["xx/acme/**"]);
        link(&pki, &l2, &c1).await;

        let (inside, outside) = ("xx/acme/site7/a", "xx/globex/site1/x");
        let acme = device(&pki, &l2, inside).await;
        let globex = device(&pki, &l2, outside).await;
        until(|| locations.server.locate(inside.as_bytes()).is_some()).await;
        until(|| c1.relay.stats().relay_lines_outside >= 1).await;
        assert!(locations.server.locate(outside.as_bytes()).is_none());

        // Asked for above: refused outside, waiting inside.
        let refused = within(wait_in(&globex, outside)).await.unwrap();
        let Err(moqt_quic::Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, moqt::request_error::UNAUTHORIZED);
        let _waiting = wait_in(&acme, inside);
        until(|| c1.relay.stats().waiting == 1).await;
        assert_eq!(c1.relay.stats().relays_scoped, 1);
    })
    .await;
}

/// A device puts a call into a pool, a namespace other than its own, only
/// where the rules of its relay let it; and below a relay whose
/// certificate serves the pool too, else nobody above sees the call.
#[tokio::test]
async fn a_call_goes_into_a_pool_where_rules_and_certificates_allow_it() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        locate(&pki, &locations, &c1, Addresses::default());
        let l2 = relay_serving(&pki, "l2", &["xx/acme/**"]);
        let l3 = relay_serving(&pki, "l3", &["xx/acme/**", "pool/**"]);
        link(&pki, &l2, &c1).await;
        link(&pki, &l3, &c1).await;

        let leaf = pki.leaf(ServerRole::CallServer, "s1");
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(pki.client(&leaf), c1.address, &c1.host)
            .unwrap()
            .await
            .unwrap();
        let started = Session::start(connection, Role::Client, vec![implementation_option()]);
        let server = within(started).await.unwrap();
        let _watch = within(server.subscribe_tracks(ns("pool"), Parameters::default()))
            .await
            .unwrap();

        let call = |device: &Session, place: &str| {
            let (device, place) = (device.clone(), ns(place));
            let (track, none) = (b"call".to_vec(), Parameters::default());
            async move { within(device.publish(place, track, 5, none, Vec::new())).await }
        };
        let code = |answer: Result<moqt_quic::Publication, moqt_quic::Error>| match answer {
            Err(moqt_quic::Error::Refused(error)) => error.code,
            Err(error) => panic!("failed otherwise: {error}"),
            Ok(_) => panic!("not refused"),
        };
        let at_c1 = device(&pki, &c1, "xx/acme/site7/a").await;
        let at_l2 = device(&pki, &l2, "xx/acme/site8/b").await;
        let at_l3 = device(&pki, &l3, "xx/acme/site9/c").await;
        for device in [&at_c1, &at_l2, &at_l3] {
            let answer = call(device, "pool/41").await;
            assert_eq!(code(answer), moqt::request_error::UNAUTHORIZED);
        }

        for named in [&c1, &l2, &l3] {
            let rules = Rules::parse("xx/acme/** publish pool/*").unwrap();
            named.relay.set_rules(rules);
        }
        for (device, place) in [(&at_c1, "pool/41"), (&at_l3, "pool/43")] {
            let (answer, request) = tokio::join!(call(device, place), async {
                let incoming = within(server.accept_request()).await.unwrap();
                let request = within(incoming.request()).await.unwrap().unwrap();
                let place = match &request.message {
                    moqt::Message::Publish { namespace, .. } => namespace.clone(),
                    other => panic!("not a PUBLISH: {other:?}"),
                };
                (place, within(request.accept_publish()).await.unwrap())
            });
            answer.expect("the call was refused");
            assert_eq!(request.0, ns(place));
        }
        // Below l2 the device is told that nobody listens: c1 takes no such
        // track from l2.
        let answer = call(&at_l2, "pool/42").await;
        assert_eq!(code(answer), moqt::request_error::UNINTERESTED);
        // Not deeper in the pool than the rule says.
        let answer = call(&at_c1, "pool/xx/44").await;
        assert_eq!(code(answer), moqt::request_error::UNAUTHORIZED);
    })
    .await;
}

/// Who speaks to a device has it, by the name in its certificate: another
/// server is refused, and the same one that moves to another core relay is
/// not.
#[tokio::test]
async fn a_server_that_speaks_to_a_device_is_known_by_its_certificate() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        let c2 = relay(&pki, ServerRole::CoreRelay, "c2");
        for core in [&c1, &c2] {
            let reached_at = Addresses {
                internal: vec![core.address],
                public: Vec::new(),
            };
            locate(&pki, &locations, core, reached_at);
        }
        let server = |name: &str, at: &Named| {
            let config = pki.client(&pki.leaf(ServerRole::CallServer, name));
            let (address, host) = (at.address, at.host.clone());
            async move {
                let endpoint = Endpoint::client(loopback()).unwrap();
                let connecting = endpoint.connect_with(config, address, &host).unwrap();
                let options = vec![implementation_option()];
                let started = Session::start(connecting.await.unwrap(), Role::Client, options);
                within(started).await.unwrap()
            }
        };
        let speak = |server: &Session| {
            let (server, track) = (server.clone(), b"in".to_vec());
            let (none, device) = (Parameters::default(), ns("xx/acme/site7/d"));
            async move { within(server.publish(device, track, 9, none, Vec::new())).await }
        };
        let target = device(&pki, &c2, "xx/acme/site7/d").await;
        until(|| locations.server.locate(b"xx/acme/site7/d").is_some()).await;
        let incoming = wait_in(&target, "xx/acme/site7/d");
        until(|| c2.relay.stats().waiting == 1).await;

        let first = server("s1", &c1).await;
        let _first = speak(&first).await.expect("the first one speaks");
        let _incoming = within(incoming).await.unwrap().unwrap();
        for at in [&c1, &c2] {
            let second = server("s2", at).await;
            let Err(moqt_quic::Error::Refused(error)) = speak(&second).await else {
                panic!("the second one is not refused")
            };
            assert_eq!(error.code, moqt::request_error::NOT_SUPPORTED);
        }
        let moved = server("s1", &c2).await;
        let _moved = speak(&moved).await.expect("it is the same one");
    })
    .await;
}

/// A list only for listening: a relay below may subscribe to what
/// its certificate says it hears, prefix requests included, and fetch it,
/// and may neither publish nor announce it.
#[tokio::test]
async fn a_relay_below_only_listens_to_what_it_hears() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        locate(&pki, &locations, &c1, Addresses::default());
        let scope = device_auth::Scope {
            serves: vec!["xx/acme/**".to_string()],
            hears: vec!["fw/**".to_string()],
            relays: Vec::new(),
        };
        let host = device_auth::server_name(ServerRole::Relay, "l2");
        let leaf = pki.issuer.relay_scoped("l2", &host, &scope, None).unwrap();
        // The relay below itself, by hand, to ask what a relay would not.
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(pki.client(&leaf), c1.address, &c1.host)
            .unwrap()
            .await
            .unwrap();
        let options = moqt_location::relay_options(b"l2", moqt_location::next_connect_count(0));
        let l2 = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        until(|| c1.relay.stats().relays_scoped == 1).await;

        let unauthorized = |error: moqt_quic::Error| {
            let moqt_quic::Error::Refused(error) = error else {
                panic!("not refused: {error:?}")
            };
            assert_eq!(error.code, moqt::request_error::UNAUTHORIZED);
        };
        // Announcing and publishing what it only hears: refused.
        let announced = within(l2.publish_namespace(ns("fw/model-a"), Parameters::default()));
        unauthorized(announced.await.err().expect("announced"));
        let published = within(l2.publish(
            ns("fw/model-a"),
            b"image".to_vec(),
            1,
            Parameters::default(),
            Vec::new(),
        ));
        unauthorized(published.await.err().expect("published"));
        // Listening is allowed: the names under the prefix, and a track
        // that is not there yet, for which it waits.
        let _names = within(l2.subscribe_namespace(ns("fw"), Parameters::default()))
            .await
            .unwrap();
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        let (session, namespace) = (l2.clone(), ns("fw/model-a"));
        let _waits = spawn_local(async move {
            session
                .subscribe(namespace, b"image".to_vec(), waiting)
                .await
        });
        until(|| c1.relay.stats().waiting == 1).await;
        // A fetch too: it reaches the track, of which there is none, and
        // is not refused for what the relay may do.
        let fetching = l2.fetch(ns("fw/model-a"), b"other".to_vec(), Parameters::default());
        match within(fetching).await {
            Err(moqt_quic::Error::Refused(error)) => {
                assert_ne!(error.code, moqt::request_error::UNAUTHORIZED)
            }
            Err(other) => panic!("the fetch failed: {other:?}"),
            Ok(_) => {}
        }
        // What it hears is not what it serves.
        unauthorized(
            within(l2.subscribe_namespace(ns("keys"), Parameters::default()))
                .await
                .err()
                .expect("heard"),
        );
        // What it serves, as before, both ways.
        let _own = within(l2.publish_namespace(ns("xx/acme/site7/a"), Parameters::default()))
            .await
            .unwrap();
    })
    .await;
}

/// One session per name also for a server that renews its
/// certificate on its own path: when it connects again, its
/// older session is closed. Before, it was only forgotten.
#[tokio::test]
async fn a_renewing_servers_older_session_is_closed() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        let leaf = pki.leaf(ServerRole::Relay, "l9");
        // A relay's certificate and no relay's name in SETUP: it renews.
        let renewing = |connect_count: u64| {
            let connecting = Endpoint::client(loopback())
                .unwrap()
                .connect_with(pki.client(&leaf), c1.address, &c1.host)
                .unwrap();
            async move {
                let options = vec![
                    KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, connect_count),
                    implementation_option(),
                ];
                within(Session::start(
                    connecting.await.unwrap(),
                    Role::Client,
                    options,
                ))
                .await
                .unwrap()
            }
        };
        let first = renewing(1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(first.connection().close_reason().is_none());
        let second = renewing(2).await;
        within(first.closed()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(second.connection().close_reason().is_none());
    })
    .await;
}

/// A relay certificate without a list may serve nothing.
#[tokio::test]
async fn a_relay_without_a_list_serves_nothing() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        locate(&pki, &locations, &c1, Addresses::default());
        let l4 = relay(&pki, ServerRole::Relay, "l4");
        link(&pki, &l4, &c1).await;
        let name = "xx/acme/site7/a";
        let _acme = device(&pki, &l4, name).await;
        until(|| c1.relay.stats().relay_lines_outside >= 1).await;
        assert!(locations.server.locate(name.as_bytes()).is_none());
    })
    .await;
}

/// The file at the relay above only narrows: a relay below it narrows is
/// closed and, linked again, serves only what both allow; a file that
/// takes nothing away closes nothing.
#[tokio::test]
async fn the_file_narrows_what_a_relay_below_serves() {
    run(async {
        let pki = Pki {
            issuer: Issuer::new("issuer").unwrap(),
        };
        let locations = location_server(&pki);
        let c1 = relay(&pki, ServerRole::CoreRelay, "c1");
        locate(&pki, &locations, &c1, Addresses::default());
        let l2 = relay_serving(&pki, "l2", &["xx/acme/**"]);
        link(&pki, &l2, &c1).await;

        // The same as its certificate: nothing taken away.
        let same = RelayScopes::parse("l2 serves xx/acme/**").unwrap();
        assert_eq!(c1.relay.set_relay_scopes(same), 0);
        // One site only: l2 is closed.
        let narrower = RelayScopes::parse("l2 serves xx/acme/site7/**").unwrap();
        assert_eq!(c1.relay.set_relay_scopes(narrower), 1);
        until(|| !l2.relay.upstream_connected()).await;

        link(&pki, &l2, &c1).await;
        let (kept, cut) = ("xx/acme/site7/a", "xx/acme/site9/z");
        let _kept = device(&pki, &l2, kept).await;
        let _cut = device(&pki, &l2, cut).await;
        until(|| locations.server.locate(kept.as_bytes()).is_some()).await;
        until(|| c1.relay.stats().relay_lines_outside >= 1).await;
        assert!(locations.server.locate(cut.as_bytes()).is_none());
        // Without the file, the certificate alone: widened, nothing closed.
        assert_eq!(c1.relay.set_relay_scopes(RelayScopes::default()), 0);
        assert!(l2.relay.upstream_connected());
    })
    .await;
}
