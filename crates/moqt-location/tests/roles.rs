//! Roles in certificates at the location server: only a core
//! relay pushes its location-update track, under its own name; only
//! telesto and core relays look devices up. Over real QUIC on loopback.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt_location::lookup::{self, Answer, LookupClient};
use moqt_location::{Feed, LocationServer};
use moqt_quic::{
    client_config, device_server_config, implementation_option, server_client_config, transport,
    Session,
};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(5);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// A push the location server took; dropping it ends the push.
struct Pushing(tokio::task::JoinHandle<Result<(), moqt_quic::Error>>);

impl Drop for Pushing {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A checking location server with its two endpoints, all certificates
/// from one issuer.
struct Setup {
    issuer: Issuer,
    server: LocationServer,
    pushed: SocketAddr,
    lookups: SocketAddr,
}

impl Setup {
    /// Must be called inside a `LocalSet`.
    fn start() -> Setup {
        let issuer = Issuer::new("issuer").unwrap();
        let own = issuer
            .server_role(ServerRole::LocationServer, "ls1", "localhost")
            .unwrap();
        let server = LocationServer::checking();
        let limits = transport(4, 4, WAIT, None).unwrap();
        let config = device_server_config(
            vec![own.certificate.clone()],
            own.private_key(),
            limits,
            issuer.certificate(),
        )
        .unwrap();
        let endpoint = Endpoint::server(config, loopback()).unwrap();
        let pushed = endpoint.local_addr().unwrap();
        {
            let server = server.clone();
            spawn_local(async move { server.serve(endpoint).await });
        }
        let config = lookup::checking_server_config(
            vec![own.certificate.clone()],
            own.private_key(),
            issuer.certificate(),
        )
        .unwrap();
        let endpoint = Endpoint::server(config, loopback()).unwrap();
        let lookups = endpoint.local_addr().unwrap();
        {
            let server = server.clone();
            spawn_local(async move { server.serve_lookups(endpoint, 100).await });
        }
        Setup {
            issuer,
            server,
            pushed,
            lookups,
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.certificate()).unwrap();
        roots
    }

    fn leaf(&self, role: ServerRole, name: &str) -> Leaf {
        self.issuer.server_role(role, name, "localhost").unwrap()
    }

    fn config(&self, leaf: Option<&Leaf>) -> ClientConfig {
        let limits = transport(4, 4, WAIT, None).unwrap();
        match leaf {
            Some(leaf) => server_client_config(
                self.roots(),
                limits,
                leaf.certificate.clone(),
                leaf.private_key(),
            )
            .unwrap(),
            None => client_config(self.roots(), limits).unwrap(),
        }
    }

    /// Pushes a feed with one device under the relay name `track`. Taken,
    /// the push goes on for as long as what is returned is kept.
    async fn push(&self, leaf: Option<&Leaf>, track: &str) -> Option<Pushing> {
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(self.config(leaf), self.pushed, "localhost")
            .unwrap()
            .await
            .unwrap();
        let session = within(Session::start(
            connection,
            Role::Client,
            vec![implementation_option()],
        ))
        .await
        .unwrap();
        let feed = Feed::new();
        let device = format!("xx/acme/{track}");
        feed.arrived(device.as_bytes(), 1, 1);
        let track = track.to_string();
        let pushing = spawn_local(async move {
            let _keep = &session;
            feed.push(&session, &track).await
        });
        let taken = within(async {
            loop {
                if self.server.lookup(device.as_bytes()).is_some() {
                    return true;
                }
                if pushing.is_finished() {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        if taken {
            Some(Pushing(pushing))
        } else {
            pushing.abort();
            None
        }
    }

    fn asker(&self, leaf: Option<&Leaf>) -> LookupClient {
        let config = match leaf {
            Some(leaf) => lookup::identified_client_config(
                self.roots(),
                leaf.certificate.clone(),
                leaf.private_key(),
            )
            .unwrap(),
            None => lookup::client_config(self.roots()).unwrap(),
        };
        LookupClient::new(
            Endpoint::client(loopback()).unwrap(),
            config,
            vec![self.lookups],
            "localhost",
        )
    }
}

#[tokio::test]
async fn only_a_core_relay_pushes_and_only_under_its_name() {
    run(async {
        let setup = Setup::start();
        let core = setup.leaf(ServerRole::CoreRelay, "c1");
        let _pushing = setup.push(Some(&core), "c1").await.expect("taken");
        // Under another core relay's name.
        assert!(setup.push(Some(&core), "c2").await.is_none());
        // A relay below reports through its link, never here.
        let local = setup.leaf(ServerRole::Relay, "l3");
        assert!(setup.push(Some(&local), "l3").await.is_none());
        let switch = setup.leaf(ServerRole::CallServer, "s1");
        assert!(setup.push(Some(&switch), "s1").await.is_none());
        // No certificate, or a device's.
        assert!(setup.push(None, "c3").await.is_none());
        let device = setup.issuer.client("xx/acme/4711").unwrap();
        assert!(setup.push(Some(&device), "c4").await.is_none());
        assert_eq!(setup.server.stats().devices, 1);
    })
    .await;
}

#[tokio::test]
async fn only_call_servers_and_core_relays_look_devices_up() {
    run(async {
        let setup = Setup::start();
        let core = setup.leaf(ServerRole::CoreRelay, "c1");
        let _pushing = setup.push(Some(&core), "c1").await.expect("taken");
        let device = b"xx/acme/c1";
        for (role, name) in [
            (ServerRole::CallServer, "s1"),
            (ServerRole::CoreRelay, "c2"),
        ] {
            let asker = setup.asker(Some(&setup.leaf(role, name)));
            let answer = within(asker.lookup(device, Duration::ZERO)).await;
            assert!(
                matches!(answer, Ok(Answer::Found { .. })),
                "{role:?}: {answer:?}"
            );
        }
        let local = setup.leaf(ServerRole::Relay, "l3");
        let device_leaf = setup.issuer.client("xx/acme/4711").unwrap();
        for leaf in [Some(&local), Some(&device_leaf), None] {
            let asker = setup.asker(leaf);
            let answer = within(asker.lookup(device, Duration::ZERO)).await;
            assert!(answer.is_err(), "{answer:?}");
        }
    })
    .await;
}
