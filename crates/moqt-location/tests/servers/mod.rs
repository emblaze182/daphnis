//! A network of checking location servers and relays that push to them, for
//! the tests of what location servers tell each other. Over real QUIC on
//! loopback.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{Feed, LocationServer};
use moqt_quic::{
    device_server_config, implementation_option, server_client_config, transport, Session,
};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, JoinHandle, LocalSet};

pub const WAIT: Duration = Duration::from_secs(10);
/// How long a server is filled at most, in tests that do not wait for it.
pub const LONG: Duration = Duration::from_secs(60);

pub async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

pub async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

pub async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

pub fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

pub fn device(number: u32) -> Vec<u8> {
    format!("xx/acme/{number}").into_bytes()
}

/// A network's issuer, and what its servers show.
pub struct Network(pub Issuer);

impl Network {
    pub fn new() -> Network {
        Network(Issuer::new("issuer").unwrap())
    }

    pub fn leaf(&self, role: ServerRole, name: &str) -> Leaf {
        self.0.server_role(role, name, "localhost").unwrap()
    }

    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.0.certificate()).unwrap();
        roots
    }

    /// How a server with this role and name connects to another.
    pub fn shows(&self, role: ServerRole, name: &str) -> ClientConfig {
        let leaf = self.leaf(role, name);
        let limits = transport(4, 4, WAIT, Some(Duration::from_secs(1))).unwrap();
        server_client_config(
            self.roots(),
            limits,
            leaf.certificate.clone(),
            leaf.private_key(),
        )
        .unwrap()
    }
}

/// A checking location server, alive as long as its tasks.
pub struct Server {
    pub server: LocationServer,
    pub pushed: SocketAddr,
    pub lookups: SocketAddr,
    pub endpoints: Vec<Endpoint>,
    pub tasks: Vec<JoinHandle<()>>,
}

impl Server {
    /// Started, and filled from `others` unless that is empty.
    pub fn start(network: &Network, name: &str, others: &[SocketAddr], fill: Duration) -> Server {
        let own = network.leaf(ServerRole::LocationServer, name);
        let server = LocationServer::checking();
        let mut tasks = Vec::new();
        if !others.is_empty() {
            let filling = server.fill_from(
                Endpoint::client(loopback()).unwrap(),
                network.shows(ServerRole::LocationServer, name),
                others.to_vec(),
                "localhost".to_string(),
                fill,
            );
            tasks.push(spawn_local(filling));
        }
        let certificate = || vec![own.certificate.clone()];
        let issuer = network.0.certificate();
        let limits = transport(4, 4, WAIT, None).unwrap();
        let config =
            device_server_config(certificate(), own.private_key(), limits, issuer.clone()).unwrap();
        let endpoint = Endpoint::server(config, loopback()).unwrap();
        let config =
            lookup::checking_server_config(certificate(), own.private_key(), issuer).unwrap();
        let asked = Endpoint::server(config, loopback()).unwrap();
        let (pushed, lookups) = (endpoint.local_addr().unwrap(), asked.local_addr().unwrap());
        let endpoints = vec![endpoint.clone(), asked.clone()];
        let serving = server.clone();
        tasks.push(spawn_local(async move { serving.serve(endpoint).await }));
        let serving = server.clone();
        tasks.push(spawn_local(async move {
            serving.serve_lookups(asked, 100).await
        }));
        Server {
            server,
            pushed,
            lookups,
            endpoints,
            tasks,
        }
    }

    pub fn end(&self) {
        for task in &self.tasks {
            task.abort();
        }
        for endpoint in &self.endpoints {
            endpoint.close(0u32.into(), b"over");
        }
    }

    /// The connect count of a device here, and where it is reached.
    pub fn knows(&self, number: u32) -> Option<(String, u64)> {
        let located = self.server.locate(&device(number))?;
        Some((located.relay.to_string(), located.connect_count))
    }
}

/// A core relay that pushes its feed to location servers.
pub struct Relay {
    pub name: &'static str,
    pub feed: Feed,
    pub config: ClientConfig,
}

impl Relay {
    pub fn new(network: &Network, name: &'static str) -> Relay {
        Relay {
            name,
            feed: Feed::new(),
            config: network.shows(ServerRole::CoreRelay, name),
        }
    }

    /// Pushes to one server until the session given back is closed.
    pub async fn push(&self, to: &Server) -> Session {
        let endpoint = Endpoint::client(loopback()).unwrap();
        let connecting = endpoint
            .connect_with(self.config.clone(), to.pushed, "localhost")
            .unwrap();
        let options = vec![implementation_option()];
        let session = Session::start(within(connecting).await.unwrap(), Role::Client, options);
        let session = within(session).await.unwrap();
        let (feed, name, pushing) = (self.feed.clone(), self.name, session.clone());
        spawn_local(async move {
            let _keep = endpoint;
            let _ = feed.push(&pushing, name).await;
        });
        session
    }
}

pub fn close(session: &Session) {
    session.close(moqt::session_error::NO_ERROR, "over");
}

pub fn asker(network: &Network, endpoint: &Endpoint, servers: &[&Server]) -> LookupClient {
    let leaf = network.leaf(ServerRole::CallServer, "t1");
    let config = lookup::identified_client_config(
        network.roots(),
        leaf.certificate.clone(),
        leaf.private_key(),
    );
    LookupClient::new(
        endpoint.clone(),
        config.unwrap(),
        servers.iter().map(|server| server.lookups).collect(),
        "localhost",
    )
}
