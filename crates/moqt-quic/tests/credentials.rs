//! Certificates swapped while the endpoint runs:
//! the next handshake shows the new one, either way, running
//! connections go on, and no ticket from before the swap resumes a
//! connection on the old certificate.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt_quic::{
    client_config, client_config_from, device_server_config, server_config_from, transport,
    Credentials,
};
use quinn::rustls::pki_types::CertificateDer;
use quinn::rustls::RootCertStore;
use quinn::{Connection, Endpoint};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn limits() -> quinn::TransportConfig {
    transport(8, 8, Duration::from_secs(10), None).unwrap()
}

fn roots(issuer: &Issuer) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(issuer.certificate()).unwrap();
    roots
}

fn credentials(leaf: &Leaf) -> Credentials {
    Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap()
}

/// The certificate the other side showed.
fn shown(connection: &Connection) -> CertificateDer<'static> {
    let chain = connection.peer_identity().unwrap();
    let chain = chain.downcast::<Vec<CertificateDer<'static>>>().unwrap();
    chain[0].clone()
}

/// A server showing `credentials`; it reports each client certificate it
/// sees, and keeps every connection open.
fn serve(
    config: quinn::ServerConfig,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<Option<CertificateDer<'static>>>,
) {
    let server = Endpoint::server(config, loopback()).unwrap();
    let address = server.local_addr().unwrap();
    let (report, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let report = report.clone();
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    let certificate = connection.peer_identity().and_then(|chain| {
                        let chain = chain.downcast::<Vec<CertificateDer<'static>>>().ok()?;
                        chain.first().cloned()
                    });
                    let _ = report.send(certificate);
                    connection.closed().await;
                }
            });
        }
    });
    (address, seen)
}

async fn connect(client: &Endpoint, config: quinn::ClientConfig, to: SocketAddr) -> Connection {
    let connection = client
        .connect_with(config, to, "localhost")
        .unwrap()
        .await
        .unwrap();
    // Long enough for the server's ticket to arrive.
    tokio::time::sleep(Duration::from_millis(100)).await;
    connection
}

#[tokio::test]
async fn a_new_certificate_goes_to_the_next_connection_and_the_running_ones_go_on() {
    let issuer = Issuer::new("test issuer").unwrap();
    let old = issuer
        .server_role(ServerRole::CoreRelay, "c1", "localhost")
        .unwrap();
    let new = issuer
        .server_role(ServerRole::CoreRelay, "c1", "localhost")
        .unwrap();
    let shows = credentials(&old);
    let (address, _) = serve(
        server_config_from(&shows, limits(), None, moqt_quic::KeyExchange::HybridOrP256).unwrap(),
    );
    let client = Endpoint::client(loopback()).unwrap();

    let running = connect(
        &client,
        client_config(roots(&issuer), limits()).unwrap(),
        address,
    )
    .await;
    assert_eq!(shown(&running), old.certificate);

    shows
        .replace(new.certificate.clone(), new.private_key())
        .unwrap();
    let (_, until) = device_auth::validity(&new.certificate).unwrap();
    assert_eq!(shows.not_after(), until);
    let next = connect(
        &client,
        client_config(roots(&issuer), limits()).unwrap(),
        address,
    )
    .await;
    assert_eq!(shown(&next), new.certificate, "the next handshake");
    assert!(running.close_reason().is_none(), "the running one goes on");
    let mut stream = running.open_uni().await.unwrap();
    stream.write_all(b"still here").await.unwrap();

    // A certificate and a key that do not belong together change nothing.
    assert!(shows
        .replace(old.certificate.clone(), new.private_key())
        .is_err());
    assert_eq!(shows.certificate(), new.certificate);
}

#[tokio::test]
async fn a_ticket_from_before_a_swap_resumes_nothing() {
    let issuer = Issuer::new("test issuer").unwrap();
    let old = issuer
        .server_role(ServerRole::CoreRelay, "c1", "localhost")
        .unwrap();
    let new = issuer
        .server_role(ServerRole::CoreRelay, "c1", "localhost")
        .unwrap();
    let shows = credentials(&old);
    let (address, _) = serve(
        server_config_from(&shows, limits(), None, moqt_quic::KeyExchange::HybridOrP256).unwrap(),
    );
    let client = Endpoint::client(loopback()).unwrap();
    // One configuration, so one ticket store, as one device has.
    let device = client_config(roots(&issuer), limits()).unwrap();
    let first = connect(&client, device.clone(), address).await;
    first.close(0u32.into(), b"reconnect");
    let resumed = connect(&client, device.clone(), address).await;
    assert_eq!(shown(&resumed), old.certificate);
    resumed.close(0u32.into(), b"reconnect");

    shows
        .replace(new.certificate.clone(), new.private_key())
        .unwrap();
    // Resumed, the connection would carry the old certificate on.
    let after = connect(&client, device, address).await;
    assert_eq!(shown(&after), new.certificate, "a full handshake");
}

#[tokio::test]
async fn a_client_shows_its_new_certificate_at_its_next_connection() {
    let issuer = Issuer::new("test issuer").unwrap();
    let server = issuer.server("localhost").unwrap();
    let config = device_server_config(
        vec![server.certificate.clone()],
        server.private_key(),
        limits(),
        issuer.certificate(),
    )
    .unwrap();
    let (address, mut seen) = serve(config);
    let soon = SystemTime::now() + Duration::from_secs(3600);
    let old = issuer
        .server_role_until(ServerRole::Relay, "l1", "localhost", soon)
        .unwrap();
    let new = issuer
        .server_role(ServerRole::Relay, "l1", "localhost")
        .unwrap();
    let shows = credentials(&old);
    // One configuration, with its ticket store, for every connection.
    let config = client_config_from(roots(&issuer), limits(), &shows).unwrap();
    let client = Endpoint::client(loopback()).unwrap();
    for _ in 0..2 {
        let connection = connect(&client, config.clone(), address).await;
        assert_eq!(seen.recv().await.unwrap(), Some(old.certificate.clone()));
        connection.close(0u32.into(), b"reconnect");
    }
    shows
        .replace(new.certificate.clone(), new.private_key())
        .unwrap();
    // Resumed with a ticket from before, the server would see the old one.
    let _connection = connect(&client, config, address).await;
    assert_eq!(seen.recv().await.unwrap(), Some(new.certificate.clone()));
}
