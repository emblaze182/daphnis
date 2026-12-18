//! An expired client certificate and TLS 1.3 session resumption. Short certificate lifetimes replace revocation lists: a
//! removed server or device stops renewing, and its certificate expires.
//! A resumed connection skips the TLS check of the certificate, and the
//! identity comes back with the ticket, so the identity must still be
//! refused once the certificate has expired.

use device_auth::pki::{Issuer, Leaf};
use device_auth::Identity;
use moqt_quic::{device_client_config, device_server_config, transport};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::net::SocketAddr;
use std::time::{Duration, SystemTime};
use tokio::sync::mpsc;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// What the server saw of one connect: the identity it read, or why the
/// handshake failed.
type Seen = Result<Option<Identity>, String>;

fn device_config(issuer: &Issuer, leaf: &Leaf) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(issuer.certificate()).unwrap();
    let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
    device_client_config(
        roots,
        limits,
        Some((leaf.certificate.clone(), leaf.private_key())),
        moqt_quic::KeyExchange::P256,
    )
    .unwrap()
}

async fn connect(
    client: &Endpoint,
    config: ClientConfig,
    server: SocketAddr,
    seen: &mut mpsc::UnboundedReceiver<Seen>,
) -> Seen {
    let connection = client
        .connect_with(config, server, "localhost")
        .unwrap()
        .await;
    let result = tokio::time::timeout(Duration::from_secs(5), seen.recv())
        .await
        .expect("the server saw the connect")
        .unwrap();
    if let Ok(connection) = connection {
        // Long enough for the server's ticket to arrive.
        tokio::time::sleep(Duration::from_millis(100)).await;
        connection.close(0u32.into(), b"done");
    }
    result
}

#[tokio::test]
async fn an_expired_certificate_names_nobody_even_on_a_resumed_connection() {
    let issuer = Issuer::new("test issuer").unwrap();
    let server_leaf = issuer.server("localhost").unwrap();
    let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
    let config = device_server_config(
        vec![server_leaf.certificate.clone()],
        server_leaf.private_key(),
        limits,
        issuer.certificate(),
    )
    .unwrap();
    let server = Endpoint::server(config, loopback()).unwrap();
    let address = server.local_addr().unwrap();
    let (report, mut seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let report = report.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(connection) => {
                        let _ = report.send(Ok(device_auth::peer_identity(&connection)));
                        connection.closed().await;
                    }
                    Err(error) => {
                        let _ = report.send(Err(error.to_string()));
                    }
                }
            });
        }
    });
    let client = Endpoint::client(loopback()).unwrap();
    let name = "xx/acme/4711";
    let device = Identity::Device(name.to_string());

    // Valid for 2 more seconds. One configuration keeps the device's ticket.
    let leaf = issuer
        .client_until(name, SystemTime::now() + Duration::from_secs(2))
        .unwrap();
    let with_ticket = device_config(&issuer, &leaf);
    let first = connect(&client, with_ticket.clone(), address, &mut seen).await;
    assert_eq!(first, Ok(Some(device.clone())), "valid: a full handshake");
    let again = connect(&client, with_ticket.clone(), address, &mut seen).await;
    assert_eq!(again, Ok(Some(device.clone())), "valid: resumed");

    tokio::time::sleep(Duration::from_millis(3_500)).await;

    // Expired, with no ticket: the TLS check refuses it.
    let fresh = connect(&client, device_config(&issuer, &leaf), address, &mut seen).await;
    assert!(fresh.is_err(), "a full handshake is refused: {fresh:?}");
    // Expired, with a ticket: the handshake resumes, but names nobody.
    let resumed = connect(&client, with_ticket.clone(), address, &mut seen).await;
    assert_eq!(resumed, Ok(None), "a resumed connection names nobody");
}
