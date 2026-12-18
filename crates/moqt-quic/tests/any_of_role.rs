//! A client that takes any server of one role in its own network, whatever
//! name it asked for, as a relay does with the directors it found by a DNS
//! name: the certificate's chain is checked, and its role, not its name.

use device_auth::pki::Issuer;
use device_auth::ServerRole;
use moqt_quic::{client_config_for_any, server_config_from, transport, Credentials};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::net::SocketAddr;
use std::time::Duration;

/// A server with a certificate for `role` and `name` from `issuer`,
/// accepting every connection; its address.
fn server(issuer: &Issuer, role: ServerRole, name: &str) -> SocketAddr {
    let leaf = issuer.server_role(role, name, "somewhere.example").unwrap();
    let credentials = Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap();
    let limits = transport(4, 4, Duration::from_secs(5), None).unwrap();
    let config = server_config_from(
        &credentials,
        limits,
        None,
        moqt_quic::KeyExchange::HybridOrP256,
    )
    .unwrap();
    let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    connection.closed().await;
                }
            });
        }
    });
    address
}

#[tokio::test]
async fn any_server_of_the_role_is_taken_and_no_other() {
    let issuer = Issuer::new("test issuer").unwrap();
    let relay = issuer
        .server_role(ServerRole::CoreRelay, "r1", "r1.example")
        .unwrap();
    let credentials = Credentials::new(relay.certificate.clone(), relay.private_key()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.certificate()).unwrap();
    let limits = transport(4, 4, Duration::from_secs(5), None).unwrap();
    let config = client_config_for_any(roots, limits, &credentials, ServerRole::Director).unwrap();
    let client = Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    let connect = |at: SocketAddr| {
        let connecting = client
            .connect_with(config.clone(), at, "directors.example.net")
            .unwrap();
        async move { tokio::time::timeout(Duration::from_secs(5), connecting).await }
    };
    // A director, though its certificate names neither the name asked for
    // nor any other the client knew.
    let director = server(&issuer, ServerRole::Director, "d7");
    let connected = connect(director).await.unwrap();
    assert!(connected.is_ok(), "{connected:?}");
    // Not a location server of the same issuer.
    let location = server(&issuer, ServerRole::LocationServer, "ls1");
    assert!(connect(location).await.unwrap().is_err());
    // Not a director from another issuer.
    let stranger = Issuer::new("another issuer").unwrap();
    let other = server(&stranger, ServerRole::Director, "d7");
    assert!(connect(other).await.unwrap().is_err());
}
