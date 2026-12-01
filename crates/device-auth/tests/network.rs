//! The network's name, set per deployment (one process here, as it is
//! fixed for a process once set): every name on the wire follows it.

use device_auth::{identity_of_name, server_name, set_network, Identity, ServerRole};

#[test]
fn every_name_on_the_wire_follows_the_network_name() {
    assert!(set_network("Acme").is_err(), "upper case");
    assert!(set_network("-acme").is_err(), "a leading hyphen");
    assert!(set_network("").is_err(), "empty");
    set_network("acme-net").unwrap();
    assert!(set_network("other").is_err(), "set once only");

    assert_eq!(device_auth::network(), "acme-net");
    assert_eq!(server_name(ServerRole::Relay, "l3"), "l3.relay.acme-net");
    assert_eq!(
        server_name(ServerRole::CallServer, "r1"),
        "r1.call-server.acme-net"
    );
    assert_eq!(device_auth::serves_prefix(), "acme-net-serves:");
    assert_eq!(device_auth::relays_prefix(), "acme-net-relays:");
    assert_eq!(device_auth::alpn("lookup-1"), b"acme-net-lookup-1");
    assert_eq!(
        identity_of_name("l3.relay.acme-net"),
        Some(Identity::Server {
            role: ServerRole::Relay,
            name: "l3".to_string()
        })
    );
    // A name of another network is no server here: read as a device name,
    // which no relay admits as a server.
    assert_eq!(
        identity_of_name("l3.relay.relay-net"),
        Some(Identity::Device("l3.relay.relay-net".to_string()))
    );
}
