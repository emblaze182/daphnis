//! Asking a director where to connect, as a relay below does: one
//! connection showing the asker's certificate, one request, one answer
//! in the form the crate describes, read back here.

use crate::{alpn, ConfigError, Place};
use moqt_quic::{unreached, Credentials};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::rustls::RootCertStore;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// The longest answer read.
const MAX_ANSWER: usize = 16 * 1024;

/// A director's answer, as an asker reads it; or a directors list as a
/// core relay gives it ([`crate::directors_json`]), with only `directors`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Answered {
    /// How long the answer may be kept, in seconds; 0 if not said.
    pub valid_for: u64,
    pub first: Option<Place>,
    pub second: Option<Place>,
    pub third: Option<Place>,
    pub failover: Vec<Place>,
    pub directors: Vec<Place>,
}

impl Answered {
    /// Reads an answer. `None` for what is not a JSON object, or has a
    /// place without a name or an address, or with an address that is no
    /// IP address and port of its kind.
    pub fn read(text: &[u8]) -> Option<Answered> {
        let value: Value = serde_json::from_slice(text).ok()?;
        let object = value.as_object()?;
        let one = |key: &str| -> Option<Option<Place>> {
            match object.get(key) {
                None => Some(None),
                Some(value) => Some(Some(read_place(value)?)),
            }
        };
        let list = |key: &str| -> Option<Vec<Place>> {
            match object.get(key) {
                None => Some(Vec::new()),
                Some(value) => value.as_array()?.iter().map(read_place).collect(),
            }
        };
        Some(Answered {
            valid_for: object.get("valid_for").and_then(Value::as_u64).unwrap_or(0),
            first: one("first")?,
            second: one("second")?,
            third: one("third")?,
            failover: list("failover")?,
            directors: list("directors")?,
        })
    }

    /// The relays named, each once, in the answer's order: `first`,
    /// `second`, `third`, then the failovers.
    pub fn relays(&self) -> Vec<&Place> {
        let mut named: Vec<&Place> = Vec::new();
        let all = self
            .first
            .iter()
            .chain(&self.second)
            .chain(&self.third)
            .chain(&self.failover);
        for place in all {
            if !named
                .iter()
                .any(|held| held.name == place.name && held.core == place.core)
            {
                named.push(place);
            }
        }
        named
    }
}

fn read_place(value: &Value) -> Option<Place> {
    let object = value.as_object()?;
    let address = |key: &str, v4: bool| -> Option<Option<SocketAddr>> {
        match object.get(key) {
            None => Some(None),
            Some(value) => {
                let address: SocketAddr = value.as_str()?.parse().ok()?;
                (address.is_ipv4() == v4).then_some(Some(address))
            }
        }
    };
    let place = Place {
        address: address("address", true)?,
        address6: address("address6", false)?,
        name: object.get("name")?.as_str()?.to_string(),
        core: match object.get("core") {
            None => None,
            Some(core) => Some(core.as_u64()?),
        },
    };
    (place.address.is_some() || place.address6.is_some()).then_some(place)
}

/// How to ask: showing `credentials`, trusting `roots`, in the director's
/// protocol. With `any`, any director of the network is taken whatever
/// name it is asked by, as for those found by a DNS name; else only the
/// director named.
pub fn client_config(
    roots: RootCertStore,
    credentials: &Credentials,
    any: bool,
) -> Result<quinn::ClientConfig, ConfigError> {
    let mut tls = if any {
        credentials.client_tls_for_any(roots, device_auth::ServerRole::Director)?
    } else {
        credentials.client_tls(roots)?
    };
    tls.alpn_protocols = vec![alpn()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(moqt_quic::transport(
        1,
        0,
        Duration::from_secs(10),
        None,
    )?));
    Ok(config)
}

/// Asks the director at `address`, whose certificate names `name`, saying
/// what asks (`relay`): its answer, or why there is none within `wait`.
pub async fn ask(
    endpoint: &quinn::Endpoint,
    config: quinn::ClientConfig,
    address: SocketAddr,
    name: &str,
    what: &[u8],
    wait: Duration,
) -> Result<Answered, String> {
    let asking = async {
        let server = format!("director {name}");
        let connection = endpoint
            .connect_with(config, address, name)
            .map_err(|error| error.to_string())?
            .await
            .map_err(|error| {
                if unreached::certificate_refused(&error).is_some() {
                    unreached::say(&server, address, &unreached::why(&error));
                }
                error.to_string()
            })?;
        unreached::connected(&server, address);
        let answered = async {
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(what).await?;
            send.finish()?;
            Ok::<_, Box<dyn std::error::Error>>(recv.read_to_end(MAX_ANSWER).await?)
        }
        .await;
        connection.close(0u32.into(), b"");
        let text = answered.map_err(|error| error.to_string())?;
        Answered::read(&text).ok_or_else(|| "no answer in its form".to_string())
    };
    tokio::time::timeout(wait, asking)
        .await
        .map_err(|_| "no answer in time".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{answer, directors_json, state, Asker, Asking, KnownRelay, Limits, Place, Plan};

    fn place(name: &str, address: &str, address6: Option<&str>, core: Option<u64>) -> Place {
        Place {
            address: Some(address.parse().unwrap()),
            address6: address6.map(|address| address.parse().unwrap()),
            name: name.to_string(),
            core,
        }
    }

    #[test]
    fn an_answer_is_read_as_the_director_wrote_it() {
        let plan = Plan::read("valid-for 600\nregions here there\n").unwrap();
        let relay = |place: Place, region: &str| KnownRelay {
            place,
            region: region.to_string(),
            load: 0,
            state_core: None,
        };
        let relays = vec![
            relay(
                place(
                    "c1.core-relay.relay-net",
                    "203.0.113.10:17443",
                    Some("[2001:db8::a]:17443"),
                    Some(2),
                ),
                "here",
            ),
            relay(
                place("c2.core-relay.relay-net", "203.0.113.11:17443", None, None),
                "here",
            ),
            relay(
                place("c3.core-relay.relay-net", "203.0.113.12:17443", None, None),
                "here",
            ),
            relay(
                place("f1.core-relay.relay-net", "198.51.100.1:17443", None, None),
                "there",
            ),
        ];
        let directors = vec![place(
            "d1.director.relay-net",
            "203.0.113.2:17443",
            Some("[2001:db8::2]:17443"),
            None,
        )];
        let written = answer(
            &Asking {
                plan: &plan,
                relays: &relays,
                directors: &directors,
                times: &[],
                limits: &Limits::default(),
            },
            Asker::Enrolled,
            0,
            Some(1_764_590_400_123),
        )
        .unwrap();
        let read = Answered::read(written.text.as_bytes()).unwrap();
        assert_eq!(read.valid_for, 600);
        assert_eq!(read.first.as_ref(), Some(&relays[written.first].place));
        assert_eq!(read.failover, vec![relays[3].place.clone()]);
        assert_eq!(read.directors, directors);
        // Every relay named, once, in the answer's order.
        let named: Vec<&Place> = read.relays();
        assert_eq!(named.len(), 4);
        assert_eq!(named[0], &relays[written.first].place);
        assert_eq!(named[3], &relays[3].place);
    }

    #[test]
    fn a_directors_list_is_read_as_a_core_relay_gives_it() {
        let v4: SocketAddr = "203.0.113.2:17443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::2]:17443".parse().unwrap();
        let list = directors_json(&[state::DirectorPlace {
            name: "d1.director.relay-net".to_string(),
            addresses: vec![v4, v6],
        }]);
        let read = Answered::read(list.as_bytes()).unwrap();
        assert_eq!(
            read.directors,
            vec![Place {
                address: Some(v4),
                address6: Some(v6),
                name: "d1.director.relay-net".to_string(),
                core: None,
            }]
        );
        assert!(read.first.is_none() && read.relays().is_empty());
    }

    #[test]
    fn what_is_no_answer_is_not_taken() {
        assert!(Answered::read(b"no answer").is_none());
        assert!(Answered::read(b"[]").is_none());
        // A place without an address, or with one that is not an IP
        // address and port, or of the other kind.
        assert!(Answered::read(br#"{"first":{"name":"c1"}}"#).is_none());
        assert!(Answered::read(br#"{"first":{"address":"c1:17443","name":"c1"}}"#).is_none());
        assert!(
            Answered::read(br#"{"first":{"address":"[2001:db8::a]:17443","name":"c1"}}"#).is_none()
        );
        assert!(Answered::read(br#"{"first":{"address":"203.0.113.10:17443"}}"#).is_none());
    }
}
