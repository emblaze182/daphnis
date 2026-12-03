//! A relay core's state, which it reports to every director.
//!
//! Each core of a core relay or concentrator connects out to each director
//! and publishes one track, `.director/state` (with its core's number when
//! the relay runs several). Every `--state-every` seconds it sends one
//! object in a group of its own: the whole state, a few dozen bytes, so a
//! director needs nothing from an earlier object. The relay's name is never
//! in the track: the director takes it from the relay's certificate.
//!
//! The object is a list of fields, each a number naming it and its value,
//! as MoQT's own parameters are written: an even field holds a number, an
//! odd one a length and that many bytes. A field the reader does not know
//! is skipped, so fields can be added without breaking older directors.

use moqt_quic::moqt::{
    varint, Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_quic::{implementation_option, Session};
use std::net::SocketAddr;
use std::time::Duration;

/// The first field of the track's namespace.
pub const NAMESPACE: &[u8] = b".director";
/// The track's name.
pub const TRACK: &[u8] = b"state";
/// The track alias the relay gives its one track.
const ALIAS: u64 = 1;

/// What a relay core reports.
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    /// The relay's region, as the directors' plans name it.
    pub region: String,
    /// The addresses askers are to use, IPv4 and IPv6, with the port.
    pub addresses: Vec<SocketAddr>,
    /// How many cores the relay runs.
    pub cores: u8,
    /// Sessions on this core now.
    pub sessions: u64,
    /// Of those, the sessions in a call.
    pub in_calls: u64,
    /// The core's `--max-sessions`, if it has one.
    pub max_sessions: Option<u64>,
    /// The share of one CPU the core used since its last report.
    pub cpu: f64,
    /// Whether the relay drains: it takes no new devices.
    pub draining: bool,
}

const REGION: u64 = 0x01;
const CORES: u64 = 0x02;
const ADDRESS: u64 = 0x03;
const SESSIONS: u64 = 0x04;
const IN_CALLS: u64 = 0x06;
const MAX_SESSIONS: u64 = 0x08;
/// Thousandths of one CPU.
const CPU: u64 = 0x0A;
const DRAINING: u64 = 0x0C;

impl State {
    /// The state as one object's payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let bytes = |out: &mut Vec<u8>, field, value: &[u8]| {
            varint::put(out, field);
            varint::put(out, value.len() as u64);
            out.extend_from_slice(value);
        };
        let number = |out: &mut Vec<u8>, field, value| {
            varint::put(out, field);
            varint::put(out, value);
        };
        bytes(&mut out, REGION, self.region.as_bytes());
        for address in &self.addresses {
            bytes(&mut out, ADDRESS, address.to_string().as_bytes());
        }
        number(&mut out, CORES, u64::from(self.cores));
        number(&mut out, SESSIONS, self.sessions);
        number(&mut out, IN_CALLS, self.in_calls);
        if let Some(max) = self.max_sessions {
            number(&mut out, MAX_SESSIONS, max);
        }
        number(&mut out, CPU, (self.cpu.max(0.0) * 1000.0).round() as u64);
        number(&mut out, DRAINING, u64::from(self.draining));
        out
    }

    /// The state in an object's payload; `None` if it is not one.
    pub fn decode(mut input: &[u8]) -> Option<State> {
        let mut state = State {
            region: String::new(),
            addresses: Vec::new(),
            cores: 1,
            sessions: 0,
            in_calls: 0,
            max_sessions: None,
            cpu: 0.0,
            draining: false,
        };
        while !input.is_empty() {
            let (field, used) = varint::get(input)?;
            input = &input[used..];
            let (value, used) = varint::get(input)?;
            input = &input[used..];
            if field % 2 == 1 {
                let length = usize::try_from(value).ok()?;
                let bytes = input.get(..length)?;
                input = &input[length..];
                match field {
                    REGION => state.region = String::from_utf8(bytes.to_vec()).ok()?,
                    ADDRESS => state
                        .addresses
                        .push(std::str::from_utf8(bytes).ok()?.parse().ok()?),
                    _ => {}
                }
                continue;
            }
            match field {
                CORES => state.cores = u8::try_from(value).ok()?,
                SESSIONS => state.sessions = value,
                IN_CALLS => state.in_calls = value,
                MAX_SESSIONS => state.max_sessions = Some(value),
                CPU => state.cpu = value as f64 / 1000.0,
                DRAINING => state.draining = value != 0,
                _ => {}
            }
        }
        (!state.region.is_empty() && !state.addresses.is_empty() && state.cores > 0)
            .then_some(state)
    }
}

/// The namespace of a core's track: `.director/state`, and the core's
/// number for a relay that runs several.
pub fn namespace(core: Option<u8>) -> Namespace {
    match core {
        Some(core) => Namespace::new([
            NAMESPACE.to_vec(),
            TRACK.to_vec(),
            core.to_string().into_bytes(),
        ]),
        None => Namespace::new([NAMESPACE.to_vec(), TRACK.to_vec()]),
    }
}

/// The core a track's namespace names: `Some(None)` for a relay that runs
/// one, `None` if it is no state track.
pub fn core_of(namespace: &Namespace) -> Option<Option<u8>> {
    match namespace.fields() {
        [first, track] if first == NAMESPACE && track == TRACK => Some(None),
        [first, track, core] if first == NAMESPACE && track == TRACK => {
            Some(Some(std::str::from_utf8(core).ok()?.parse().ok()?))
        }
        _ => None,
    }
}

/// The first wait before a relay connects again to a director.
const FIRST_WINDOW: Duration = Duration::from_secs(1);
/// The longest wait.
const LONGEST_WINDOW: Duration = Duration::from_secs(60);

/// Reports a relay core's state to one director for as long as the relay
/// runs: connects to `address`, checks the server, publishes the state
/// track and sends `state()` every `every`. After any end it connects again
/// after a random wait that doubles with each failure, up to a minute.
/// `director` is the director's name, `<name>.director.<network>`, which its
/// certificate must name; or a DNS name that found the address, and then
/// any director of the network is taken (with a `config` from
/// `moqt_quic::client_config_for_any`). Stopped, the task closes its
/// session. Must run inside a `tokio::task::LocalSet`.
pub async fn push_to(
    mut state: impl FnMut() -> State,
    core: Option<u8>,
    every: Duration,
    endpoint: quinn::Endpoint,
    config: quinn::ClientConfig,
    address: SocketAddr,
    director: String,
) {
    let mut window = FIRST_WINDOW;
    loop {
        if let Some(session) = connect(&endpoint, &config, address, &director).await {
            window = FIRST_WINDOW;
            let closing = Closing(session);
            let _ = push(&closing.0, core, every, &mut state).await;
        }
        tokio::time::sleep(moqt_location::jitter(window)).await;
        window = (window * 2).min(LONGEST_WINDOW);
    }
}

/// Closes a session when dropped, as when the task that holds it stops.
struct Closing(Session);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0
            .close(moqt_quic::moqt::session_error::NO_ERROR, "state ends");
    }
}

/// A session with the director at `address`, if it answers and its
/// certificate names the director `director` names, or, for a DNS name,
/// any director.
async fn connect(
    endpoint: &quinn::Endpoint,
    config: &quinn::ClientConfig,
    address: SocketAddr,
    director: &str,
) -> Option<Session> {
    let connection = endpoint
        .connect_with(config.clone(), address, director)
        .ok()?
        .await
        .ok()?;
    let is_director = |identity: &Option<device_auth::Identity>| {
        matches!(
            identity,
            Some(device_auth::Identity::Server {
                role: device_auth::ServerRole::Director,
                ..
            })
        )
    };
    let shown = device_auth::peer_identity(&connection);
    let expected = device_auth::identity_of_name(director);
    // A director's name must be the one shown; a DNS name takes any.
    let right = is_director(&shown) && (!is_director(&expected) || shown == expected);
    if !right {
        connection.close(0u32.into(), b"not the director asked for");
        return None;
    }
    let options = vec![implementation_option()];
    Session::start(connection, moqt_quic::moqt::session::Role::Client, options)
        .await
        .ok()
}

/// Publishes the state track on `session` and sends the state every
/// `every`, until the director ends the track or the session.
async fn push(
    session: &Session,
    core: Option<u8>,
    every: Duration,
    state: &mut impl FnMut() -> State,
) -> Result<(), moqt_quic::Error> {
    let mut publication = session
        .publish(
            namespace(core),
            TRACK.to_vec(),
            ALIAS,
            Parameters::default(),
            Vec::new(),
        )
        .await?;
    let mut group = 0;
    loop {
        let payload = state().encode();
        let header = SubgroupHeader {
            track_alias: ALIAS,
            group,
            subgroup: SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: true,
            first_object: true,
        };
        let mut writer = session.open_subgroup(header).await?;
        writer
            .write(&SubgroupObject {
                object: 0,
                properties: None,
                content: ObjectContent::Payload(&payload),
            })
            .await?;
        writer.finish();
        group += 1;
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = publication.ended() => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> State {
        State {
            region: "eu-central".into(),
            addresses: vec![
                "203.0.113.10:17443".parse().unwrap(),
                "[2001:db8::a]:17443".parse().unwrap(),
            ],
            cores: 4,
            sessions: 31_000,
            in_calls: 1_200,
            max_sessions: Some(40_000),
            cpu: 0.734,
            draining: true,
        }
    }

    #[test]
    fn a_state_comes_back_as_it_was_sent() {
        let sent = state();
        assert_eq!(State::decode(&sent.encode()), Some(sent));
        let mut plain = state();
        plain.max_sessions = None;
        plain.draining = false;
        assert_eq!(State::decode(&plain.encode()), Some(plain));
    }

    #[test]
    fn fields_a_reader_does_not_know_are_skipped() {
        let mut payload = state().encode();
        // A number and some bytes from a newer relay.
        varint::put(&mut payload, 0x40);
        varint::put(&mut payload, 7);
        varint::put(&mut payload, 0x41);
        varint::put(&mut payload, 3);
        payload.extend_from_slice(b"new");
        assert_eq!(State::decode(&payload), Some(state()));
    }

    #[test]
    fn a_state_without_region_or_address_or_cut_short_is_none() {
        let mut no_address = state();
        no_address.addresses.clear();
        assert_eq!(State::decode(&no_address.encode()), None);
        let payload = state().encode();
        assert_eq!(State::decode(&payload[..payload.len() - 1]), None);
        assert_eq!(State::decode(b""), None);
    }

    #[test]
    fn the_namespace_names_the_core() {
        assert_eq!(core_of(&namespace(None)), Some(None));
        assert_eq!(core_of(&namespace(Some(3))), Some(Some(3)));
        assert_eq!(core_of(&Namespace::new([b"relay".to_vec()])), None);
    }
}
