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
//!
//! The other way, each director publishes `.director/directors` to every
//! relay core that reports to it ([`Directors`]): every director it knows,
//! and whether it leaves itself. A director that joins another publishes
//! the same track to it, with itself alone. A core reports in its state the
//! directors it holds a session with, so each director learns of the others
//! from the relays ([`crate::report`]).

use moqt_quic::moqt::{
    varint, Namespace, ObjectContent, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_quic::Session;
use std::net::SocketAddr;
use std::time::Duration;

/// The first field of the track's namespace.
pub const NAMESPACE: &[u8] = b".director";
/// The track's name.
pub const TRACK: &[u8] = b"state";
/// The track alias the relay gives its one track.
pub(crate) const ALIAS: u64 = 1;
/// The name of the directors track.
pub const LIST: &[u8] = b"directors";
/// The track alias a director gives its directors track.
pub(crate) const LIST_ALIAS: u64 = 2;

/// Where a director is: the name in its certificate,
/// `<name>.director.<network>`, and its addresses, IPv4 and IPv6, with the
/// port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirectorPlace {
    pub name: String,
    pub addresses: Vec<SocketAddr>,
}

impl DirectorPlace {
    /// The name and the addresses, each after a space.
    fn to_text(&self) -> String {
        let mut text = self.name.clone();
        for address in &self.addresses {
            text.push(' ');
            text.push_str(&address.to_string());
        }
        text
    }

    fn from_text(text: &str) -> Option<DirectorPlace> {
        let mut words = text.split_whitespace();
        let name = words.next()?.to_string();
        let addresses = words
            .map(|word| word.parse().ok())
            .collect::<Option<Vec<SocketAddr>>>()?;
        Some(DirectorPlace { name, addresses })
    }
}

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
    /// Of those, the sessions in a call: voice datagrams passing on one
    /// of their tracks, either way.
    pub in_calls: u64,
    /// The core's `--max-sessions`, if it has one.
    pub max_sessions: Option<u64>,
    /// The share of one CPU the core used since its last report.
    pub cpu: f64,
    /// Whether the relay drains: it takes no new devices.
    pub draining: bool,
    /// The directors this core holds a session with now.
    pub directors: Vec<DirectorPlace>,
}

const REGION: u64 = 0x01;
const CORES: u64 = 0x02;
const ADDRESS: u64 = 0x03;
/// A director held, as its name and addresses in text.
const DIRECTOR: u64 = 0x05;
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
        for director in &self.directors {
            bytes(&mut out, DIRECTOR, director.to_text().as_bytes());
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
            directors: Vec::new(),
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
                    DIRECTOR => state
                        .directors
                        .push(DirectorPlace::from_text(std::str::from_utf8(bytes).ok()?)?),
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

/// What a director tells a relay core, or a director it joins: every
/// director it knows, itself first, and whether it leaves itself. A core
/// that hears of a director it does not report to yet connects to it; one
/// that hears its director leave drops it at once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Directors {
    pub list: Vec<DirectorPlace>,
    pub leaving: bool,
}

/// A director of the list, as its name and addresses in text.
const ENTRY: u64 = 0x01;
const LEAVING: u64 = 0x02;

impl Directors {
    /// The list as one object's payload, in the fields of [`State`].
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        for director in &self.list {
            let text = director.to_text();
            varint::put(&mut out, ENTRY);
            varint::put(&mut out, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        varint::put(&mut out, LEAVING);
        varint::put(&mut out, u64::from(self.leaving));
        out
    }

    /// The list in an object's payload; `None` if it is not one.
    pub fn decode(mut input: &[u8]) -> Option<Directors> {
        let mut directors = Directors::default();
        while !input.is_empty() {
            let (field, used) = varint::get(input)?;
            input = &input[used..];
            let (value, used) = varint::get(input)?;
            input = &input[used..];
            if field % 2 == 1 {
                let length = usize::try_from(value).ok()?;
                let bytes = input.get(..length)?;
                input = &input[length..];
                if field == ENTRY {
                    let text = std::str::from_utf8(bytes).ok()?;
                    directors.list.push(DirectorPlace::from_text(text)?);
                }
                continue;
            }
            if field == LEAVING {
                directors.leaving = value != 0;
            }
        }
        Some(directors)
    }
}

/// The namespace of the directors track: `.director/directors`.
pub fn list_namespace() -> Namespace {
    Namespace::new([NAMESPACE.to_vec(), LIST.to_vec()])
}

/// Sends `payload` as the one object of group `group` of the track
/// `alias`, on a subgroup stream of its own.
pub(crate) async fn send(
    session: &Session,
    alias: u64,
    group: u64,
    payload: &[u8],
) -> Result<(), moqt_quic::Error> {
    let header = SubgroupHeader {
        track_alias: alias,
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
            content: ObjectContent::Payload(payload),
        })
        .await?;
    writer.finish();
    Ok(())
}

/// The payload of the next object of the track followed in `followed`, on
/// a subgroup stream of its own; streams of other tracks are stopped. Once
/// the track ends, or while none is followed, it waits for ever, and
/// `followed` is left empty.
pub(crate) async fn next_payload(
    session: &Session,
    followed: &mut Option<moqt_quic::Subscription>,
) -> Vec<u8> {
    loop {
        let Some(subscription) = followed.as_mut() else {
            return std::future::pending().await;
        };
        let alias = subscription.track_alias;
        let stream = tokio::select! {
            stream = session.accept_subgroup() => stream.ok(),
            _ = subscription.done() => None,
        };
        let Some(mut stream) = stream else {
            *followed = None;
            continue;
        };
        if stream.header.track_alias != alias {
            stream.stop(0);
            continue;
        }
        let Ok(Some(received)) = stream.next().await else {
            continue;
        };
        if let ObjectContent::Payload(payload) = received.object.content {
            return payload.to_vec();
        }
    }
}

/// Reports a relay core's state to one director for as long as the relay
/// runs, as [`crate::report::Reports::to`] does, but follows none of the
/// directors it is told of. `director` is the director's name,
/// `<name>.director.<network>`, which its certificate must name; or a DNS
/// name, and then any director of the network is taken (with a `config`
/// from `moqt_quic::client_config_for_any`). Must run inside a
/// `tokio::task::LocalSet`.
pub async fn push_to(
    state: impl FnMut() -> State + 'static,
    core: Option<u8>,
    every: Duration,
    endpoint: quinn::Endpoint,
    config: quinn::ClientConfig,
    address: SocketAddr,
    director: String,
) {
    let state = std::rc::Rc::new(std::cell::RefCell::new(state));
    let (reports, _not_followed) = crate::report::Reports::new(
        core,
        every,
        endpoint,
        config.clone(),
        Duration::MAX,
        move || {
            let state = state.clone();
            Box::new(move || (state.borrow_mut())())
        },
    );
    reports.to(address, director, config).await;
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
            directors: vec![DirectorPlace {
                name: "d2.director.relay-net".into(),
                addresses: vec![
                    "192.0.2.2:17443".parse().unwrap(),
                    "[2001:db8::2]:17443".parse().unwrap(),
                ],
            }],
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
    fn a_list_of_directors_comes_back_as_it_was_sent() {
        let place = |name: &str, addresses: &[&str]| DirectorPlace {
            name: name.to_string(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        };
        let sent = Directors {
            list: vec![
                place("d1.director.relay-net", &["203.0.113.2:17443"]),
                place(
                    "d2.director.relay-net",
                    &["192.0.2.2:17443", "[2001:db8::2]:17443"],
                ),
            ],
            leaving: false,
        };
        assert_eq!(Directors::decode(&sent.encode()), Some(sent.clone()));
        let leaving = Directors {
            leaving: true,
            ..sent
        };
        assert_eq!(Directors::decode(&leaving.encode()), Some(leaving));
        assert_eq!(Directors::decode(b""), Some(Directors::default()));
        // A director without a name, or with an address that is none, is
        // no list.
        let mut wrong = Vec::new();
        varint::put(&mut wrong, ENTRY);
        varint::put(&mut wrong, 1);
        wrong.push(b' ');
        assert_eq!(Directors::decode(&wrong), None);
        let mut wrong = Vec::new();
        varint::put(&mut wrong, ENTRY);
        varint::put(&mut wrong, 4);
        wrong.extend_from_slice(b"d1 x");
        assert_eq!(Directors::decode(&wrong), None);
    }

    #[test]
    fn the_namespace_names_the_core() {
        assert_eq!(core_of(&namespace(None)), Some(None));
        assert_eq!(core_of(&namespace(Some(3))), Some(Some(3)));
        assert_eq!(core_of(&Namespace::new([b"relay".to_vec()])), None);
    }
}
