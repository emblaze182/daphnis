//! The core relays of every region, and where each is reached: given to
//! those of this server's region, so that each can ask all the others for
//! what is watched there.
//!
//! A track beside the one a relay pushes, on the same session. Each group is
//! the whole list as one object, and another one follows when it changes: it
//! is short and seldom changes.

use super::{objects, LocationServer};
use crate::addresses::{put_addresses, read_addresses, Addresses};
use crate::{read_bytes, TRACK_NAME};
use moqt::{
    request_error, varint, Message, Namespace, ObjectContent, Parameters, SubgroupHeader,
    SubgroupId, SubgroupObject,
};
use moqt_quic::{refusal, Error, Request, Session};
use std::convert::Infallible;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

/// A core relay as a location server names it to the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRelay {
    pub name: String,
    pub addresses: Arc<Addresses>,
    /// It is of another region than the location server.
    pub elsewhere: bool,
}

/// The Track Alias of the list: the relay's own track has another.
const LIST_ALIAS: u64 = 2;

/// How long a change waits for others: when a location server starts, every
/// relay connects at about the same time.
const GATHER: Duration = Duration::from_millis(100);

fn list() -> Namespace {
    Namespace::new(["location-server", "every-core-relay"])
}

/// Whether a request asks for the list.
pub(super) fn asked(request: &Request) -> bool {
    matches!(
        &request.message,
        Message::Subscribe { namespace, name, .. } if name == TRACK_NAME && *namespace == list()
    )
}

fn put_relay(out: &mut Vec<u8>, name: &str, addresses: &Addresses, elsewhere: bool) {
    varint::put(out, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    out.push(u8::from(elsewhere));
    put_addresses(out, addresses);
}

fn read_relays(mut rest: &[u8]) -> Result<Vec<NamedRelay>, &'static str> {
    let mut relays = Vec::new();
    while !rest.is_empty() {
        let (name, after) = read_bytes(rest).ok_or("cut relay name")?;
        let name = std::str::from_utf8(name).map_err(|_| "a relay name not in UTF-8")?;
        let (elsewhere, after) = match after {
            [0, after @ ..] => (false, after),
            [1, after @ ..] => (true, after),
            _ => return Err("neither this region nor another"),
        };
        let (addresses, used) = read_addresses(after)?.ok_or("cut addresses")?;
        relays.push(NamedRelay {
            name: name.to_string(),
            addresses: Arc::new(addresses),
            elsewhere,
        });
        rest = &after[used..];
    }
    Ok(relays)
}

impl LocationServer {
    /// The core relays, or where one is reached, may be others than before.
    pub(super) fn core_relays_changed(&self) {
        self.inner.relays.send_modify(|changes| *changes += 1);
    }

    /// The list as it is now, written once for all that take it: the same
    /// one as before if nothing in it changed.
    fn written(&self) -> Rc<Vec<u8>> {
        let mut written = self.inner.relays_written.borrow_mut();
        let changes = *self.inner.relays.borrow();
        if written.0 != changes {
            let mut now = Vec::with_capacity(written.1.len());
            for (name, addresses, elsewhere) in self.inner.directory.borrow().core_relays() {
                put_relay(&mut now, name, addresses, elsewhere);
            }
            written.0 = changes;
            if *written.1 != now {
                written.1 = Rc::new(now);
            }
        }
        written.1.clone()
    }

    /// Gives the list to a core relay for as long as it takes it.
    pub(super) async fn give_relays(self, request: Request, session: Session) {
        use device_auth::{Identity, ServerRole};
        let allowed = !self.inner.checking
            || matches!(
                device_auth::peer_identity(session.connection()),
                Some(Identity::Server {
                    role: ServerRole::CoreRelay,
                    ..
                })
            );
        if !allowed {
            let refused = refusal(request_error::UNAUTHORIZED, "only core relays");
            let _ = request.reject(refused).await;
            return;
        }
        let accepted = Message::SubscribeOk {
            track_alias: LIST_ALIAS,
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        let Ok(mut responder) = request.accept(accepted).await else {
            return;
        };
        let mut changes = self.inner.relays.subscribe();
        let mut given: Option<Rc<Vec<u8>>> = None;
        let mut group = 0;
        loop {
            changes.borrow_and_update();
            let now = self.written();
            if !given.is_some_and(|given| Rc::ptr_eq(&given, &now)) {
                let header = SubgroupHeader {
                    track_alias: LIST_ALIAS,
                    group,
                    subgroup: SubgroupId::Zero,
                    priority: None,
                    has_properties: false,
                    end_of_group: true,
                    first_object: true,
                };
                let Ok(mut writer) = session.open_subgroup(header).await else {
                    return;
                };
                let object = SubgroupObject {
                    object: 0,
                    properties: None,
                    content: ObjectContent::Payload(&now),
                };
                if writer.write(&object).await.is_err() {
                    return;
                }
                writer.finish();
                group += 1;
            }
            given = Some(now);
            tokio::select! {
                changed = changes.changed() => if changed.is_err() { return },
                _ = responder.ended() => return,
            }
            tokio::time::sleep(GATHER).await;
        }
    }
}

/// Asks a location server for the list, and gives `told` each it sends. Goes
/// on until it is dropped, as the relay's push beside it does without.
pub(crate) async fn follow(session: &Session, told: impl Fn(Vec<NamedRelay>)) -> Infallible {
    let asked = session
        .subscribe(list(), TRACK_NAME.to_vec(), Parameters::default())
        .await;
    match asked {
        Ok(subscription) => {
            let take = |payload: &[u8]| {
                told(read_relays(payload)?);
                Ok(())
            };
            objects(session, subscription, || {}, take).await;
        }
        Err(Error::Refused(why)) => {
            let at = session.connection().remote_address();
            moqt_quic::esay!("location server {at}: does not name the core relays: {why:?}");
        }
        // The session is lost, which the push hears too.
        Err(_) => {}
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_reads_back_as_written_and_a_cut_one_is_refused() {
        let relay = |name: &str, internal: &[&str], elsewhere| NamedRelay {
            name: name.to_string(),
            addresses: Arc::new(Addresses {
                internal: internal.iter().map(|at| at.parse().unwrap()).collect(),
                public: Vec::new(),
            }),
            elsewhere,
        };
        let relays = [
            relay("c1", &["10.0.1.10:17443"], false),
            relay("c2", &[], false),
            relay("e1", &["[fd00::a]:17443"], true),
        ];
        let mut bytes = Vec::new();
        let mut ends = vec![0];
        for relay in &relays {
            put_relay(&mut bytes, &relay.name, &relay.addresses, relay.elsewhere);
            ends.push(bytes.len());
        }
        for cut in 0..=bytes.len() {
            let read = read_relays(&bytes[..cut]);
            match ends.iter().position(|&end| end == cut) {
                Some(whole) => assert_eq!(read.as_deref(), Ok(&relays[..whole])),
                None => assert!(read.is_err(), "cut at {cut}"),
            }
        }
    }
}
