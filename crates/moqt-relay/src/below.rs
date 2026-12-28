//! Which devices are here and at the relays below: the location feed, what the
//! relays below add to it, and its way to the location servers.

use crate::rules::Limited;
use crate::subscribe::Unanswered;
use crate::{add, cores, Hub, Limits, Relay, UPSTREAM_TIMEOUT};
use moqt::{reset, session_error, Namespace, Parameters};
use moqt_location::Addresses;
use moqt_quic::{Error, Session};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::rc::Rc;
use tokio::sync::{mpsc, watch};
use tokio::task::spawn_local;

/// The relay's location-update track.
pub(crate) struct Locations {
    pub(crate) feed: moqt_location::Feed,
    pub(crate) name: String,
}

/// How a relay's own line in a location feed starts (`relay_entry`).
pub(crate) const RELAY_ENTRY: &[u8] = b"relay:";

impl Relay {
    /// A relay that publishes its devices' arrivals and departures on its
    /// location-update track, under its name.
    pub fn with_locations(limits: Limits, name: &str) -> Relay {
        Relay {
            hub: Rc::new(Hub {
                limits,
                locations: Some(Locations {
                    feed: moqt_location::Feed::new(),
                    name: name.to_string(),
                }),
                ..Hub::default()
            }),
        }
        .following_departures()
    }

    /// A relay that publishes its devices' locations under its name, and
    /// takes a session as a device only with a certificate. Its
    /// endpoint must use `moqt_quic::device_server_config`, which checks
    /// the certificate against the device issuer.
    pub fn with_device_certificates(limits: Limits, name: &str) -> Relay {
        Relay {
            hub: Rc::new(Hub {
                limits,
                locations: Some(Locations {
                    feed: moqt_location::Feed::new(),
                    name: name.to_string(),
                }),
                checking: true,
                ..Hub::default()
            }),
        }
        .following_departures()
    }

    /// Pushes the location-update track to each location server, through
    /// `endpoint` with `config`, connecting again whenever a push ends, and
    /// tells them the `addresses` others reach this relay at.
    /// Does nothing for a relay without a name. Must run inside
    /// a `tokio::task::LocalSet`.
    pub fn push_locations(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        servers: &[SocketAddr],
        server_name: &str,
        addresses: Addresses,
    ) {
        let Some(locations) = &self.hub.locations else {
            return;
        };
        // Each core of a server with several pushes its own.
        let core = self
            .hub
            .register
            .borrow()
            .as_ref()
            .map(cores::CoreRegister::core);
        let relay = moqt_location::CoreRelay {
            name: locations.name.clone(),
            core,
            addresses,
        };
        for &address in servers {
            // A weak handle: the task is the hub's own.
            let hub = Rc::downgrade(&self.hub);
            self.hub.keep(spawn_local(moqt_location::push_to(
                locations.feed.clone(),
                relay.clone(),
                endpoint.clone(),
                config.clone(),
                address,
                server_name.to_string(),
                move |relays| {
                    if let Some(hub) = hub.upgrade() {
                        hub.named.borrow_mut().insert(address, relays);
                        hub.repeat_to_peers();
                    }
                },
            )));
        }
    }

    /// Pushes the location-update track on one established session to a
    /// location server, until it ends.
    pub async fn push_locations_on(&self, session: &Session) -> Result<(), Error> {
        match &self.hub.locations {
            Some(locations) => locations.feed.push(session, &locations.name).await,
            None => Ok(()),
        }
    }
}

impl Hub {
    /// The relay below that the device of a namespace is reached through.
    pub(crate) fn relay_below_to(&self, namespace: &Namespace) -> Option<(u64, Session)> {
        let device = namespace.fields().join(&b'/');
        let through = self.locations.as_ref()?.feed.reached_through(&device)?;
        let below = self.relays_below.borrow().get(&through).cloned();
        below.map(|session| (through, session))
    }

    /// Whether a device is at this relay or below it, by the feed.
    pub(crate) fn holds(&self, namespace: &Namespace) -> bool {
        let Some(locations) = &self.locations else {
            return true;
        };
        locations.feed.holds(&namespace.fields().join(&b'/'))
    }

    /// The other sessions of the relay below that holds `session_id`, if
    /// it gave its name: its other links.
    pub(crate) fn siblings(&self, session_id: u64) -> HashSet<u64> {
        if let Some(links) = self.relay_names.borrow().siblings(session_id) {
            return links;
        }
        // The sessions of a verified device that moves.
        self.device_names
            .borrow()
            .siblings(session_id)
            .unwrap_or_default()
    }
}

/// Asks a relay below for its location feed over the link it opened, and
/// merges its lines into ours, keeping the relay each device is at.
/// When the feed or the link ends, its lines go. A long list comes and goes
/// in portions, and the rest of the core has its turn after each.
pub(crate) async fn take_feed_below(
    hub: Rc<Hub>,
    child: u64,
    session: Session,
    name: Vec<u8>,
    limited: Option<watch::Receiver<Rc<Limited>>>,
) {
    let Some(locations) = hub.locations.as_ref() else {
        return;
    };
    let feed = locations.feed.clone();
    let namespace = moqt_location::track_namespace(&String::from_utf8_lossy(&name));
    let unanswered = Unanswered::new(&hub, child);
    let subscribing = session.subscribe(
        namespace,
        moqt_location::TRACK_NAME.to_vec(),
        Parameters::default(),
    );
    let Ok(Ok(mut subscription)) = tokio::time::timeout(UPSTREAM_TIMEOUT, subscribing).await else {
        return;
    };
    let key = (child, subscription.track_alias);
    let (intake, mut streams) = mpsc::channel(16);
    hub.intakes.borrow_mut().insert(key, intake);
    drop(unanswered);
    let entry = moqt_location::relay_entry(&name);
    let mut current: Option<u64> = None;
    // Lines taken since the rest of the core had its turn.
    let mut taken = 0;
    'streams: loop {
        let stream = tokio::select! {
            stream = streams.recv() => stream,
            _ = subscription.done() => None,
        };
        let Some(mut stream) = stream else { break };
        let group = stream.header.group;
        if current.is_some_and(|current| group <= current) {
            // An old group that arrived late.
            stream.stop(reset::CANCELLED);
            continue;
        }
        current = Some(group);
        // The feed comes over the relay's active link: it is reached here,
        // since the moment this group is numbered by. Where it is known under
        // a later one, from another link of it, once that one is gone.
        hub.entered
            .borrow_mut()
            .insert(child, (entry.clone(), group));
        if feed.connect_count(&entry).is_none_or(|known| known < group) {
            feed.arrived(&entry, group, child);
        }
        feed.below_started(child);
        loop {
            let next = tokio::select! {
                next = stream.next() => next,
                _ = subscription.done() => break 'streams,
            };
            let received = match next {
                Ok(Some(received)) => received,
                // The group ended or was given up: a new one follows.
                Ok(None) | Err(_) => break,
            };
            let moqt::ObjectContent::Payload(payload) = received.object.content else {
                continue;
            };
            let Ok((kind, changes)) = moqt_location::read_payload(payload) else {
                session.close(session_error::PROTOCOL_VIOLATION, "bad location update");
                break 'streams;
            };
            for change in &changes {
                taken += 1;
                if taken > moqt_location::PORTION {
                    taken = 1;
                    tokio::task::yield_now().await;
                }
                // An arrival outside what the relay may serve is dropped; a
                // departure only ever removes a line it gave.
                let outside = change.here
                    && limited
                        .as_ref()
                        .is_some_and(|limited| !line_allowed(&limited.borrow(), &name, change));
                if outside {
                    add(&hub.relay_lines_outside, 1);
                    continue;
                }
                feed.below(child, &name, change);
            }
            if kind == moqt_location::Kind::SnapshotEnd {
                feed.below_snapshot_ended(child).await;
            }
        }
    }
    hub.intakes.borrow_mut().remove(&key);
    feed.below_lost(child).await;
    feed.departed(&entry, child);
    let mut entered = hub.entered.borrow_mut();
    entered.remove(&child);
    if feed.connect_count(&entry).is_none() {
        let links = entered.iter().filter(|(_, (name, _))| *name == entry);
        if let Some((link, (_, group))) = links.max_by_key(|(_, (_, group))| *group) {
            feed.arrived(&entry, *group, *link);
        }
    }
}

/// Whether a line of a relay below's feed is within what it may serve:
/// a device it may serve, or a relay it may carry, at itself
/// or at a relay it may carry.
fn line_allowed(limited: &Limited, relay: &[u8], change: &moqt_location::Change) -> bool {
    let at = change
        .at
        .as_deref()
        .is_none_or(|at| at == relay || limited.carries(at));
    let what = match change.device.strip_prefix(RELAY_ENTRY) {
        Some(below) => limited.carries(below),
        None => limited.serves(&change.device),
    };
    at && what
}
