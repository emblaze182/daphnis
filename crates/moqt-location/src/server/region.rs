//! Knowing the devices of the other regions too. A location server asks one
//! location server of each other region what that region's own relays have,
//! and follows it. Nobody passes on to another region what one told it, so
//! nothing goes round in circles. The relays have nothing to do with it, but
//! that each is told which relays there are in the other regions
//! ([`relays`](super::relays)).
//!
//! A region that cannot be reached is not a region without devices: what it
//! told stays as last known, and a device that connects elsewhere has a
//! higher connect count, which wins. When all its location servers start
//! again, the others tell them what they last knew.

use super::copy::{ask, Sources, PAUSE};
use super::{objects, LocationServer};
use crate::directory::{Applied, Region, Scope};
use crate::records::{read_record, Record};
use moqt_quic::unreached;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;

/// Between two looks for what was last known for long enough.
const LOOK: Duration = Duration::from_secs(60);

/// What a location server of another region has told so far.
#[derive(Default)]
pub(super) struct Link {
    sources: Sources,
    region: Region,
    /// It is telling all its relays have, and is not through.
    telling: bool,
    /// It was through once.
    told: bool,
}

impl Link {
    /// It begins to tell all its relays have, or begins again.
    pub(super) fn started(&mut self) {
        self.telling = true;
        self.region.started();
    }
}

impl LocationServer {
    /// Follows what the relays of other regions have, of each region at one
    /// of its location servers in `regions`, whose certificates show `name`,
    /// connecting from `endpoint`. The server counts as being filled from
    /// this call on, until every region has told it all, another server of
    /// its own has, or `within` has passed. The future does not end. Must run
    /// inside a `tokio::task::LocalSet`.
    pub fn follow_regions(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        regions: Vec<Vec<SocketAddr>>,
        name: String,
        within: Duration,
    ) -> impl Future<Output = ()> {
        let started = Instant::now();
        self.inner.untold.set(regions.len());
        let server = self.clone();
        async move {
            let mut links = JoinSet::new();
            for servers in regions {
                let (server, endpoint) = (server.clone(), endpoint.clone());
                let (config, name) = (config.clone(), name.clone());
                links.spawn_local(async move {
                    server
                        .follow_region(&endpoint, &config, &servers, &name)
                        .await;
                });
            }
            tokio::time::sleep_until(started + within).await;
            let untold = server.inner.untold.replace(0);
            if untold > 0 {
                moqt_quic::say!("{untold} other regions not heard of within {within:?}");
            }
            loop {
                tokio::time::sleep(LOOK).await;
                let mut directory = server.inner.directory.borrow_mut();
                directory.forget_last_known(Instant::now());
            }
        }
    }

    /// Follows one region, at the next of its servers whenever one is lost.
    async fn follow_region(
        &self,
        endpoint: &quinn::Endpoint,
        config: &quinn::ClientConfig,
        servers: &[SocketAddr],
        name: &str,
    ) {
        // Not every follower begins with the same one.
        let first = crate::jitter(Duration::from_secs(servers.len() as u64)).as_secs() as usize;
        let counted = Cell::new(false);
        loop {
            for &address in servers.iter().cycle().skip(first).take(servers.len()) {
                if let Err(why) = self.follow(endpoint, config, address, name, &counted).await {
                    unreached::say(
                        &format!("other region's location server {name}"),
                        address,
                        &why,
                    );
                }
            }
            tokio::time::sleep(PAUSE).await;
        }
    }

    /// Follows one location server of another region until it is lost. Once
    /// the region has told all it has, it is `counted` as told.
    async fn follow(
        &self,
        endpoint: &quinn::Endpoint,
        config: &quinn::ClientConfig,
        address: SocketAddr,
        name: &str,
        counted: &Cell<bool>,
    ) -> Result<(), String> {
        let started = Instant::now();
        let (session, subscription) = ask(endpoint, config, address, name, Scope::Own).await?;
        let link = RefCell::new(Link::default());
        objects(
            &session,
            subscription,
            || link.borrow_mut().started(),
            |payload| {
                let link = &mut *link.borrow_mut();
                let before = link.told;
                self.take_region(payload, link)?;
                if link.told && !before {
                    if !counted.replace(true) {
                        let untold = &self.inner.untold;
                        untold.set(untold.get().saturating_sub(1));
                    }
                    unreached::reached(&format!("other region's location server {name}"), address);
                    moqt_quic::say!(
                        "told by another region's location server at {address} in {:.1?}: \
                         {} devices known",
                        started.elapsed(),
                        self.stats().devices
                    );
                }
                Ok(())
            },
        )
        .await;
        session.close(moqt::session_error::NO_ERROR, "over");
        let link = link.into_inner();
        let told = link.told;
        self.region_gone(link);
        if told {
            Ok(())
        } else {
            Err("its table broke off".to_string())
        }
    }

    /// The server that was followed is lost.
    pub(super) fn region_gone(&self, link: Link) {
        let mut directory = self.inner.directory.borrow_mut();
        directory.region_gone(link.region, Instant::now());
        self.core_relays_changed();
    }

    pub(super) fn take_region(&self, mut rest: &[u8], link: &mut Link) -> Result<(), &'static str> {
        let mut directory = self.inner.directory.borrow_mut();
        directory.set_count_limit(crate::count_limit(crate::COUNT_AHEAD_MAX));
        let Link {
            sources, region, ..
        } = link;
        while !rest.is_empty() {
            let (record, after) = read_record(rest)?;
            rest = after;
            match record {
                Record::Line { source, change } => {
                    let applied = directory.region_line(region, sources.own(source)?, &change);
                    if applied == Applied::Here {
                        self.wake(&change.device);
                    }
                    // Changes no relay's place in the list of them.
                    continue;
                }
                Record::Source {
                    source,
                    name,
                    core,
                    has,
                } => {
                    let number = directory.relay_core(&name, core);
                    sources.name(source, number);
                    if !directory.region_names(region, number, has, Instant::now()) {
                        moqt_quic::say!("relay {name} pushes in two regions: one is ignored");
                    }
                }
                Record::Server { source, addresses } => {
                    directory.region_server(region, sources.own(source)?, addresses);
                }
                Record::Lost { source } => {
                    directory.region_lost(region, sources.own(source)?, Instant::now());
                }
                Record::Whole { source } => {
                    directory.region_whole(region, sources.own(source)?, link.telling);
                }
                Record::Complete => {
                    directory.region_told(region, Instant::now());
                    (link.telling, link.told) = (false, true);
                }
            }
            self.core_relays_changed();
        }
        Ok(())
    }
}
