//! Filling a location server that starts from another one of its region, so
//! that it knows every device before the relays have all connected again; and
//! giving another server what is here, which those of other regions ask for
//! as well ([`super::region`]).
//!
//! The new server connects to the other one, where relays push, and
//! subscribes to its table: one track whose group carries the whole table
//! and then what changes in it ([`crate::records`]). It needs the copy of a
//! relay's devices only until that relay pushes them itself, and ends the
//! subscription once every relay does. Until it has the table it answers
//! lookups of devices it does not know with "busy", so that an asker turns
//! to another server.

use super::{objects, LocationServer};
use crate::directory::{Applied, Directory, Scope, Told};
use crate::hash::PARTS;
use crate::records::{put_record, read_record, Record};
use crate::track::{self, Ending, Objects, Track, BACKLOG, TRACK_ALIAS};
use crate::TRACK_NAME;
use moqt::{request_error, Message, Namespace, Parameters, RequestError};
use moqt_quic::{implementation_option, refusal, unreached, Request, Session, Subscription};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

/// How long a new server waits for another one to fill it. By then every
/// relay has connected to it, at the latest a minute after it lost a
/// location server.
pub const FILL_TIME: Duration = Duration::from_secs(90);

/// How long changes are gathered for a server of another region: many small
/// packets would cost more than the lines in them.
const GATHER: Duration = Duration::from_millis(100);

/// How long another server may take to answer.
const CONNECT_TIME: Duration = Duration::from_secs(3);
/// Between two rounds of asking the other servers.
pub(super) const PAUSE: Duration = Duration::from_secs(1);

/// A location server being filled.
#[derive(Default)]
pub(super) struct Filling {
    /// It does not have the whole table yet.
    pub(super) unfilled: Cell<bool>,
    /// It takes another server's table, or looks for one.
    pub(super) copying: Cell<bool>,
    /// Another server gives it its table, and has relays that do not push
    /// here yet.
    followed: Cell<bool>,
    /// The copy that comes is complete.
    complete: Cell<bool>,
    /// A relay that pushed its devices here was lost: the other server may
    /// still have them, and the copy starts again.
    pub(super) again: Cell<bool>,
    /// One of these changed, or a relay's own snapshot is complete.
    changed: Notify,
    /// It has the whole table.
    full: Notify,
}

/// The namespace of a location server's table.
fn table(scope: Scope) -> Namespace {
    match scope {
        Scope::Whole => Namespace::new(["location-server"]),
        Scope::Own => Namespace::new(["location-server", "own"]),
    }
}

/// What of the table a request asks for, if it does.
pub(super) fn asked(request: &Request) -> Option<Scope> {
    let Message::Subscribe {
        namespace, name, ..
    } = &request.message
    else {
        return None;
    };
    [Scope::Whole, Scope::Own]
        .into_iter()
        .find(|&scope| name == TRACK_NAME && *namespace == table(scope))
}

/// Connects to another location server and asks it for its table.
pub(super) async fn ask(
    endpoint: &quinn::Endpoint,
    config: &quinn::ClientConfig,
    address: SocketAddr,
    name: &str,
    scope: Scope,
) -> Result<(Session, Subscription), String> {
    let opening = async {
        let options = vec![implementation_option()];
        let session = crate::connect(endpoint, config, address, name, options).await?;
        let subscription = session
            .subscribe(table(scope), TRACK_NAME.to_vec(), Parameters::default())
            .await
            .map_err(|error| format!("does not give its table: {error}"))?;
        Ok((session, subscription))
    };
    tokio::time::timeout(CONNECT_TIME, opening)
        .await
        .unwrap_or_else(|_| Err("not reached: timed out".to_string()))
}

/// A server's numbers for the sources another one tells of, by that one's.
#[derive(Default)]
pub(super) struct Sources(Vec<Option<u32>>);

impl Sources {
    pub(super) fn name(&mut self, theirs: u32, own: u32) {
        let at = theirs as usize;
        if self.0.len() <= at {
            self.0.resize(at + 1, None);
        }
        self.0[at] = Some(own);
    }

    pub(super) fn own(&self, theirs: u32) -> Result<u32, &'static str> {
        let own = self.0.get(theirs as usize).copied().flatten();
        own.ok_or("a relay not named before")
    }
}

/// Giving the table to another server.
impl LocationServer {
    /// Why a peer does not get the table, if it does not.
    pub(super) fn copy_refused(&self, session: &Session, scope: Scope) -> Option<RequestError> {
        use device_auth::{Identity, ServerRole};
        let allowed = !self.inner.checking
            || matches!(
                device_auth::peer_identity(session.connection()),
                Some(Identity::Server {
                    role: ServerRole::LocationServer,
                    ..
                })
            );
        if !allowed {
            let reason = "only location servers";
            return Some(refusal(request_error::UNAUTHORIZED, reason));
        }
        let filling = &self.inner.filling;
        let less = match scope {
            Scope::Whole => self.filling() || filling.copying.get(),
            // Its own relays it can always tell of, as many as have
            // connected; but the neighbour that fills it has more of them.
            Scope::Own => filling.followed.get(),
        };
        less.then(|| RequestError {
            retry_interval: PAUSE.as_millis() as u64 + 1,
            ..refusal(request_error::DOES_NOT_EXIST, "not full itself yet")
        })
    }

    /// Sends the table and what changes in it for as long as the other
    /// server takes it.
    pub(super) async fn give_copy(&self, request: Request, session: &Session, scope: Scope) {
        let accepted = Message::SubscribeOk {
            track_alias: TRACK_ALIAS,
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        let Ok(mut responder) = request.accept(accepted).await else {
            return;
        };
        let copies = &self.inner.copies;
        let current = Cell::new(None);
        let named = RefCell::new(Vec::new());
        let track = Track {
            session,
            alias: TRACK_ALIAS,
            ending: Ending::Subscribe(&mut responder),
            group: 0,
            gather: match scope {
                Scope::Whole => Duration::ZERO,
                Scope::Own => GATHER,
            },
        };
        let sending = track::send(
            track,
            || {
                let (sender, changes) = mpsc::channel(BACKLOG);
                current.set(Some(sender.clone()));
                copies.borrow_mut().push(sender);
                changes
            },
            |part, out| {
                let directory = self.inner.directory.borrow();
                let part = directory.portion(scope, part, &mut named.borrow_mut(), out);
                if part == PARTS {
                    // It is complete behind the changes still to be sent. One
                    // too far behind for them does not hear it, and starts
                    // again.
                    let current = current.take().expect("set at the start");
                    copies.borrow_mut().retain(|copy| {
                        !copy.same_channel(&current) || copy.try_send(Record::Complete).is_ok()
                    });
                }
                part
            },
            |record, out| self.put_change_behind(scope, &record, &mut named.borrow_mut(), out),
        );
        tokio::select! {
            _ = sending => {}
            _ = self.answer_others(session) => {}
        }
    }

    /// Writes a change that comes behind the table. Its relay may have been
    /// lost before the table was read, and so not be named yet.
    pub(super) fn put_change_behind(
        &self,
        scope: Scope,
        record: &Record,
        named: &mut Vec<bool>,
        out: &mut Objects,
    ) {
        let directory = self.inner.directory.borrow();
        match record {
            Record::Line { source, .. } | Record::Lost { source } | Record::Whole { source } => {
                directory.name(scope, *source, named, out);
            }
            // As much of it as that server is to know.
            Record::Server { source, .. } => {
                directory.name(scope, *source, named, out);
                return directory.put_server(scope, *source, out);
            }
            Record::Source { .. } | Record::Complete => {}
        }
        put_record(&mut out.bytes, record);
    }

    /// Passes a record on to the servers that are being filled from here, and
    /// to those of other regions: what the relays that push here tell.
    pub(super) fn pass_on(&self, record: impl FnOnce() -> Record) {
        let mut copies = self.inner.copies.borrow_mut();
        if copies.is_empty() {
            return;
        }
        let record = record();
        copies.retain(|copy| copy.try_send(record.clone()).is_ok());
    }
}

/// Taking the table of another server.
impl LocationServer {
    /// Whether devices may be missing here, as the server is still being
    /// filled: a device it does not know may be connected all the same.
    pub fn filling(&self) -> bool {
        self.inner.filling.unfilled.get() || self.inner.untold.get() > 0
    }

    /// Fills the server from one of the location servers at `others`, whose
    /// certificates show `name`, connecting from `endpoint`. The server
    /// counts as being filled from this call on, until it has the whole
    /// table, or `within` has passed ([`FILL_TIME`]). The future ends once
    /// every relay pushes its devices here itself, or no other server was
    /// there for that long. Must run inside a `tokio::task::LocalSet`.
    pub fn fill_from(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        others: Vec<SocketAddr>,
        name: String,
        within: Duration,
    ) -> impl Future<Output = ()> {
        let started = Instant::now();
        self.inner.filling.unfilled.set(true);
        self.inner.filling.copying.set(true);
        let server = self.clone();
        async move {
            let filling = &server.inner.filling;
            let copying = async {
                let mut last = started;
                loop {
                    if server.copy_needless() {
                        return;
                    }
                    for &address in &others {
                        match server.copy_from(&endpoint, &config, address, &name).await {
                            Ok(true) => return,
                            Ok(false) => last = Instant::now(),
                            Err(why) => {
                                unreached::say(&format!("location server {name}"), address, &why);
                            }
                        }
                    }
                    if last.elapsed() >= within {
                        // What it had from them and no relay confirmed goes.
                        let mut directory = server.inner.directory.borrow_mut();
                        directory.copy_started();
                        directory.copy_ended();
                        server.core_relays_changed();
                        return;
                    }
                    tokio::time::sleep(PAUSE).await;
                }
            };
            let waiting = async {
                let full = async {
                    while filling.unfilled.get() {
                        filling.full.notified().await;
                    }
                };
                let devices = || server.stats().devices;
                match tokio::time::timeout_at(started + within, full).await {
                    Ok(()) => moqt_quic::say!(
                        "filled from another location server: {} devices in {:.1?}",
                        devices(),
                        started.elapsed()
                    ),
                    Err(_) => {
                        filling.unfilled.set(false);
                        moqt_quic::say!(
                            "not filled from another location server within {within:?}: \
                             {} devices known",
                            devices()
                        );
                    }
                }
            };
            tokio::join!(copying, waiting);
            filling.copying.set(false);
        }
    }

    /// Takes another server's table until every relay pushes its devices
    /// here itself (true) or the copy has to start again (false).
    async fn copy_from(
        &self,
        endpoint: &quinn::Endpoint,
        config: &quinn::ClientConfig,
        address: SocketAddr,
        name: &str,
    ) -> Result<bool, String> {
        let (session, subscription) = ask(endpoint, config, address, name, Scope::Whole).await?;
        let filling = &self.inner.filling;
        filling.again.set(false);
        filling.followed.set(true);
        let mut sources = Sources::default();
        // Only a copy that was complete once makes this a server to wait for.
        let good = Cell::new(false);
        let taking = objects(
            &session,
            subscription,
            || self.copy_starts(),
            |payload| {
                self.take_records(payload, &mut sources)?;
                if filling.complete.get() && !good.replace(true) {
                    unreached::reached(&format!("location server {name}"), address);
                }
                Ok(())
            },
        );
        let needless = async {
            while !filling.again.get() && !self.copy_needless() {
                filling.changed.notified().await;
            }
            self.copy_needless()
        };
        let done = tokio::select! {
            _ = taking => false,
            done = needless => done,
        };
        filling.followed.set(false);
        session.close(moqt::session_error::NO_ERROR, "no longer needed");
        if done || good.get() || filling.again.get() {
            Ok(done)
        } else {
            Err("its table broke off".to_string())
        }
    }

    pub(super) fn copy_starts(&self) {
        self.inner.filling.complete.set(false);
        self.inner.directory.borrow_mut().copy_started();
    }

    /// Whether a copy was complete and every relay pushes its devices here
    /// itself since.
    fn copy_needless(&self) -> bool {
        let directory = self.inner.directory.borrow();
        self.inner.filling.complete.get()
            && !directory.any(Told::Soon)
            && !directory.any(Told::ByCopy)
    }

    pub(super) fn take_records(
        &self,
        mut rest: &[u8],
        sources: &mut Sources,
    ) -> Result<(), &'static str> {
        let mut directory = self.inner.directory.borrow_mut();
        directory.set_count_limit(crate::count_limit(crate::COUNT_AHEAD_MAX));
        while !rest.is_empty() {
            let (record, after) = read_record(rest)?;
            rest = after;
            match record {
                Record::Line { source, change } => {
                    let applied = directory.copy_line(sources.own(source)?, &change);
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
                    directory.copy_names(number, has, Instant::now());
                    sources.name(source, number);
                }
                Record::Server { source, addresses } => {
                    directory.copy_server(sources.own(source)?, addresses);
                }
                Record::Lost { source } => directory.copy_lost(sources.own(source)?),
                // It has been followed all the while.
                Record::Whole { .. } => {}
                Record::Complete => {
                    directory.copy_ended();
                    self.inner.filling.complete.set(true);
                }
            }
            self.core_relays_changed();
        }
        self.relays_changed(&directory);
        Ok(())
    }

    /// Looks whether the server has the whole table now: the copy is
    /// complete, and so is what each relay here has begun to push, as the
    /// copy no longer counts for that relay's devices.
    pub(super) fn relays_changed(&self, directory: &Directory) {
        let filling = &self.inner.filling;
        if !filling.copying.get() {
            return;
        }
        if filling.complete.get() && !directory.any(Told::Soon) {
            // The other server is told by every other region.
            self.inner.untold.set(0);
            filling.unfilled.set(false);
            filling.full.notify_one();
        }
        filling.changed.notify_one();
    }

    /// A relay that pushed its devices here was lost.
    pub(super) fn relay_lost_here(&self) {
        let filling = &self.inner.filling;
        if filling.copying.get() {
            filling.complete.set(false);
            filling.again.set(true);
            filling.changed.notify_one();
        }
    }
}
