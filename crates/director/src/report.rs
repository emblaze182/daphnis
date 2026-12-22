//! A relay core's reports to the directors: to those it is given, by name
//! or by a DNS name, and to those the directors tell it of.
//!
//! Each director it reports to publishes the directors it knows
//! ([`state::Directors`]). The core connects to each one it does not
//! report to yet, checking that the director's certificate names it, and
//! says in every state which directors it holds a session with, so each
//! director learns of the others from the relays. A director that says it
//! leaves is dropped at once: one heard of is forgotten, one given is tried
//! again only after the longest wait. A director heard of that cannot be
//! reached is tried again, at each address the others give for it by then,
//! with a wait that doubles, and forgotten after `forget_after` without a
//! session. One that left or was forgotten is followed again when the
//! others name it: a list comes only when it changes, so what each says is
//! kept for as long as it is held. Must run inside a
//! `tokio::task::LocalSet`.

use crate::state::{self, DirectorPlace, Directors, State};
use crate::times::{self, Figure, Network, NetworkTime, Times};
use moqt_quic::moqt::{Message, Parameters};
use moqt_quic::{implementation_option, unreached, Session};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

/// The first wait before a core connects again to a director.
const FIRST_WINDOW: Duration = Duration::from_secs(1);
/// The longest wait; also how long a director that left is not followed
/// again while another still names it.
const LONGEST_WINDOW: Duration = Duration::from_secs(60);
/// How long one try to reach a director heard of may take, handshake and
/// SETUP: with quinn's first resend after about 1 s, room for one lost
/// Initial and a few round trips. An address where nobody answers gives no
/// refusal, only silence, and would hold up the next one until the idle
/// timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// A relay core's reports to every director. Cloned, it reports to more.
#[derive(Clone)]
pub struct Reports {
    shared: Rc<Shared>,
    events: mpsc::UnboundedSender<Event>,
}

struct Shared {
    core: Option<u8>,
    every: Duration,
    endpoint: quinn::Endpoint,
    /// For the directors heard of.
    config: quinn::ClientConfig,
    forget_after: Duration,
    /// A new state source for each session.
    state: Box<dyn Fn() -> Box<dyn FnMut() -> State>>,
    book: RefCell<Book>,
    /// The round-trip times to report, if any, and the last taken.
    times: RefCell<Option<Rc<TimesSource>>>,
    last_times: RefCell<Option<(Instant, Rc<Vec<NetworkTime>>)>>,
    /// The directors held, for whoever follows them.
    held_now: tokio::sync::watch::Sender<Rc<Vec<DirectorPlace>>>,
}

/// Where a core's round-trip times come from, and how often they are sent
/// ([`crate::times`]).
pub struct TimesSource {
    /// How often the networks that changed are sent.
    pub every: Duration,
    /// How often the whole list is sent.
    pub full_every: Duration,
    /// The core's networks now ([`times::group`]).
    pub take: Box<dyn Fn() -> Vec<NetworkTime>>,
}

/// What a core knows of the directors.
#[derive(Default)]
struct Book {
    /// The directors given by name, and every address given.
    given_names: HashSet<String>,
    given_addresses: HashMap<SocketAddr, usize>,
    /// The directors it holds a session with.
    held: BTreeMap<String, Held>,
    /// The directors heard of.
    heard: HashMap<String, Heard>,
    /// The directors that left lately and are still named, and when.
    left: HashMap<String, Instant>,
}

/// A director the core holds a session with.
struct Held {
    sessions: usize,
    addresses: Vec<SocketAddr>,
    /// Its list: the directors it names now.
    names: Vec<DirectorPlace>,
}

/// A director heard of.
struct Heard {
    /// Where to reach it, in the order to try.
    addresses: Vec<SocketAddr>,
    /// Since when it is without a session.
    since: Instant,
    /// The task that reports to it.
    report: AbortHandle,
}

impl Book {
    /// The directors that those held name now, each with every address
    /// given for it.
    fn named(&self) -> BTreeMap<String, Vec<SocketAddr>> {
        let mut named: BTreeMap<String, Vec<SocketAddr>> = BTreeMap::new();
        for place in self.held.values().flat_map(|held| &held.names) {
            let addresses = named.entry(place.name.clone()).or_default();
            for address in &place.addresses {
                if !addresses.contains(address) {
                    addresses.push(*address);
                }
            }
        }
        named
    }

    /// Whether the core reports to the director `name` at `addresses`
    /// already, or should not.
    fn knows(&self, name: &str, addresses: &[SocketAddr]) -> bool {
        self.given_names.contains(name)
            || self.held.contains_key(name)
            || self.left.contains_key(name)
            || addresses
                .iter()
                .any(|address| self.given_addresses.contains_key(address))
    }
}

enum Event {
    /// A director held sent its list.
    Heard,
    /// A director heard of said it leaves.
    Left(String),
}

/// How a session with a director ended.
#[derive(Debug, PartialEq, Eq)]
enum Ended {
    Closed,
    Leaving,
}

impl Reports {
    /// The reports of the core `core` (for a relay that runs several),
    /// every `every`, from `endpoint`; `config` connects to the directors
    /// heard of. `state` gives a new source of the core's state for each
    /// session. Returns the reports and the task that follows the directors
    /// heard of: without it, none is followed.
    pub fn new(
        core: Option<u8>,
        every: Duration,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        forget_after: Duration,
        state: impl Fn() -> Box<dyn FnMut() -> State> + 'static,
    ) -> (Reports, impl std::future::Future<Output = ()>) {
        let shared = Rc::new(Shared {
            core,
            every,
            endpoint,
            config,
            forget_after,
            state: Box::new(state),
            book: RefCell::new(Book::default()),
            times: RefCell::new(None),
            last_times: RefCell::new(None),
            held_now: tokio::sync::watch::Sender::new(Rc::new(Vec::new())),
        });
        let (events, received) = mpsc::unbounded_channel();
        let follow = follow(shared.clone(), events.clone(), received);
        (Reports { shared, events }, follow)
    }

    /// Reports to the director at `address` for as long as the task runs,
    /// connecting again after a random wait that doubles with each failure,
    /// up to a minute. `director` is the director's name, which its
    /// certificate must name, or a DNS name, and then any director of the
    /// network is taken (with a `config` from
    /// `moqt_quic::client_config_for_any`). Stopped, the task closes its
    /// session.
    pub fn to(
        &self,
        address: SocketAddr,
        director: String,
        config: quinn::ClientConfig,
    ) -> impl std::future::Future<Output = ()> + 'static {
        let shared = self.shared.clone();
        let events = self.events.clone();
        async move {
            let _given = Given::new(&shared, address, &director);
            let mut window = FIRST_WINDOW;
            loop {
                if let Some((session, name)) =
                    connect(&shared.endpoint, &config, address, &director).await
                {
                    window = FIRST_WINDOW;
                    let closing = Closing(session);
                    let _up = Up::new(&shared, &name, address);
                    if report_on(&shared, &closing.0, &name, &events).await == Ended::Leaving {
                        window = LONGEST_WINDOW;
                    }
                }
                tokio::time::sleep(moqt_location::jitter(window)).await;
                window = (window * 2).min(LONGEST_WINDOW);
            }
        }
    }

    /// Reports round-trip times too, to every director from its next
    /// session on.
    pub fn report_times(&self, source: TimesSource) {
        *self.shared.times.borrow_mut() = Some(Rc::new(source));
    }

    /// The directors the core holds a session with now, by name.
    pub fn held(&self) -> Vec<DirectorPlace> {
        self.shared.held()
    }

    /// [`Reports::held`], now and each time it changes.
    pub fn held_changes(&self) -> tokio::sync::watch::Receiver<Rc<Vec<DirectorPlace>>> {
        self.shared.held_now.subscribe()
    }

    /// The directors heard of and still followed, by name.
    pub fn heard_of(&self) -> Vec<String> {
        let mut names: Vec<String> = self.shared.book.borrow().heard.keys().cloned().collect();
        names.sort();
        names
    }
}

impl Shared {
    /// The core's networks now: taken anew at most once in half the
    /// interval, so that the sessions to several directors share them.
    fn networks(&self, source: &TimesSource) -> Rc<Vec<NetworkTime>> {
        if let Some((at, networks)) = &*self.last_times.borrow() {
            if at.elapsed() < source.every / 2 {
                return networks.clone();
            }
        }
        let networks = Rc::new((source.take)());
        *self.last_times.borrow_mut() = Some((Instant::now(), networks.clone()));
        networks
    }

    /// Tells those who follow the directors held what they are now.
    fn held_changed(&self) {
        let now = self.held();
        self.held_now.send_if_modified(|held| {
            let changed = **held != now;
            if changed {
                *held = Rc::new(now);
            }
            changed
        });
    }

    fn held(&self) -> Vec<DirectorPlace> {
        self.book
            .borrow()
            .held
            .iter()
            .map(|(name, held)| DirectorPlace {
                name: name.clone(),
                addresses: held.addresses.clone(),
            })
            .collect()
    }
}

/// A director given, while its task runs.
struct Given<'a> {
    shared: &'a Shared,
    address: SocketAddr,
    name: Option<String>,
}

impl<'a> Given<'a> {
    fn new(shared: &'a Shared, address: SocketAddr, director: &str) -> Given<'a> {
        let name =
            is_director(&device_auth::identity_of_name(director)).then(|| director.to_string());
        let mut book = shared.book.borrow_mut();
        *book.given_addresses.entry(address).or_default() += 1;
        if let Some(name) = &name {
            book.given_names.insert(name.clone());
        }
        Given {
            shared,
            address,
            name,
        }
    }
}

impl Drop for Given<'_> {
    fn drop(&mut self) {
        let mut book = self.shared.book.borrow_mut();
        if let Some(count) = book.given_addresses.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                book.given_addresses.remove(&self.address);
            }
        }
        if let Some(name) = &self.name {
            book.given_names.remove(name);
        }
    }
}

/// A session held with a director, while it lasts.
struct Up<'a> {
    shared: &'a Shared,
    name: String,
}

impl<'a> Up<'a> {
    fn new(shared: &'a Shared, name: &str, address: SocketAddr) -> Up<'a> {
        {
            let mut book = shared.book.borrow_mut();
            book.held
                .entry(name.to_string())
                .or_insert_with(|| Held {
                    sessions: 0,
                    addresses: vec![address],
                    names: Vec::new(),
                })
                .sessions += 1;
            if let Some(heard) = book.heard.get_mut(name) {
                heard.since = Instant::now();
            }
        }
        shared.held_changed();
        Up {
            shared,
            name: name.to_string(),
        }
    }
}

impl Drop for Up<'_> {
    fn drop(&mut self) {
        {
            let mut book = self.shared.book.borrow_mut();
            if let Some(held) = book.held.get_mut(&self.name) {
                held.sessions -= 1;
                if held.sessions == 0 {
                    book.held.remove(&self.name);
                }
            }
            if let Some(heard) = book.heard.get_mut(&self.name) {
                heard.since = Instant::now();
            }
        }
        self.shared.held_changed();
    }
}

/// Follows the directors the core hears of, and forgets those that left or
/// have been out of reach for `forget_after`. Stopped, it stops their
/// reports.
async fn follow(
    shared: Rc<Shared>,
    events: mpsc::UnboundedSender<Event>,
    mut received: mpsc::UnboundedReceiver<Event>,
) {
    let mut reports = JoinSet::new();
    let look = (shared.forget_after / 10).clamp(Duration::from_millis(10), LONGEST_WINDOW);
    let mut tick = tokio::time::interval(look);
    loop {
        let event = tokio::select! {
            event = received.recv() => event,
            _ = tick.tick() => None,
        };
        while reports.try_join_next().is_some() {}
        let mut book = shared.book.borrow_mut();
        match event {
            Some(Event::Heard) => {}
            Some(Event::Left(name)) => {
                book.heard.remove(&name);
                book.left.insert(name, Instant::now());
            }
            None => {
                let Book { held, heard, .. } = &mut *book;
                heard.retain(|name, heard| {
                    let kept =
                        held.contains_key(name) || heard.since.elapsed() < shared.forget_after;
                    if !kept {
                        heard.report.abort();
                    }
                    kept
                });
            }
        }
        // One that left and is named no more may come back at any time.
        let named = book.named();
        book.left
            .retain(|name, at| named.contains_key(name) && at.elapsed() < LONGEST_WINDOW);
        for (name, addresses) in named {
            let addresses = reachable(&shared.endpoint, &addresses);
            if addresses.is_empty() {
                continue;
            }
            if let Some(heard) = book.heard.get_mut(&name) {
                heard.addresses = addresses;
            } else if !book.knows(&name, &addresses) {
                let report = report_heard(shared.clone(), events.clone(), name.clone());
                let heard = Heard {
                    addresses,
                    since: Instant::now(),
                    report: reports.spawn_local(report),
                };
                book.heard.insert(name, heard);
            }
        }
    }
}

/// Those of a director's addresses that can be reached from `endpoint`, in
/// the order to try them: IPv6 first from a socket that has it, IPv4 alone
/// from one that does not.
fn reachable(endpoint: &quinn::Endpoint, addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let v6 = endpoint.local_addr().is_ok_and(|local| local.is_ipv6());
    let (mut found, ipv4): (Vec<_>, Vec<_>) =
        addresses.iter().partition(|address| address.is_ipv6());
    if !v6 {
        found.clear();
    }
    found.extend(ipv4);
    found
}

/// Reports to a director heard of until it leaves, trying each address it
/// has by then before each wait; the follower forgets it when it has been
/// out of reach for too long.
async fn report_heard(shared: Rc<Shared>, events: mpsc::UnboundedSender<Event>, director: String) {
    let config = shared.config.clone();
    let mut window = FIRST_WINDOW;
    loop {
        let addresses = match shared.book.borrow().heard.get(&director) {
            Some(heard) => heard.addresses.clone(),
            None => return,
        };
        for address in addresses {
            let connecting = connect(&shared.endpoint, &config, address, &director);
            let Ok(Some((session, name))) = tokio::time::timeout(CONNECT_TIMEOUT, connecting).await
            else {
                continue;
            };
            window = FIRST_WINDOW;
            let closing = Closing(session);
            let up = Up::new(&shared, &name, address);
            let ended = report_on(&shared, &closing.0, &name, &events).await;
            drop(up);
            drop(closing);
            if ended == Ended::Leaving {
                let _ = events.send(Event::Left(director));
                return;
            }
            break;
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

fn is_director(identity: &Option<device_auth::Identity>) -> bool {
    matches!(
        identity,
        Some(device_auth::Identity::Server {
            role: device_auth::ServerRole::Director,
            ..
        })
    )
}

/// A session with the director at `address` and its full name, if it
/// answers and its certificate names the director `director` names, or,
/// for a DNS name, any director.
pub(crate) async fn connect(
    endpoint: &quinn::Endpoint,
    config: &quinn::ClientConfig,
    address: SocketAddr,
    director: &str,
) -> Option<(Session, String)> {
    let server = format!("director {director}");
    let connection = match endpoint
        .connect_with(config.clone(), address, director)
        .ok()?
        .await
    {
        Ok(connection) => connection,
        Err(error) => {
            if unreached::certificate_refused(&error).is_some() {
                unreached::say(&server, address, &unreached::why(&error));
            }
            return None;
        }
    };
    let shown = device_auth::peer_identity(&connection);
    let expected = device_auth::identity_of_name(director);
    // A director's name must be the one shown; a DNS name takes any.
    let right = is_director(&shown) && (!is_director(&expected) || shown == expected);
    let name = match &shown {
        Some(device_auth::Identity::Server { role, name }) if right => {
            device_auth::server_name(*role, name)
        }
        _ => {
            let shows = match &shown {
                Some(device_auth::Identity::Server { role, name }) => {
                    device_auth::server_name(*role, name)
                }
                Some(device_auth::Identity::Device(name)) => name.clone(),
                None => "no name".to_string(),
            };
            unreached::say(
                &server,
                address,
                &format!("certificate refused: it names {shows}, not the director asked for"),
            );
            connection.close(0u32.into(), b"not the director asked for");
            return None;
        }
    };
    unreached::connected(&server, address);
    let options = vec![implementation_option()];
    let session = Session::start(connection, moqt_quic::moqt::session::Role::Client, options)
        .await
        .ok()?;
    Some((session, name))
}

/// What a session's loop waits for next.
enum Next {
    Due,
    Ended,
    Request(moqt_quic::Incoming),
    Payload(Vec<u8>),
}

/// The times track on one session: what the director holds, and when the
/// next changes and the next whole list are due.
struct TimesTrack {
    source: Rc<TimesSource>,
    /// Kept for as long as the track runs.
    _publication: moqt_quic::Publication,
    held: HashMap<Network, Figure>,
    group: u64,
    next: tokio::time::Instant,
    next_full: tokio::time::Instant,
}

/// Publishes the state track on `session` to the director `director` and
/// sends the state every `every`, with the directors held, and the
/// round-trip times if the core reports them; takes the director's list
/// and passes it on. Returns when the director ends the state track or the
/// session, or says it leaves.
async fn report_on(
    shared: &Shared,
    session: &Session,
    director: &str,
    events: &mpsc::UnboundedSender<Event>,
) -> Ended {
    let published = session
        .publish(
            state::namespace(shared.core),
            state::TRACK.to_vec(),
            state::ALIAS,
            Parameters::default(),
            Vec::new(),
        )
        .await;
    let Ok(mut publication) = published else {
        return Ended::Closed;
    };
    // A director that takes no times refuses the track; the state goes on.
    let source = shared.times.borrow().clone();
    let mut times = match source {
        Some(source) => session
            .publish(
                times::namespace(shared.core),
                times::TRACK.to_vec(),
                times::ALIAS,
                Parameters::default(),
                Vec::new(),
            )
            .await
            .ok()
            .map(|publication| TimesTrack {
                source,
                _publication: publication,
                held: HashMap::new(),
                group: 0,
                next: tokio::time::Instant::now(),
                next_full: tokio::time::Instant::now(),
            }),
        None => None,
    };
    let mut state = (shared.state)();
    let mut list: Option<moqt_quic::Subscription> = None;
    let mut group = 0;
    let mut next_state = tokio::time::Instant::now();
    loop {
        let now = tokio::time::Instant::now();
        if now >= next_state {
            let mut current = state();
            current.directors = shared.held();
            if state::send(session, state::ALIAS, group, &current.encode())
                .await
                .is_err()
            {
                return Ended::Closed;
            }
            group += 1;
            next_state = now + shared.every;
        }
        if let Some(track) = times.as_mut() {
            if now >= track.next && send_times(shared, session, track, now).await.is_err() {
                return Ended::Closed;
            }
        }
        let wake = times
            .as_ref()
            .map_or(next_state, |track| next_state.min(track.next));
        let due = tokio::time::sleep_until(wake);
        tokio::pin!(due);
        loop {
            let next = tokio::select! {
                () = &mut due => Next::Due,
                _ = publication.ended() => Next::Ended,
                incoming = session.accept_request() => match incoming {
                    Ok(incoming) => Next::Request(incoming),
                    Err(_) => Next::Ended,
                },
                payload = state::next_payload(session, &mut list) => Next::Payload(payload),
            };
            match next {
                Next::Due => break,
                Next::Ended => return Ended::Closed,
                Next::Request(incoming) => take_list(incoming, &mut list).await,
                Next::Payload(payload) => {
                    let Some(directors) = Directors::decode(&payload) else {
                        continue;
                    };
                    if directors.leaving {
                        return Ended::Leaving;
                    }
                    if let Some(held) = shared.book.borrow_mut().held.get_mut(director) {
                        let own = directors.list.iter().find(|place| place.name == director);
                        if let Some(own) = own.filter(|own| !own.addresses.is_empty()) {
                            held.addresses = own.addresses.clone();
                        }
                        held.names = directors.list;
                    }
                    shared.held_changed();
                    let _ = events.send(Event::Heard);
                }
            }
        }
    }
}

/// Sends the whole list of networks when it is due, otherwise those that
/// changed since the director last heard, if any.
async fn send_times(
    shared: &Shared,
    session: &Session,
    track: &mut TimesTrack,
    now: tokio::time::Instant,
) -> Result<(), moqt_quic::Error> {
    let networks = shared.networks(&track.source);
    let full = now >= track.next_full;
    let sent = Times {
        full,
        networks: if full {
            networks.to_vec()
        } else {
            times::changes(&track.held, &networks)
        },
    };
    if full || !sent.networks.is_empty() {
        state::send(session, times::ALIAS, track.group, &sent.encode()).await?;
        track.group += 1;
        // What the director holds now: small moves not sent stay out, so
        // that they add up to a change.
        if full {
            track.held.clear();
        }
        for network in &sent.networks {
            if network.figure.connections == 0 {
                track.held.remove(&network.network);
            } else {
                track.held.insert(network.network, network.figure);
            }
        }
    }
    track.next = now + track.source.every;
    if full {
        track.next_full = now + track.source.full_every;
    }
    Ok(())
}

/// Takes the director's list track, the one request a director makes;
/// anything else is refused.
async fn take_list(incoming: moqt_quic::Incoming, list: &mut Option<moqt_quic::Subscription>) {
    let Ok(Some(request)) = incoming.request().await else {
        return;
    };
    let wanted = list.is_none()
        && matches!(
            &request.message,
            Message::Publish { namespace, name, .. }
                if *namespace == state::list_namespace() && name == state::LIST
        );
    if !wanted {
        let refused = moqt_quic::refusal(
            moqt_quic::moqt::request_error::NOT_SUPPORTED,
            "only the directors track",
        );
        let _ = request.reject(refused).await;
        return;
    }
    if let Ok(subscription) = request.accept_publish().await {
        *list = Some(subscription);
    }
}
