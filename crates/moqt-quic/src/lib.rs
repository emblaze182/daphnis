//! MoQT session over QUIC: our own code on `quinn`, for
//! `draft-ietf-moq-transport-23`.
//!
//! The wire format and the rules that need no I/O are in the `moqt` crate.
//! This crate carries them over one QUIC connection: the pair of control
//! streams (6.3), one bidirectional stream per request (6.4.2), objects on
//! datagrams (11.2) and on subgroup streams (11.3).
//!
//! What is here: SETUP, GOAWAY, SUBSCRIBE, PUBLISH, PUBLISH_NAMESPACE,
//! SUBSCRIBE_NAMESPACE and SUBSCRIBE_TRACKS as requester and as responder,
//! object delivery both ways, and FETCH both ways (3.2). A TRACK_STATUS, a
//! REQUEST_UPDATE and a request with a fill (3.4) are refused with
//! NOT_SUPPORTED, one with range filters (3.3.2) with INVALID_FILTER.
//! Priorities, delivery timeouts and authorization tokens are not
//! handled.
//!
//! One small task per session reads the peer's control stream and sorts
//! incoming unidirectional streams. Everything else runs in the caller's
//! tasks.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

mod any_of_role;
mod config;
mod credentials;
mod fetch;
pub mod gate;
pub mod options;
pub mod panics;
pub mod probe;
mod receive_buffer;
mod request;
pub mod say;
pub mod shared_port;
pub mod stateless_reset;
mod stream;
pub mod unreached;

pub use config::{
    client_config, client_config_for_any, client_config_from, device_client_config,
    device_server_config, key_exchange, probe_client_config, provider, relay_server_config,
    relay_server_config_from, server_client_config, server_config, server_config_from, transport,
    ConfigError, KeyExchange, KeyExchangeCounts,
};
pub use credentials::{instant_of, time_to_go, Credentials, Going};
pub use fetch::{Fetch, FetchWriter};
pub use moqt;
pub use receive_buffer::{
    receive_buffer_advice, size_receive_buffer, ReceiveBuffer, RECEIVE_BUFFER,
};
pub use request::{
    refusal, Announcement, Done, Event, Incoming, NamespaceEvent, NamespaceWatch, Publication,
    Request, RequestEnd, Responder, Subscription, TrackWatch,
};
pub use stream::{Received, SubgroupStream, SubgroupWriter, MAX_OBJECT_BYTES};

use bytes::Bytes;
use moqt::session::{
    self as rules, Close, ControlEvent, Goaway, MessageBuffer, Reach, Role, State,
};
use moqt::{
    reset, session_error, varint, FetchHeader, KeyValue, Message, Namespace, ObjectDatagram,
    Parameters, RequestError, SetupOption, SubgroupHeader,
};
use quinn::{Connection, RecvStream, SendStream, VarInt};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

/// How long the peer may take to send its SETUP.
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a new stream may take to say what it is: the request on a
/// request stream, or the header of a data stream.
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes taken from a stream in one read.
const READ_CHUNK: usize = 16 * 1024;
/// Subgroup streams waiting for the application before new ones wait too.
const SUBGROUP_BACKLOG: usize = 256;

/// A subgroup stream waiting for the application.
type Waiting = Box<SubgroupStream>;
// The channel of waiting streams makes room for 32 of them in every
// session from its start, waiting or not: each is a pointer.
const _: () = assert!(std::mem::size_of::<Waiting>() == std::mem::size_of::<usize>());

/// Why a session operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The session is over, with the reason as text.
    Closed(String),
    /// The peer refused the request with REQUEST_ERROR.
    Refused(RequestError),
    /// The peer ended the request without a final message.
    Cancelled,
    /// The peer reset or stopped a data stream with this code.
    Reset(u64),
    /// Too large for a datagram, or an object over [`MAX_OBJECT_BYTES`].
    TooLarge,
    /// The peer took nothing written for longer than allowed; the stream
    /// was reset with TOO_FAR_BEHIND.
    Stalled,
    /// The message or object could not be written as asked.
    Wire(moqt::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Closed(why) => write!(f, "session closed: {why}"),
            Error::Refused(error) => {
                write!(f, "request refused: {:#x} {}", error.code, error.reason)
            }
            Error::Cancelled => write!(f, "request cancelled by the peer"),
            Error::Reset(code) => write!(f, "stream reset by the peer: {code:#x}"),
            Error::TooLarge => write!(f, "too large"),
            Error::Stalled => write!(f, "the peer took nothing for too long"),
            Error::Wire(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {}

fn code(value: u64) -> VarInt {
    VarInt::from_u64(value).unwrap_or(VarInt::MAX)
}

/// Whether a datagram is padding, which says nothing (11.5.2): for who
/// reads a session's datagrams from a `quinn::DatagramPool`.
pub fn is_padding(datagram: &[u8]) -> bool {
    matches!(varint::get(datagram), Some((rules::PADDING_DATAGRAM, _)))
}

/// Polls a future once. `None` means it would have to wait.
fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// What every part of a session shares.
struct Shared {
    connection: Connection,
    state: Mutex<State>,
    setup: Mutex<Option<oneshot::Sender<Vec<SetupOption>>>>,
    goaway: watch::Sender<Option<Goaway>>,
    /// The latest REACH from the relay above.
    reach: watch::Sender<Option<Reach>>,
    /// Our FETCH requests whose data stream has not come yet.
    fetches: Mutex<HashMap<u64, oneshot::Sender<fetch::FetchData>>>,
}

impl Shared {
    fn fetches(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<fetch::FetchData>>> {
        self.fetches
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Ends the session because the peer broke a rule.
    fn close(&self, close: Close) -> Error {
        self.connection
            .close(code(close.code), close.reason.as_bytes());
        Error::Closed(close.reason.to_string())
    }

    /// The error for an operation that found the session already over.
    fn lost(&self) -> Error {
        Error::Closed(match self.connection.close_reason() {
            Some(reason) => reason.to_string(),
            None => "session closed".to_string(),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

/// One MoQT session. Clones are handles to the same session, which is closed
/// when the last one is dropped.
#[derive(Clone)]
pub struct Session {
    inner: Arc<Inner>,
}

struct Inner {
    shared: Arc<Shared>,
    /// Our control stream. Closing it would end the session (6.3).
    control: tokio::sync::Mutex<SendStream>,
    subgroups: tokio::sync::Mutex<mpsc::Receiver<Waiting>>,
    peer_setup: Vec<SetupOption>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.shared
            .connection
            .close(code(session_error::NO_ERROR), b"");
    }
}

impl Session {
    /// Starts the session on an established connection: sends our SETUP and
    /// waits for the peer's (6.3). The connection must have been made with
    /// the MoQT ALPN, as [`client_config`] and [`server_config`] do.
    pub async fn start(
        connection: Connection,
        role: Role,
        options: Vec<SetupOption>,
    ) -> Result<Session, Error> {
        let (setup_tx, setup_rx) = oneshot::channel();
        let shared = Arc::new(Shared {
            connection,
            state: Mutex::new(State::new(role)),
            setup: Mutex::new(Some(setup_tx)),
            goaway: watch::channel(None).0,
            reach: watch::channel(None).0,
            fetches: Mutex::new(HashMap::new()),
        });
        let mut bytes = Vec::new();
        Message::Setup { options }
            .encode(&mut bytes)
            .map_err(Error::Wire)?;
        let mut control = shared
            .connection
            .open_uni()
            .await
            .map_err(|_| shared.lost())?;
        control.write_all(&bytes).await.map_err(|_| shared.lost())?;

        let (subgroup_tx, subgroup_rx) = mpsc::channel(SUBGROUP_BACKLOG);
        tokio::spawn(accept_uni(shared.clone(), subgroup_tx));

        let peer_setup = tokio::select! {
            setup = tokio::time::timeout(SETUP_TIMEOUT, setup_rx) => match setup {
                Ok(Ok(options)) => options,
                Ok(Err(_)) => return Err(shared.lost()),
                Err(_) => {
                    return Err(shared.close(Close {
                        code: session_error::CONTROL_MESSAGE_TIMEOUT,
                        reason: "no SETUP from the peer",
                    }))
                }
            },
            _ = shared.connection.closed() => return Err(shared.lost()),
        };
        Ok(Session {
            inner: Arc::new(Inner {
                shared,
                control: tokio::sync::Mutex::new(control),
                subgroups: tokio::sync::Mutex::new(subgroup_rx),
                peer_setup,
            }),
        })
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.inner.shared
    }

    /// The options of the peer's SETUP, unknown ones included.
    pub fn peer_setup(&self) -> &[SetupOption] {
        &self.inner.peer_setup
    }

    /// The QUIC connection, for its address and statistics.
    pub fn connection(&self) -> &Connection {
        &self.shared().connection
    }

    /// Ends the session with a termination code (12.2).
    pub fn close(&self, error_code: u64, reason: &str) {
        self.shared()
            .connection
            .close(code(error_code), reason.as_bytes());
    }

    /// Waits until the session is over and says why.
    pub async fn closed(&self) -> String {
        self.shared().connection.closed().await.to_string()
    }

    /// Tells the peer we intend to close soon (9.2). A client must leave
    /// `uri` empty. Requests the peer opens afterwards are refused with
    /// GOING_AWAY.
    pub async fn send_goaway(&self, uri: &[u8], timeout_ms: u64) -> Result<(), Error> {
        let shared = self.shared();
        if !shared.state().start_goaway() {
            return Ok(());
        }
        let mut bytes = Vec::new();
        Message::Goaway {
            uri: uri.to_vec(),
            timeout: timeout_ms,
        }
        .encode(&mut bytes)
        .map_err(Error::Wire)?;
        let mut control = self.inner.control.lock().await;
        control.write_all(&bytes).await.map_err(|_| shared.lost())
    }

    /// Tells the session below whether we reach the core, and if not, for
    /// how long we have been cut off. Only for a peer that asked
    /// for it in SETUP (`moqt::message::REACH_OPTION`); a server's
    /// message, as the relay above is the server.
    pub async fn send_reach(&self, core: bool, cut_off_ms: u64) -> Result<(), Error> {
        let shared = self.shared();
        let mut bytes = Vec::new();
        Message::Reach { core, cut_off_ms }
            .encode(&mut bytes)
            .map_err(Error::Wire)?;
        let mut control = self.inner.control.lock().await;
        control.write_all(&bytes).await.map_err(|_| shared.lost())
    }

    /// The latest REACH from the relay above: `None` until one came.
    /// Changes each time another comes.
    pub fn reach(&self) -> watch::Receiver<Option<Reach>> {
        self.shared().reach.subscribe()
    }

    /// The peer's GOAWAY, if one has arrived.
    pub fn goaway(&self) -> Option<Goaway> {
        self.shared().goaway.borrow().clone()
    }

    /// Waits for the peer's GOAWAY.
    pub async fn goaway_received(&self) -> Result<Goaway, Error> {
        let shared = self.shared();
        let mut goaway = shared.goaway.subscribe();
        tokio::select! {
            found = goaway.wait_for(Option::is_some) => match found {
                Ok(found) => Ok(found.clone().expect("checked by wait_for")),
                Err(_) => Err(shared.lost()),
            },
            _ = shared.connection.closed() => Err(shared.lost()),
        }
    }

    /// Subscribes to a track (9.6). Returns once the publisher accepts.
    pub async fn subscribe(
        &self,
        namespace: Namespace,
        name: Vec<u8>,
        parameters: Parameters,
    ) -> Result<Subscription, Error> {
        request::subscribe(self.shared(), namespace, name, parameters).await
    }

    /// Starts a subscription as its publisher (9.8): the peer is asked to
    /// take the track, under the alias we choose. Returns once it accepts.
    /// `Error::Refused` with UNINTERESTED means it does not want the track.
    pub async fn publish(
        &self,
        namespace: Namespace,
        name: Vec<u8>,
        track_alias: u64,
        parameters: Parameters,
        properties: Vec<KeyValue>,
    ) -> Result<Publication, Error> {
        let shared = self.shared();
        request::publish(shared, namespace, name, track_alias, parameters, properties).await
    }

    /// Asks for a PUBLISH for every track under a prefix, now and as they
    /// appear (9.17). The tracks arrive through
    /// [`Session::accept_request`].
    pub async fn subscribe_tracks(
        &self,
        prefix: Namespace,
        parameters: Parameters,
    ) -> Result<TrackWatch, Error> {
        request::subscribe_tracks(self.shared(), prefix, parameters).await
    }

    /// Announces that we publish tracks in a namespace (9.13). The
    /// announcement stands until the returned value is dropped.
    pub async fn publish_namespace(
        &self,
        namespace: Namespace,
        parameters: Parameters,
    ) -> Result<Announcement, Error> {
        request::publish_namespace(self.shared(), namespace, parameters).await
    }

    /// Asks for the namespaces published under a prefix, now and as they
    /// change (9.14). In this draft that announces namespaces only; it
    /// delivers no objects.
    pub async fn subscribe_namespace(
        &self,
        prefix: Namespace,
        parameters: Parameters,
    ) -> Result<NamespaceWatch, Error> {
        request::subscribe_namespace(self.shared(), prefix, parameters).await
    }

    /// Fetches the range of a track its location filter names (9.11), all of
    /// it without one. Returns once the publisher
    /// accepts with FETCH_OK; the objects then come from [`Fetch::next`].
    pub async fn fetch(
        &self,
        namespace: Namespace,
        name: Vec<u8>,
        parameters: Parameters,
    ) -> Result<Fetch, Error> {
        request::fetch(self.shared(), namespace, name, parameters).await
    }

    /// Waits for the next request stream the peer opens. Cancel-safe; read
    /// the request itself with [`Incoming::request`], in a task of its own
    /// if the caller must keep accepting.
    pub async fn accept_request(&self) -> Result<Incoming, Error> {
        let shared = self.shared();
        let (send, recv) = shared
            .connection
            .accept_bi()
            .await
            .map_err(|_| shared.lost())?;
        Ok(Incoming::new(shared.clone(), send, recv))
    }

    /// Sends one object as a datagram (11.2).
    pub fn send_object(&self, object: &ObjectDatagram<'_>) -> Result<(), Error> {
        let mut bytes = Vec::with_capacity(32 + payload_len(object));
        object.encode(&mut bytes).map_err(Error::Wire)?;
        self.send_datagram(Bytes::from(bytes), None)
    }

    /// Sends an object datagram that is already encoded. Never waits: a
    /// datagram that does not fit is dropped, as the draft says (11.2), and
    /// so is one that could not be sent until `drop_after`, as on a path
    /// gone dark (8).
    pub fn send_datagram(
        &self,
        datagram: Bytes,
        drop_after: Option<std::time::Instant>,
    ) -> Result<(), Error> {
        use quinn::SendDatagramError::*;
        let connection = &self.shared().connection;
        match connection.send_datagram_until(datagram, drop_after) {
            Ok(()) => Ok(()),
            Err(TooLarge) => Err(Error::TooLarge),
            Err(ConnectionLost(error)) => Err(Error::Closed(error.to_string())),
            Err(UnsupportedByPeer | Disabled) => Err(self.shared().close(Close::new(
                session_error::PROTOCOL_VIOLATION,
                "QUIC datagrams not negotiated",
            ))),
        }
    }

    /// The largest datagram the connection takes now, header included.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.shared().connection.max_datagram_size()
    }

    /// Waits for the next object datagram, still encoded: read it with
    /// [`ObjectDatagram::decode`]. Padding datagrams are dropped (11.5.2).
    /// Gets none once the connection's go to a `quinn::DatagramPool`.
    /// Cancel-safe.
    pub async fn read_datagram(&self) -> Result<Bytes, Error> {
        let shared = self.shared();
        loop {
            let datagram = shared
                .connection
                .read_datagram()
                .await
                .map_err(|_| shared.lost())?;
            if !is_padding(&datagram) {
                return Ok(datagram);
            }
        }
    }

    /// Opens a subgroup stream (11.3.1), waiting for a free stream.
    pub async fn open_subgroup(&self, header: SubgroupHeader) -> Result<SubgroupWriter, Error> {
        let shared = self.shared();
        let send = shared
            .connection
            .open_uni()
            .await
            .map_err(|_| shared.lost())?;
        let mut writer = SubgroupWriter::new(send, header);
        writer.write_header().await?;
        Ok(writer)
    }

    /// Opens a subgroup stream without waiting. `None` means the peer
    /// allows no further stream now, or takes no bytes: the stream is given
    /// up, so one slow receiver cannot hold up a sender that serves many.
    pub fn try_open_subgroup(
        &self,
        header: SubgroupHeader,
    ) -> Result<Option<SubgroupWriter>, Error> {
        let shared = self.shared();
        let Some(opened) = poll_once(shared.connection.open_uni()) else {
            return Ok(None);
        };
        let send = opened.map_err(|_| shared.lost())?;
        let mut writer = SubgroupWriter::new(send, header);
        let mut head = Vec::with_capacity(16);
        header.encode(&mut head);
        if writer.try_write_raw(&head)? {
            Ok(Some(writer))
        } else {
            writer.reset(u64::from(reset::TOO_FAR_BEHIND));
            Ok(None)
        }
    }

    /// Waits for the next subgroup stream the peer opens. Cancel-safe.
    pub async fn accept_subgroup(&self) -> Result<SubgroupStream, Error> {
        let mut subgroups = self.inner.subgroups.lock().await;
        match subgroups.recv().await {
            Some(stream) => Ok(*stream),
            None => Err(self.shared().lost()),
        }
    }
}

fn payload_len(object: &ObjectDatagram<'_>) -> usize {
    match object.content {
        moqt::ObjectContent::Payload(payload) => payload.len(),
        moqt::ObjectContent::Status(_) => 0,
    }
}

/// Accepts the peer's unidirectional streams for the life of the session.
async fn accept_uni(shared: Arc<Shared>, subgroups: mpsc::Sender<Waiting>) {
    while let Ok(recv) = shared.connection.accept_uni().await {
        tokio::spawn(uni_stream(shared.clone(), recv, subgroups.clone()));
    }
}

/// Reads more of a new stream, within the time a stream has to say what it
/// is. `Ok(false)` is a clean end.
async fn read_start(
    shared: &Shared,
    recv: &mut RecvStream,
    buffer: &mut MessageBuffer,
) -> Result<bool, ()> {
    match tokio::time::timeout(STREAM_TIMEOUT, recv.read_chunk(READ_CHUNK, true)).await {
        Ok(Ok(Some(chunk))) => {
            buffer.push(&chunk.bytes);
            Ok(true)
        }
        Ok(Ok(None)) => Ok(false),
        // Reset by the peer, or the session is over.
        Ok(Err(_)) => Err(()),
        Err(_) => {
            shared.close(Close {
                code: session_error::DATA_STREAM_TIMEOUT,
                reason: "stream opened without its header",
            });
            Err(())
        }
    }
}

/// Finds what a unidirectional stream is by its type (6.4.1) and handles it.
async fn uni_stream(shared: Arc<Shared>, mut recv: RecvStream, subgroups: mpsc::Sender<Waiting>) {
    let mut buffer = MessageBuffer::new();
    let kind = loop {
        if let Some(kind) = buffer.peek_type() {
            break kind;
        }
        match read_start(&shared, &mut recv, &mut buffer).await {
            Ok(true) => {}
            Ok(false) if buffer.is_empty() => return,
            Ok(false) => {
                shared.close(Close::new(
                    session_error::INVALID_STREAM_HEADER,
                    "stream ended inside its type",
                ));
                return;
            }
            Err(()) => return,
        }
    };
    if kind == moqt::SETUP_STREAM {
        control_stream(shared, recv, buffer).await;
    } else if kind == rules::PADDING_STREAM {
        // Padding carries nothing, and either side may cancel it (11.5.1).
        let _ = recv.stop(code(u64::from(reset::CANCELLED)));
    } else if SubgroupHeader::is_type(kind) {
        let mut bytes = buffer.take();
        let header = loop {
            match SubgroupHeader::decode(&bytes) {
                Ok((header, used)) => {
                    bytes.drain(..used);
                    break header;
                }
                Err(moqt::Error::Incomplete) => {}
                Err(error) => {
                    shared.close(error.into());
                    return;
                }
            }
            match read_start(&shared, &mut recv, &mut buffer).await {
                Ok(true) => bytes.extend_from_slice(&buffer.take()),
                Ok(false) => {
                    shared.close(Close::new(
                        session_error::INVALID_STREAM_HEADER,
                        "stream ended inside its header",
                    ));
                    return;
                }
                Err(()) => return,
            }
        };
        let stream = SubgroupStream::new(shared, header, recv, bytes);
        // If the session handle is gone, the stream is dropped and stopped.
        let _ = subgroups.send(Box::new(stream)).await;
    } else if kind == rules::FETCH_STREAM {
        let mut bytes = buffer.take();
        let header = loop {
            match FetchHeader::decode(&bytes) {
                Ok((header, used)) => {
                    bytes.drain(..used);
                    break header;
                }
                Err(moqt::Error::Incomplete) => {}
                Err(error) => {
                    shared.close(error.into());
                    return;
                }
            }
            match read_start(&shared, &mut recv, &mut buffer).await {
                Ok(true) => bytes.extend_from_slice(&buffer.take()),
                Ok(false) => {
                    shared.close(Close::new(
                        session_error::INVALID_STREAM_HEADER,
                        "stream ended inside its header",
                    ));
                    return;
                }
                Err(()) => return,
            }
        };
        let waiting = shared.fetches().remove(&header.request_id);
        match waiting {
            Some(waiting) => {
                if let Err((mut recv, _)) = waiting.send((recv, bytes)) {
                    let _ = recv.stop(code(u64::from(reset::CANCELLED)));
                }
            }
            // A fetch we gave up meanwhile.
            None => {
                let _ = recv.stop(code(u64::from(reset::CANCELLED)));
            }
        }
    } else {
        shared.close(Close::new(
            session_error::INVALID_STREAM_HEADER,
            "unknown stream type",
        ));
    }
}

/// Reads the peer's control stream: its SETUP, then at most one GOAWAY.
async fn control_stream(shared: Arc<Shared>, mut recv: RecvStream, mut buffer: MessageBuffer) {
    loop {
        loop {
            let message = match buffer.pop() {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(error) => {
                    shared.close(error.into());
                    return;
                }
            };
            let event = shared.state().control(message);
            match event {
                Ok(ControlEvent::Setup(options)) => {
                    let waiting = shared
                        .setup
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .take();
                    if let Some(waiting) = waiting {
                        let _ = waiting.send(options);
                    }
                }
                Ok(ControlEvent::Goaway(goaway)) => {
                    shared.goaway.send_replace(Some(goaway));
                }
                Ok(ControlEvent::Reach(reach)) => {
                    shared.reach.send_replace(Some(reach));
                }
                Err(close) => {
                    shared.close(close);
                    return;
                }
            }
        }
        match recv.read_chunk(READ_CHUNK, true).await {
            Ok(Some(chunk)) => buffer.push(&chunk.bytes),
            // A control stream must stay open for the whole session (6.3).
            Ok(None) | Err(quinn::ReadError::Reset(_)) => {
                shared.close(Close::new(
                    session_error::CLOSED_CONTROL_STREAM,
                    "control stream closed",
                ));
                return;
            }
            Err(_) => return,
        }
    }
}

/// The MOQT_IMPLEMENTATION setup option for this code (9.1.5).
pub fn implementation_option() -> SetupOption {
    KeyValue::Bytes(
        moqt::message::setup_option::MOQT_IMPLEMENTATION,
        concat!("moqt-quic/", env!("CARGO_PKG_VERSION"))
            .as_bytes()
            .to_vec(),
    )
}

/// Whether the kernel keeps this host's clock synchronised, by NTP or
/// the like: only then does a server tell others its time.
/// Outside Linux, never.
pub fn clock_synchronised() -> bool {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: modes 0 only reads the kernel's clock state into a
        // zeroed `timex` we own.
        let mut timex: libc::timex = unsafe { std::mem::zeroed() };
        let state = unsafe { libc::adjtimex(&mut timex) };
        state >= 0 && state != libc::TIME_ERROR && timex.status & libc::STA_UNSYNC == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Whose word says a server's clock is synchronised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Clock {
    /// The kernel's ([`clock_synchronised`]).
    #[default]
    Kernel,
    /// Taken as synchronised, for tests.
    Synchronised,
    /// Taken as not synchronised, for tests.
    Unsynchronised,
}

impl Clock {
    /// Whether the clock may be told to others.
    pub fn synchronised(self) -> bool {
        match self {
            Clock::Kernel => clock_synchronised(),
            Clock::Synchronised => true,
            Clock::Unsynchronised => false,
        }
    }
}
