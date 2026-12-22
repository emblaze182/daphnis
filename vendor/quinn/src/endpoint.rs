use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    str,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))]
use crate::runtime::default_runtime;
use crate::{
    Instant,
    runtime::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller},
    udp_transmit,
};
use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
use proto::{
    self as proto, ClientConfig, ConnectError, ConnectionError, ConnectionHandle, DatagramEvent,
    ServerConfig,
};
#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring"),))]
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Notify, futures::Notified};
use tracing::{Instrument, Span};
use udp::{BATCH_SIZE, RecvMeta};

use crate::{
    Duration, EndpointConfig, VarInt,
    connection::{self, Connecting, ConnectionInner},
    incoming::Incoming,
    pool::DatagramPool,
    wheel::Wheel,
};

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    pub(crate) default_client_config: Option<ClientConfig>,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket bound to a wildcard
    /// IPv6 address on Windows will not by default be able to communicate with IPv4
    /// addresses. Portable applications should bind an address that matches the family they wish to
    /// communicate within.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(addr)?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket)?,
            runtime,
        )
    }

    /// Construct an endpoint with arbitrary configuration and socket
    #[cfg(not(wasm_browser))]
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let rc = EndpointRef::new(
            socket,
            proto::Endpoint::new(
                Arc::new(config),
                server_config.map(Arc::new),
                allow_mtud,
                None,
            ),
            addr.is_ipv6(),
            runtime.clone(),
        );
        // daphnis: not counted as a handle
        let driver = EndpointDriver(rc.0.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self {
            inner: rc,
            default_client_config: None,
            runtime,
        })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&mut self, config: ClientConfig) {
        self.default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let mut endpoint = self.inner.state();
        if endpoint.driver_lost || endpoint.connections.close.is_some() {
            return Err(ConnectError::EndpointStopping);
        }
        if addr.is_ipv6() && !endpoint.ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let addr = if endpoint.ipv6 {
            SocketAddr::V6(ensure_ipv6(addr))
        } else {
            addr
        };

        let (ch, conn) = endpoint
            .inner
            .connect(self.runtime.now(), config, addr, server_name)?;

        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint.connections.insert(ch, conn))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    #[cfg(not(wasm_browser))]
    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// On error, the old UDP socket is retained.
    pub fn rebind_abstract(&self, socket: Arc<dyn AsyncUdpSocket>) -> io::Result<()> {
        let addr = socket.local_addr()?;
        let mut inner = self.inner.state();
        inner.prev_socket = Some(mem::replace(&mut inner.socket, socket));
        inner.outgoing.poller = inner.socket.clone().create_io_poller();
        inner.ipv6 = addr.is_ipv6();

        // Tell the connections
        for connection in inner.connections.held.iter().flatten() {
            let conn = &mut *connection.state.lock("rebind");
            conn.inner.local_address_changed();
            conn.wake();
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_server_config(server_config.map(Arc::new))
    }

    /// Get the local `SocketAddr` the underlying socket is bound to
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.state().socket.local_addr()
    }

    /// Get the number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.inner.state().inner.open_connections()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state();
        endpoint.connections.close = Some((error_code, reason.clone()));
        for connection in endpoint.connections.held.iter().flatten() {
            let conn = &mut *connection.state.lock("close");
            conn.close(error_code, reason.clone(), &connection.shared);
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state();
                if endpoint.connections.count == 0 {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cummulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cummulative number of Quic handshakees sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cummulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cummulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// daphnis: and all of its connections. It takes turns: in each it reads what came for any of
/// them, looks whose timers are due and whom the application woke, and then goes through all of
/// these once, sending what they have to send. A connection has no task and no timer of its own.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
#[derive(Debug)]
pub(crate) struct EndpointDriver(pub(crate) Arc<EndpointInner>);

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let mut guard = self.0.state();
        let endpoint = &mut *guard;
        if !matches!(&endpoint.driver, Some(driver) if driver.will_wake(cx.waker())) {
            endpoint.driver = Some(cx.waker().clone());
        }

        let more = endpoint.turn(cx, &self.0.shared)?;

        if !endpoint.incoming.is_empty() {
            self.0.shared.incoming.notify_waiters();
        }

        if self.0.shared.ref_count.load(Ordering::Relaxed) == 0 && endpoint.connections.count == 0 {
            return Poll::Ready(Ok(()));
        }
        // What the application wakes from here on wakes the driver.
        let full = !endpoint.outgoing.waiting.is_empty();
        if more || !endpoint.connections.to_driver.rest(cx.waker(), full) {
            let runtime = endpoint.runtime.clone();
            // Outside the lock, for who waits for it on another thread.
            drop(guard);
            runtime.come_back(cx);
        }
        Poll::Pending
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.0.state();
        endpoint.driver_lost = true;
        self.0.shared.incoming.notify_waiters();
        // Nobody drives the connections any more: they are over.
        for connection in endpoint.connections.held.drain(..).flatten() {
            let conn = &mut *connection.state.lock("driver lost");
            if conn.error.is_none() {
                let lost = ConnectionError::TransportError(proto::TransportError {
                    code: proto::TransportErrorCode::INTERNAL_ERROR,
                    frame: None,
                    reason: "endpoint driver future was dropped".to_string(),
                });
                conn.terminate(lost, &connection.shared);
            }
        }
        endpoint.connections.count = 0;
        self.0.shared.idle.notify_waiters();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

impl EndpointInner {
    /// daphnis: also after a panic in the driver, whose connections are then ended.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, ConnectionError> {
        let mut state = self.state();
        if state.driver_lost {
            // Nobody would drive it.
            state.inner.ignore(incoming);
            return Err(ConnectionError::LocallyClosed);
        }
        let mut response_buffer = Vec::new();
        let now = state.runtime.now();
        match state
            .inner
            .accept(incoming, now, &mut response_buffer, server_config)
        {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                Ok(state.connections.insert(handle, conn))
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    respond(transmit, &response_buffer, &*state.socket);
                }
                Err(error.cause)
            }
        }
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state();
        state.stats.refused_handshakes += 1;
        let mut response_buffer = Vec::new();
        let transmit = state.inner.refuse(incoming, &mut response_buffer);
        respond(transmit, &response_buffer, &*state.socket);
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.retry(incoming, &mut response_buffer)?;
        respond(transmit, &response_buffer, &*state.socket);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

pub(crate) struct State {
    socket: Arc<dyn AsyncUdpSocket>,
    /// During an active migration, abandoned_socket receives traffic
    /// until the first packet arrives on the new socket.
    prev_socket: Option<Arc<dyn AsyncUdpSocket>>,
    inner: proto::Endpoint,
    incoming: VecDeque<proto::Incoming>,
    connections: ConnectionSet,
    recv_buf: Box<[u8]>,
    outgoing: Outgoing,
    timers: Timers,
    /// The connections to look at, by number, first come first.
    turn: VecDeque<u32>,
    gathered: Gathered,
    driver: Option<Waker>,
    ipv6: bool,
    driver_lost: bool,
    runtime: Arc<dyn Runtime>,
    stats: EndpointStats,
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

impl State {
    /// Looks once at every connection there is something to do for. True if there is more to do.
    fn turn(&mut self, cx: &mut Context, shared: &Shared) -> io::Result<bool> {
        let mut more = self.receive(cx, self.runtime.now())?;
        // Anew, as handshakes among what came take their time.
        let now = self.runtime.now();
        self.timers.due(now, &self.connections, &mut self.turn);
        self.connections.to_driver.take(&mut self.turn);
        for _ in 0..self.turn.len().min(MAX_CONNECTIONS) {
            if let Some(id) = self.turn.pop_front() {
                self.drive(cx, id, now, shared)?;
            }
        }
        // While the socket is full, what comes is still read and the timers run.
        self.outgoing.send(cx, &*self.socket)?;
        self.gathered.hand_over();
        // With the socket full they wait for that, as those on the driver's list do.
        more |= !self.turn.is_empty() && self.outgoing.waiting.is_empty();
        more |= self.timers.sleep(cx, now, &*self.runtime);
        Ok(more)
    }

    /// Reads up to a batch of messages and gives each packet to its connection. True if it stopped
    /// before the socket was empty.
    fn receive(&mut self, cx: &mut Context, now: Instant) -> io::Result<bool> {
        if let Some(socket) = self.prev_socket.clone() {
            // Whether there is more is told by the new socket; an error ends the old one.
            if self.receive_from(cx, &*socket, now).is_err() {
                self.prev_socket = None;
            }
        }
        let socket = self.socket.clone();
        let (more, for_connection) = self.receive_from(cx, &*socket, now)?;
        if for_connection {
            // Traffic has arrived on self.socket, therefore there is no need for the abandoned
            // one anymore. TODO: Account for multiple outgoing connections.
            self.prev_socket = None;
        }
        Ok(more)
    }

    /// Whether there may be more, and whether a packet was for a connection.
    fn receive_from(
        &mut self,
        cx: &mut Context,
        socket: &dyn AsyncUdpSocket,
        now: Instant,
    ) -> io::Result<(bool, bool)> {
        let mut for_connection = false;
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut messages = 0;
        while messages < BATCH_SIZE {
            let room = self.recv_buf.len() / BATCH_SIZE;
            let mut bufs = self.recv_buf.chunks_exact_mut(room).map(IoSliceMut::new);
            // expect() safe as self.recv_buf is chunked into BATCH_SIZE items
            let mut iovs: [IoSliceMut; BATCH_SIZE] =
                std::array::from_fn(|_| bufs.next().expect("BATCH_SIZE elements"));
            let came = match socket.poll_recv(cx, &mut iovs, &mut metas) {
                Poll::Ready(Ok(came)) => came,
                Poll::Pending => return Ok((false, for_connection)),
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Poll::Ready(Err(e)) => return Err(e),
            };
            messages += came;
            for (at, meta) in metas.iter().take(came).enumerate() {
                let mut data = BytesMut::from(&self.recv_buf[at * room..at * room + meta.len]);
                while !data.is_empty() {
                    let packet = data.split_to(meta.stride.min(data.len()));
                    for_connection |= self.packet(socket, now, meta, packet);
                }
            }
        }
        Ok((true, for_connection))
    }

    /// Takes one UDP datagram. True if it was for a connection.
    fn packet(
        &mut self,
        socket: &dyn AsyncUdpSocket,
        now: Instant,
        meta: &RecvMeta,
        packet: BytesMut,
    ) -> bool {
        let mut response_buffer = Vec::new();
        match self.inner.handle(
            now,
            meta.addr,
            meta.dst_ip,
            meta.ecn.map(proto_ecn),
            packet,
            &mut response_buffer,
        ) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                let connection = self.connections.held[handle.0]
                    .as_ref()
                    .expect("the endpoint knows only connections held here");
                let conn = &mut *connection.state.lock("packet");
                conn.inner.handle_event(event);
                if !mem::replace(&mut conn.queued, true) {
                    self.turn.push_back(handle.0 as u32);
                }
                return true;
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                if self.connections.close.is_none() {
                    self.incoming.push_back(incoming);
                } else {
                    let transmit = self.inner.refuse(incoming, &mut response_buffer);
                    respond(transmit, &response_buffer, socket);
                }
            }
            Some(DatagramEvent::Response(transmit)) => {
                respond(transmit, &response_buffer, socket);
            }
            None => {}
        }
        false
    }

    /// Looks at one connection: sends what it has to send, runs its timer if that is due, and
    /// tells the application what happened.
    fn drive(&mut self, cx: &mut Context, id: u32, now: Instant, shared: &Shared) -> io::Result<()> {
        let handle = ConnectionHandle(id as usize);
        // It may have gone since it was put on the list.
        let Some(connection) = self.connections.held[handle.0].as_ref() else {
            return Ok(());
        };
        let mut guard = connection.state.lock("drive");
        let conn = &mut *guard;
        conn.queued = false;
        let mut more = false;
        for last in [false, true] {
            tell_endpoint(&mut self.inner, handle, conn);
            more |= self.outgoing.collect(cx, &*self.socket, conn, now)?;
            // A timer may bring something to send, and what is sent may set a timer.
            if conn.inner.poll_timeout().is_none_or(|at| at > now) {
                break;
            }
            conn.inner.handle_timeout(now);
            tell_endpoint(&mut self.inner, handle, conn);
            more |= last;
        }
        conn.forward_app_events(&connection.shared);
        if let Some((pool, number)) = &conn.pool {
            while let Some(datagram) = conn.inner.datagrams().recv() {
                self.gathered.add(pool, *number, datagram);
            }
        }
        if conn.inner.is_drained() {
            drop(guard);
            self.connections.held[handle.0] = None;
            self.connections.count -= 1;
            self.timers.wheel.remove(id);
            if self.connections.count == 0 {
                shared.idle.notify_waiters();
            }
            return Ok(());
        }
        self.timers.set(id, conn.inner.poll_timeout());
        if more {
            conn.wake();
        }
        Ok(())
    }
}

/// Passes on what a connection has to tell the endpoint, and the answers.
fn tell_endpoint(
    endpoint: &mut proto::Endpoint,
    handle: ConnectionHandle,
    conn: &mut connection::State,
) {
    while let Some(event) = conn.inner.poll_endpoint_events() {
        if let Some(answer) = endpoint.handle_event(handle, event) {
            conn.inner.handle_event(answer);
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

fn respond(transmit: proto::Transmit, response_buffer: &[u8], socket: &dyn AsyncUdpSocket) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.
    _ = socket.try_send(&udp_transmit(&transmit, &response_buffer[..transmit.size]));
}

#[inline]
fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

/// daphnis: the connections, held by the driver until each is over, however long the application
/// holds its handles.
struct ConnectionSet {
    /// By the number of their handle, which is another's once a connection is over.
    held: Vec<Option<Arc<ConnectionInner>>>,
    count: usize,
    to_driver: Arc<ToDriver>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
}

impl ConnectionSet {
    fn insert(&mut self, handle: ConnectionHandle, conn: proto::Connection) -> Connecting {
        let (connecting, connection) = Connecting::new(handle, conn, self.to_driver.clone());
        {
            let conn = &mut *connection.state.lock("insert");
            conn.wake();
            if let Some((error_code, reason)) = &self.close {
                conn.close(*error_code, reason.clone(), &connection.shared);
            }
        }
        if self.held.len() <= handle.0 {
            self.held.resize(handle.0 + 1, None);
        }
        self.held[handle.0] = Some(connection);
        self.count += 1;
        connecting
    }
}

/// daphnis: the connections the application did something with, for the driver to look at. It has a
/// lock of its own, taken last: the application holds the connection's, never the endpoint's.
#[derive(Debug)]
pub(crate) struct ToDriver {
    woken: Mutex<Woken>,
    pub(crate) runtime: Arc<dyn Runtime>,
}

#[derive(Debug, Default)]
struct Woken {
    connections: Vec<u32>,
    /// The driver, while it rests.
    driver: Option<Waker>,
}

impl ToDriver {
    /// Puts a connection on the list, and wakes the driver if it rests.
    pub(crate) fn add(&self, handle: ConnectionHandle) {
        let driver = {
            let mut woken = self.woken();
            woken.connections.push(handle.0 as u32);
            woken.driver.take()
        };
        if let Some(driver) = driver {
            driver.wake();
        }
    }

    /// Moves the list to the end of `turn`. The driver is at it: it need not be woken until it
    /// rests again.
    fn take(&self, turn: &mut VecDeque<u32>) {
        let mut woken = self.woken();
        woken.driver = None;
        turn.extend(woken.connections.drain(..));
    }

    /// The driver has nothing to do, and is woken when that changes. False if it has changed.
    /// With the socket full (`full`), those on the list wait for that.
    fn rest(&self, driver: &Waker, full: bool) -> bool {
        let mut woken = self.woken();
        if !full && !woken.connections.is_empty() {
            return false;
        }
        woken.driver = Some(driver.clone());
        true
    }

    /// A panic while the lock is held leaves the list whole.
    fn woken(&self) -> MutexGuard<'_, Woken> {
        self.woken
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// daphnis: what goes out, of all connections: it is collected and handed to the socket together, at
/// the end of a turn at the latest. What a full socket does not take stays.
struct Outgoing {
    /// Each with its bytes in the buffer of the same place.
    waiting: Vec<proto::Transmit>,
    buffers: Vec<Vec<u8>>,
    poller: Pin<Box<dyn UdpPoller>>,
}

impl Outgoing {
    /// Collects what a connection has to send. True if it may have more.
    fn collect(
        &mut self,
        cx: &mut Context,
        socket: &dyn AsyncUdpSocket,
        conn: &mut connection::State,
        now: Instant,
    ) -> io::Result<bool> {
        let segments = socket.max_transmit_segments().min(MAX_TRANSMIT_SEGMENTS);
        let mut datagrams = 0;
        while datagrams < MAX_TRANSMIT_DATAGRAMS {
            if self.waiting.len() == MAX_WAITING && !self.send(cx, socket)? {
                return Ok(true);
            }
            if self.buffers.len() == self.waiting.len() {
                self.buffers.push(Vec::new());
            }
            let buffer = &mut self.buffers[self.waiting.len()];
            buffer.clear();
            buffer.reserve(conn.inner.current_mtu() as usize);
            let Some(transmit) = conn.inner.poll_transmit(now, segments, buffer) else {
                return Ok(false);
            };
            datagrams += match transmit.segment_size {
                None => 1,
                Some(size) => transmit.size.div_ceil(size),
            };
            self.waiting.push(transmit);
        }
        Ok(true)
    }

    /// Sends what waits. False if the socket is full: the driver is woken when it no longer is.
    fn send(&mut self, cx: &mut Context, socket: &dyn AsyncUdpSocket) -> io::Result<bool> {
        let mut gone = 0;
        while gone < self.waiting.len() {
            let left = self.waiting.len() - gone;
            // On the stack; the places past the last one repeat it and are not sent.
            let together: [udp::Transmit; MAX_WAITING] = std::array::from_fn(|at| {
                let at = gone + at.min(left - 1);
                let transmit = &self.waiting[at];
                udp_transmit(transmit, &self.buffers[at][..transmit.size])
            });
            match socket.try_send_many(&together[..left]) {
                Ok(sent) => gone += sent,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if self.poller.as_mut().poll_writable(cx)?.is_pending() {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // The buffers keep their room, and those that wait keep theirs.
        self.waiting.drain(..gone);
        let used = self.waiting.len() + gone;
        self.buffers[..used].rotate_left(gone);
        Ok(self.waiting.is_empty())
    }
}

/// daphnis: the connections' timers, and the one the driver sleeps by.
struct Timers {
    wheel: Wheel,
    /// The wheel counts milliseconds from here.
    start: Instant,
    sleep: Option<Pin<Box<dyn AsyncTimer>>>,
    /// When `sleep` ends, in milliseconds.
    wakes: Option<u64>,
}

impl Timers {
    fn set(&mut self, id: u32, deadline: Option<Instant>) {
        // The millisecond that has it behind it.
        let after = |at: Instant| {
            let since = at.saturating_duration_since(self.start);
            since.as_secs() * 1000 + u64::from(since.subsec_nanos().div_ceil(1_000_000))
        };
        self.wheel.set(id, deadline.map(after));
    }

    /// Puts the connections whose timers are due on the list.
    fn due(&mut self, now: Instant, connections: &ConnectionSet, turn: &mut VecDeque<u32>) {
        let now = now.saturating_duration_since(self.start).as_millis() as u64;
        self.wheel.due(now, |id| {
            let connection = connections.held[id as usize]
                .as_ref()
                .expect("a connection that goes takes its timer with it");
            if !mem::replace(&mut connection.state.lock("due").queued, true) {
                turn.push_back(id);
            }
        });
    }

    /// Has the driver woken for the next timer. True if that is due already.
    fn sleep(&mut self, cx: &mut Context, now: Instant, runtime: &dyn Runtime) -> bool {
        let now = now.saturating_duration_since(self.start).as_millis() as u64;
        let Some(next) = self.wheel.next() else {
            return false;
        };
        // One that wakes too early is left as it is: most timers move later all the time.
        if self.wakes.is_some_and(|wakes| wakes > now && wakes <= next) {
            return false;
        }
        self.wakes = Some(next);
        let at = self.start + Duration::from_millis(next);
        let sleep = match &mut self.sleep {
            Some(sleep) => {
                sleep.as_mut().reset(at);
                sleep
            }
            none => none.insert(runtime.new_timer(at)),
        };
        sleep.as_mut().poll(cx).is_ready()
    }
}

/// daphnis: the datagrams of a turn that go to a pool. They are handed over at its end, when the
/// tasks that read the streams have been woken: an answer that came just before the first datagram
/// it announces is read before it.
#[derive(Default)]
struct Gathered {
    pool: Option<DatagramPool>,
    datagrams: Vec<(u64, Bytes)>,
}

impl Gathered {
    fn add(&mut self, pool: &DatagramPool, number: u64, datagram: Bytes) {
        if !matches!(&self.pool, Some(own) if own.is(pool)) {
            self.hand_over();
            self.pool = Some(pool.clone());
        }
        self.datagrams.push((number, datagram));
    }

    fn hand_over(&mut self) {
        if let Some(pool) = self.pool.as_ref().filter(|_| !self.datagrams.is_empty()) {
            pool.add(&mut self.datagrams);
        }
    }
}

fn ensure_ipv6(x: SocketAddr) -> SocketAddrV6 {
    match x {
        SocketAddr::V6(x) => x,
        SocketAddr::V4(x) => SocketAddrV6::new(x.ip().to_ipv6_mapped(), x.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state();
        if endpoint.driver_lost {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: Arc<dyn AsyncUdpSocket>,
        inner: proto::Endpoint,
        ipv6: bool,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let to_driver = Arc::new(ToDriver {
            woken: Mutex::default(),
            runtime: runtime.clone(),
        });
        let recv_buf = vec![
            0;
            inner.config().get_max_udp_payload_size().min(64 * 1024) as usize
                * socket.max_receive_segments()
                * BATCH_SIZE
        ];
        let start = runtime.now();
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
                ref_count: AtomicUsize::new(1),
            },
            state: Mutex::new(State {
                outgoing: Outgoing {
                    waiting: Vec::new(),
                    buffers: Vec::new(),
                    poller: socket.clone().create_io_poller(),
                },
                socket,
                prev_socket: None,
                inner,
                incoming: VecDeque::new(),
                connections: ConnectionSet {
                    held: Vec::new(),
                    count: 0,
                    to_driver,
                    close: None,
                },
                recv_buf: recv_buf.into(),
                timers: Timers {
                    wheel: Wheel::new(),
                    start,
                    sleep: None,
                    wakes: None,
                },
                turn: VecDeque::new(),
                gathered: Gathered::default(),
                ipv6,
                driver: None,
                driver_lost: false,
                runtime,
                stats: EndpointStats::default(),
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let endpoint = &mut *self.0.state();
        // If the driver is about to be on its own, ensure it can shut down if the last
        // connection is gone.
        if let Some(task) = endpoint.driver.take() {
            task.wake();
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("State")
            .field("socket", &self.socket)
            .field("connections", &self.connections.count)
            .finish_non_exhaustive()
    }
}

/// daphnis: the most connections the driver looks at in one turn, before other tasks have theirs
const MAX_CONNECTIONS: usize = 256;

/// daphnis: the most transmits that wait to be handed to the socket together
const MAX_WAITING: usize = 16;

/// The maximum amount of datagrams a connection sends in one turn of the driver
///
/// This limits the amount of CPU resources consumed by datagram generation,
/// and lets the other connections have their turn, and what comes in be read.
const MAX_TRANSMIT_DATAGRAMS: usize = 20;

/// The maximum amount of datagrams that are sent in a single transmit
///
/// This can be lower than the maximum platform capabilities, to avoid excessive
/// memory allocations when calling `poll_transmit()`. Benchmarks have shown
/// that numbers around 10 are a good compromise.
const MAX_TRANSMIT_SEGMENTS: usize = 10;
