//! One task drives all connections of an endpoint, in our quinn copy.

use moqt_quic::{client_config, server_config, transport};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{AsyncUdpSocket, Connection, DatagramPool, Endpoint, Runtime, UdpPoller};
use std::future::Future;
use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// What a socket is told to do.
#[derive(Debug, Default)]
struct Switches {
    full: AtomicBool,
    /// Who waits for it to take something again.
    waiting: Mutex<Vec<Waker>>,
    /// Panics the next time something is to be sent.
    panics: AtomicBool,
    reads: AtomicUsize,
}

impl Switches {
    fn no_longer_full(&self) {
        self.full.store(false, Relaxed);
        let waiting = std::mem::take(&mut *self.waiting.lock().unwrap());
        waiting.into_iter().for_each(Waker::wake);
    }
}

#[derive(Debug)]
struct Switched {
    inner: Arc<dyn AsyncUdpSocket>,
    switches: Arc<Switches>,
}

#[derive(Debug)]
struct Looking {
    inner: Pin<Box<dyn UdpPoller>>,
    switches: Arc<Switches>,
}

impl UdpPoller for Looking {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<std::io::Result<()>> {
        if self.switches.full.load(Relaxed) {
            let mut waiting = self.switches.waiting.lock().unwrap();
            waiting.push(cx.waker().clone());
            return Poll::Pending;
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

/// Such a socket on loopback.
fn switched() -> (Arc<Switched>, Arc<Switches>) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let inner = quinn::TokioRuntime.wrap_udp_socket(socket).unwrap();
    let switches = Arc::new(Switches::default());
    let socket = Switched {
        inner,
        switches: switches.clone(),
    };
    (Arc::new(socket), switches)
}

impl AsyncUdpSocket for Switched {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Looking {
            inner: self.inner.clone().create_io_poller(),
            switches: self.switches.clone(),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        if self.switches.full.load(Relaxed) {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        self.switches.reads.fetch_add(1, Relaxed);
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Asked while a connection is looked at, so with its lock held.
    fn max_transmit_segments(&self) -> usize {
        assert!(!self.switches.panics.swap(false, Relaxed), "a bug");
        self.inner.max_transmit_segments()
    }
}

/// A client's endpoint and a server's, on loopback.
fn endpoints() -> (Endpoint, Endpoint, SocketAddr) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let limits = || transport(64, 64, Duration::from_secs(10), None).unwrap();
    let server = server_config(vec![certificate.clone()], key, limits()).unwrap();
    let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
    let server = Endpoint::server(server, loopback).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut client = Endpoint::client(loopback).unwrap();
    client.set_default_client_config(client_config(roots, limits()).unwrap());
    let address = server.local_addr().unwrap();
    (client, server, address)
}

async fn pair(client: &Endpoint, server: &Endpoint, to: SocketAddr) -> (Connection, Connection) {
    let connecting = async { client.connect(to, "localhost").unwrap().await.unwrap() };
    let accepting = async { server.accept().await.unwrap().await.unwrap() };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(connecting, accepting)
    })
    .await
    .expect("connect timed out")
}

/// However many connections there are, the tasks stay the endpoints' own.
#[tokio::test(flavor = "current_thread")]
async fn a_connection_takes_no_task() {
    let (client, server, to) = endpoints();
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    let mut held = vec![pair(&client, &server, to).await];
    let before = tasks();
    for _ in 0..20 {
        held.push(pair(&client, &server, to).await);
    }
    assert_eq!(tasks(), before);
}

/// One reader takes the datagrams of all connections, each with its
/// number, in the order they came; those that came before too.
#[tokio::test(flavor = "current_thread")]
async fn one_reader_takes_the_datagrams_of_all_connections() {
    let (client, server, to) = endpoints();
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(pair(&client, &server, to).await);
    }
    let send = |number: usize, what: u8| {
        let datagram = vec![number as u8, what].into();
        held[number].0.send_datagram(datagram).unwrap();
    };
    (0..5).for_each(|number| send(number, 0));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let pool = DatagramPool::default();
    for (number, (_, server)) in held.iter().enumerate() {
        server.pool_datagrams(&pool, number as u64);
    }
    let mut came = vec![Vec::new(); 5];
    let mut batch = Vec::new();
    for what in 1..=3 {
        while came.iter().map(Vec::len).sum::<usize>() < 5 * what as usize {
            tokio::time::timeout(Duration::from_secs(5), pool.read(&mut batch))
                .await
                .expect("no datagram came");
            for (number, datagram) in batch.drain(..) {
                assert_eq!(number, u64::from(datagram[0]));
                came[number as usize].push(datagram[1]);
            }
        }
        (0..5).for_each(|number| send(number, what));
    }
    assert_eq!(came, vec![vec![0, 1, 2]; 5]);
}

/// While the socket takes nothing, nothing is lost and the driver rests,
/// also with more connections than it looks at in a turn; what waits goes
/// out once the socket takes something again.
#[tokio::test(flavor = "current_thread")]
async fn a_full_socket_holds_everything_up_and_loses_nothing() {
    let (client, server, to) = endpoints();
    let (socket, switches) = switched();
    client.rebind_abstract(socket).unwrap();
    let mut held = Vec::new();
    for _ in 0..300 {
        held.push(pair(&client, &server, to).await);
    }
    switches.full.store(true, Relaxed);
    let mut streams = Vec::new();
    for (client, _) in &held {
        let mut stream = client.open_uni().await.unwrap();
        stream.write_all(&[7; 5000]).await.unwrap();
        stream.finish().unwrap();
        streams.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    let before = switches.reads.load(Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let turns = switches.reads.load(Relaxed) - before;
    assert!(turns < 50, "{turns} turns in 200 ms with nothing to do");
    switches.no_longer_full();
    for (_, server) in &held {
        let read = async {
            let mut stream = server.accept_uni().await.unwrap();
            stream.read_to_end(10_000).await.unwrap()
        };
        let read = tokio::time::timeout(Duration::from_secs(5), read).await;
        assert_eq!(read.expect("the stream did not come"), vec![7; 5000]);
    }
}

/// A panic in the driver ends its connections, and those not accepted yet,
/// and nothing else: the program goes on.
#[tokio::test(flavor = "current_thread")]
async fn a_panic_in_the_driver_ends_its_connections_only() {
    let (client, server, to) = endpoints();
    let (socket, switches) = switched();
    server.rebind_abstract(socket).unwrap();
    let to = SocketAddr::new(to.ip(), server.local_addr().unwrap().port());
    let (_far, near) = pair(&client, &server, to).await;
    let connecting = client.connect(to, "localhost").unwrap();
    let incoming = server.accept().await.unwrap();
    let idle = tokio::spawn({
        let server = server.clone();
        async move { server.wait_idle().await }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    switches.panics.store(true, Relaxed);
    near.send_datagram(vec![1].into()).unwrap();
    let ended = async {
        near.closed().await;
        assert!(incoming.accept().is_err(), "accepted, and nobody drives it");
        idle.await.unwrap();
        server.wait_idle().await;
    };
    tokio::time::timeout(Duration::from_secs(5), ended)
        .await
        .expect("something still waits for the driver");
    assert!(server.connect(to, "localhost").is_err());
    drop(connecting);
}

/// The application's tasks on other threads than the drivers': every
/// connection's streams come back, and all of them end.
#[tokio::test(flavor = "current_thread")]
async fn connections_used_on_other_threads_end_cleanly() {
    let (client, server, to) = endpoints();
    // A thread with a runtime of its own; the endpoints' stays here.
    fn on_a_thread(work: impl Future<Output = ()> + Send + 'static) {
        std::thread::spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(work);
        });
    }
    let answering = server.clone();
    on_a_thread(async move {
        while let Some(incoming) = answering.accept().await {
            tokio::spawn(async move {
                let connection = incoming.await.unwrap();
                while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                    let asked = receive.read_to_end(100_000).await.unwrap();
                    send.write_all(&asked).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });
    let (done, mut finished) = tokio::sync::mpsc::channel(40);
    for number in 0..40u8 {
        let (client, done) = (client.clone(), done.clone());
        on_a_thread(async move {
            let connection = client.connect(to, "localhost").unwrap().await.unwrap();
            for round in 0..20u8 {
                let (mut send, mut receive) = connection.open_bi().await.unwrap();
                let ask = vec![number ^ round; 3000];
                send.write_all(&ask).await.unwrap();
                send.finish().unwrap();
                assert_eq!(receive.read_to_end(100_000).await.unwrap(), ask);
            }
            drop(connection);
            done.send(()).await.unwrap();
        });
    }
    let all = async {
        for _ in 0..40 {
            finished.recv().await.unwrap();
        }
        client.wait_idle().await;
        server.wait_idle().await;
    };
    tokio::time::timeout(Duration::from_secs(20), all)
        .await
        .expect("a connection hangs");
}
