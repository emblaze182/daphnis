//! Several full regions at once, and one of them lost: whether the others
//! go on undisturbed, how long the lost one's devices are without a relay,
//! and whether every region knows where every device is afterwards.
//!
//! The real programs run, each region's in a network of its own (a Linux
//! network namespace) inside one container: `--relays` core relays, two
//! location servers and a director. Each region's devices are in another
//! network beside it, with one local relay below. The networks hang on one
//! bridge, and each delays what it sends (netem) by half the round trip
//! between the two regions (`--ways`), and by half of `--access`, a round
//! trip in ms too, more between devices and servers. No distance applies inside a network.
//!
//! The devices do what the handbook's device chapter says. `--devices` a
//! region ask their region's director once and hold its answer for its
//! time; they try the relays it names one after another, 4 s each; a lost
//! session is found out at the idle time (`--keepalive`, `--idle`) and
//! followed by a random wait within a window of 5 s that doubles to 60 s.
//! `--below` more a region are connected to its local relay, which takes its
//! links up from the directors.
//!
//! Each region also has one server session at each of its core relays. From
//! every region to the devices of every region go `--calls` calls, voice
//! every 20 ms both ways, and a ring every second to each of `--sample`
//! devices and as many below: a track published to the device and an
//! object heard there. The server knows the device's name and nothing else.
//! With `--pools`, that many devices a region and as many below put a call
//! into a pool, for a second, again and again; every server session watches
//! the pool, whose name crosses between the regions (`--across-regions` of
//! the relays). The lines `POOL` say how long after the call began a region
//! saw it, by the region of the device, and which calls were not seen there.
//!
//! `--fault`, once everything stands, strikes the first region:
//!
//! - `dark`: nothing passes between its servers and any other network, its
//!   own devices' included; joined again `--down` s later.
//! - `power`: all its programs are killed, and started again `--down` s
//!   later with what is on their disks.
//! - `island`: nothing passes between its servers and the other regions;
//!   its own devices still reach it. Joined again `--down` s later.
//! - `stop`: one of its core relays is told to stop (SIGTERM), and not
//!   started again.
//! - `site`: nothing passes between its devices' network, where its local
//!   relay is too, and any other: the line of a site is down.
//! - `near`: nothing passes between that network and its own region's
//!   servers; the other regions still reach it.
//!
//! A line that goes bad again and again: with `--times`, the cut of `dark`,
//! `island`, `site` and `near` is made that often, each `--down` s long and
//! `--up` s after the last one ended. `--loss` is the share of packets lost
//! while it is cut, 100 % unless given, and after a comma the share lost
//! between two cuts, none unless given. How often the core relays were
//! connected to meanwhile by other relays is in the lines `LINKS`. Of the
//! struck site's devices, `device-below-the-line` hangs on its local relay,
//! `device-behind-the-line` straight on a core relay, across the line.
//!
//! Usage: moqt-idle-load --part regions
//!            [--fault dark|power|island|stop|site|near]
//!            [--times N] [--up S] [--loss PERCENT[,PERCENT]]
//!            [--ways MS,MS,...] [--access MS] [--relays N] [--cores N]
//!            [--devices N] [--below N] [--calls N] [--sample N]
//!            [--keepalive S] [--idle S] [--silence S] [--valid-for S]
//!            [--rate N] [--settle S] [--steady S] [--down S] [--after S]
//!            [--hold S] [--pools N] [--files DIR]
//!
//! `--ways` are the round trips of regions 1 and 2, 1 and 3, 2 and 3, and
//! so on for more. With `--silence`, a device in a call that has heard
//! voice and then none for this long gives its session up, instead of at
//! the idle time; 0 is off. It needs `CAP_SYS_ADMIN` for the networks:
//! `./run moqt-regions-test`.
//!
//! With `--hold`, every call is held this long before the steady time: its
//! server pauses its subscription to the device's voice, then resumes it.
//! In about half the calls of each pair of regions the server holds a
//! second subscription meanwhile, not paused, from a second session at the
//! same core relay (warm), so the relays keep the voice coming to it; in
//! the others (cold) they pause the device. The
//! lines `HOLD` give, by kind and regions, how long after the resume the
//! first frame came, how long its answer took, and how many frames the
//! device sent while held.
//!
//! Times in the output are seconds or milliseconds after the fault.

use crate::drain::{goaway_address, Bits};
use crate::network::{all_threads_cpu, spread, PACKET_INTERVAL, VOICE_PAYLOAD};
use crate::{Failure, NEXT_ALIAS};
use device_auth::pki::{Issuer, Leaf};
use device_auth::{server_name, ServerRole};
use director::ask::Answered;
use moqt::session::Role;
use moqt::{publish_done, KeyValue, Message, Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_location::lookup::{self, Answer, LookupClient};
use moqt_quic::{shared_port, transport, Credentials, Event, Session, Subscription};
use quinn::rustls::pki_types::CertificateDer;
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint, EndpointConfig, TokioRuntime};
use std::collections::BTreeMap;
use std::fs::File;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{
    AtomicBool, AtomicU64, AtomicU8,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};

/// A device's handshake with one relay of its director's answer, and its
/// question to one director, may take this long.
const HANDSHAKE_LIMIT: Duration = Duration::from_secs(4);
const ASK_LIMIT: Duration = Duration::from_secs(8);
/// A device's random wait before it connects again: a window that doubles
/// from the first to the second, and starts again after a session that
/// lasted as long as the third.
const WINDOW: Duration = Duration::from_secs(5);
const WINDOW_MAX: Duration = Duration::from_secs(60);
const WINDOW_RESET_AFTER: Duration = Duration::from_secs(60);
/// A track refused, or ended while its session lasts, is asked for or
/// offered again after this.
const AGAIN: Duration = Duration::from_secs(1);
/// Voice longer on its way than this is no use to a listener. The longest
/// way of the trial's distances takes a quarter of it.
const IN_TIME: Duration = Duration::from_millis(500);

/// A device sent away closes its old session this long after its new one
/// is up and carries its call both ways, for which it waits at most the
/// second; it repeats the named relay this often while the old one lives.
const OLD_KEPT: Duration = Duration::from_secs(1);
const MOVED_WITHIN: Duration = Duration::from_secs(5);
const GOAWAY_RETRY: Duration = Duration::from_secs(2);
/// A server gives a ring up after this, and rings again at once; a ring
/// that was heard is repeated after the second.
const RING_LIMIT: Duration = Duration::from_secs(3);
const RING_EVERY: Duration = Duration::from_secs(1);
/// How long a call stays in the pool, and how soon one that nobody saw at its
/// relay is offered again.
const POOL_HELD: Duration = Duration::from_secs(1);
const POOL_AGAIN: Duration = Duration::from_millis(100);
/// What waits in a network's delay at most, in packets.
const DELAYED: u32 = 200_000;
/// Where a device is when it is at its region's local relay; below it, the
/// number of a core relay plus one, and 0 for nowhere.
const BELOW: u8 = 200;
/// The region the fault strikes.
const STRUCK: usize = 0;
/// The first byte of a datagram's payload: voice, or a ring.
const VOICE: u8 = 0;
const RING: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Dark,
    Power,
    Island,
    Stop,
    Site,
    Near,
}

struct Plan {
    fault: Fault,
    /// One way between two regions' servers.
    ways: Vec<Vec<Duration>>,
    /// One way between a device and a server, on top.
    access: Duration,
    relays: usize,
    cores: usize,
    devices: usize,
    below: usize,
    calls: usize,
    sample: usize,
    keepalive: Duration,
    idle: Duration,
    silence: Duration,
    valid_for: u64,
    rate: u64,
    settle: Duration,
    steady: Duration,
    down: Duration,
    /// How often the line is cut, and how long it is whole in between.
    times: u32,
    up: Duration,
    /// The share of packets lost while it is cut and in between, in percent.
    loss: [f64; 2],
    after: Duration,
    hold: Duration,
    pools: usize,
    files: PathBuf,
}

impl Plan {
    /// The share of packets the struck line loses from each of these times
    /// after the fault on.
    fn line(&self) -> Vec<(Duration, f64)> {
        let each = self.down + self.up;
        let mut line: Vec<(Duration, f64)> = (0..self.times)
            .flat_map(|time| {
                let cut = each * time;
                [(cut, self.loss[0]), (cut + self.down, self.loss[1])]
            })
            .collect();
        if let Some((_, after)) = line.last_mut() {
            *after = 0.0;
        }
        line
    }
}

/// The ways between regions from the round trips of each pair, in order.
fn ways(text: &str) -> Result<Vec<Vec<Duration>>, Failure> {
    let given: Vec<f64> = text.split(',').map(str::parse).collect::<Result<_, _>>()?;
    let regions = (2..=7)
        .find(|regions| regions * (regions - 1) / 2 == given.len())
        .ok_or("--ways needs the round trip of each pair of 2 to 7 regions")?;
    let mut ways = vec![vec![Duration::ZERO; regions]; regions];
    let pairs = (0..regions).flat_map(|a| (a + 1..regions).map(move |b| (a, b)));
    for ((a, b), round_trip) in pairs.zip(given) {
        let way = Duration::from_secs_f64(round_trip / 2000.0);
        (ways[a][b], ways[b][a]) = (way, way);
    }
    Ok(ways)
}

/// A network: a region's servers', or its devices'.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Place {
    region: usize,
    devices: bool,
}

impl Place {
    fn name(self) -> String {
        let kind = if self.devices { "d" } else { "r" };
        format!("{kind}{}", self.region + 1)
    }

    /// The second number of its addresses, `10.N.0.0/16`, by which the
    /// relays report round-trip times.
    fn net(self) -> usize {
        self.region + if self.devices { 101 } else { 1 }
    }
}

fn places(regions: usize) -> Vec<Place> {
    (0..regions)
        .flat_map(|region| [false, true].map(|devices| Place { region, devices }))
        .collect()
}

/// An address of region `region`: its servers' by what they are.
fn address(region: usize, host: usize, port: u16) -> SocketAddr {
    SocketAddr::from(([10, region as u8 + 1, 0, host as u8], port))
}

fn relay_at(region: usize, relay: usize) -> SocketAddr {
    address(region, 11 + relay, device_auth::PORT)
}

fn location_at(region: usize, server: usize) -> SocketAddr {
    address(region, 31 + server, 4460)
}

fn lookup_at(region: usize, server: usize) -> SocketAddr {
    address(region, 31 + server, 4461)
}

fn director_at(region: usize) -> SocketAddr {
    address(region, 41, device_auth::PORT)
}

fn local_relay_at(region: usize) -> SocketAddr {
    SocketAddr::from(([10, region as u8 + 101, 0, 2], device_auth::PORT))
}

fn relay_name(region: usize, relay: usize) -> String {
    format!("c{}{}", region + 1, relay + 1)
}

/// Runs a command given as its words.
fn command(words: &str) -> Result<(), Failure> {
    let mut each = words.split_whitespace();
    let done = Command::new(each.next().ok_or("no command")?)
        .args(each)
        .output()?;
    match done.status.success() {
        true => Ok(()),
        false => Err(format!("{words}: {}", String::from_utf8_lossy(&done.stderr).trim()).into()),
    }
}

/// How long a packet from `from` to `to` is on its way.
fn delay(plan: &Plan, from: Place, to: Place) -> Duration {
    let access = plan.access * (u32::from(from.devices) + u32::from(to.devices));
    plan.ways[from.region][to.region] + access
}

/// The networks, each with its addresses and, for each other one, a delay
/// of its own. Each is band `place + 2` of its sender's queues; the first
/// band, without a delay, takes what is not IP.
fn networks(plan: &Plan) -> Result<(), Failure> {
    let places = places(plan.ways.len());
    command("ip link add trial type bridge")?;
    command("ip link set trial up")?;
    for from in &places {
        let (name, net) = (from.name(), from.net());
        command(&format!("ip netns add {name}"))?;
        command(&format!(
            "ip link add v-{name} type veth peer name eth0 netns {name}"
        ))?;
        command(&format!("ip link set v-{name} master trial up"))?;
        // The first address is where the programs connect out from.
        let hosts: &[usize] = match from.devices {
            true => &[1, 2],
            false => &[1, 11, 12, 13, 14, 15, 16, 17, 18, 31, 32, 41],
        };
        for host in hosts {
            command(&format!(
                "ip -n {name} addr add 10.{net}.0.{host}/8 dev eth0"
            ))?;
        }
        command(&format!("ip -n {name} link set lo up"))?;
        command(&format!("ip -n {name} link set eth0 up"))?;
        command(&format!(
            "tc -n {name} qdisc add dev eth0 root handle 1: prio bands {} priomap{}",
            places.len() + 1,
            " 0".repeat(16)
        ))?;
        for (at, to) in places.iter().enumerate() {
            let band = at + 2;
            command(&format!(
                "tc -n {name} qdisc add dev eth0 parent 1:{band:x} handle {:x}: {}",
                16 + band,
                netem(plan, *from, *to, 0.0)
            ))?;
            command(&format!(
                "tc -n {name} filter add dev eth0 parent 1: protocol ip prio 1 u32 \
                 match ip dst 10.{}.0.0/16 flowid 1:{band:x}",
                to.net()
            ))?;
        }
    }
    Ok(())
}

fn netem(plan: &Plan, from: Place, to: Place, loss: f64) -> String {
    format!(
        "netem delay {}us limit {DELAYED} loss {loss}%",
        delay(plan, from, to).as_micros(),
    )
}

/// Makes the line `--fault` strikes lose this share of its packets. What
/// was on its way still arrives.
fn lose(plan: &Plan, loss: f64) -> Result<(), Failure> {
    let places = places(plan.ways.len());
    let site = matches!(plan.fault, Fault::Site | Fault::Near);
    let struck = |place: Place| place.region == STRUCK && place.devices == site;
    let between = |from: Place, to: Place| match plan.fault {
        Fault::Island => from.region != to.region,
        Fault::Near => from.region == to.region,
        _ => true,
    };
    for from in &places {
        for (at, to) in places.iter().enumerate() {
            if struck(*from) != struck(*to) && between(*from, *to) {
                let band = at + 2;
                command(&format!(
                    "tc -n {} qdisc change dev eth0 parent 1:{band:x} handle {:x}: {}",
                    from.name(),
                    16 + band,
                    netem(plan, *from, *to, loss)
                ))?;
            }
        }
    }
    Ok(())
}

/// A client endpoint in a network. Its socket is made by a thread that
/// enters the network and ends there.
fn endpoint_in(place: Place) -> Result<Endpoint, Failure> {
    let network = File::open(format!("/run/netns/{}", place.name()))?;
    let socket = std::thread::scope(|scope| {
        let making = scope.spawn(|| {
            // SAFETY: the descriptor is open for as long as the call.
            if unsafe { libc::setns(network.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            crate::socket_on(([0, 0, 0, 0], 0).into(), 4 << 20)
        });
        making
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("no socket")))
    })?;
    Ok(Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )?)
}

/// One of the programs under trial.
struct Program {
    place: Place,
    name: String,
    program: &'static str,
    arguments: Vec<String>,
    child: Option<Child>,
    /// CPU seconds at the last sample, and the most used in one second
    /// since the fault.
    cpu: f64,
    cpu_most: f64,
}

impl Program {
    fn start(&mut self, files: &Path) -> Result<(), Failure> {
        let said = File::options()
            .create(true)
            .append(true)
            .open(files.join(format!("{}.out", self.name)))?;
        let path = std::env::current_exe()?.with_file_name(self.program);
        self.child = Some(
            Command::new("ip")
                .args(["netns", "exec", &self.place.name()])
                .arg(path)
                .args(["--network", device_auth::DEFAULT_NETWORK])
                .args(&self.arguments)
                .stdout(Stdio::from(said.try_clone()?))
                .stderr(Stdio::from(said))
                .spawn()?,
        );
        self.cpu = 0.0;
        Ok(())
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn sample(&mut self) {
        let Some(child) = &self.child else { return };
        let cpu = all_threads_cpu(child.id());
        if self.cpu > 0.0 {
            self.cpu_most = self.cpu_most.max(cpu - self.cpu);
        }
        self.cpu = cpu;
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        self.kill();
    }
}

/// The name every location server's certificate shows.
fn location_host() -> String {
    server_name(ServerRole::LocationServer, "ls")
}

/// Every program of every region, with its files written, in the order they
/// are started.
fn programs(plan: &Plan, issuer: &Issuer) -> Result<Vec<Program>, Failure> {
    let files = &plan.files;
    let regions = plan.ways.len();
    let file = |name: &str| files.join(name).display().to_string();
    std::fs::write(files.join("issuer.der"), issuer.certificate())?;
    let trust = file("issuer.der");
    // A director tells those not enrolled yet by the factory's certificate,
    // so that must be another.
    let factory = Issuer::new("regions-factory").map_err(|error| error.to_string())?;
    std::fs::write(files.join("factory.der"), factory.certificate())?;
    let factory = file("factory.der");
    std::fs::write(files.join("rules"), "xx/** publish pool/*\n")?;
    let (rules, across) = match plan.pools {
        0 => (String::new(), ""),
        _ => (
            format!(" --rules {}", file("rules")),
            " --across-regions pool",
        ),
    };
    let shown = |name: &str, leaf: &Leaf| -> Result<Vec<String>, Failure> {
        let (certificate, key) = (format!("{name}.der"), format!("{name}.key"));
        std::fs::write(files.join(&certificate), &leaf.certificate)?;
        std::fs::write(files.join(&key), &leaf.key)?;
        Ok(words(&format!(
            "--cert {} --key {}",
            file(&certificate),
            file(&key)
        )))
    };
    let failed = |error: device_auth::pki::PkiError| -> Failure { error.to_string().into() };
    let both = |at: fn(usize, usize) -> SocketAddr, region: usize| {
        format!("{},{}", at(region, 0), at(region, 1))
    };
    let mut programs = Vec::new();
    let mut add = |place, name: String, program, mut arguments: Vec<String>, more: String| {
        arguments.extend(words(&more));
        programs.push(Program {
            place,
            name,
            program,
            arguments,
            child: None,
            cpu: 0.0,
            cpu_most: 0.0,
        });
    };
    for region in 0..regions {
        let place = Place {
            region,
            devices: false,
        };
        for server in 0..2 {
            let name = format!("ls{}{}", region + 1, server + 1);
            let leaf = issuer
                .server_role(ServerRole::LocationServer, &name, &location_host())
                .map_err(failed)?;
            let others: String = (0..regions)
                .filter(|other| *other != region)
                .map(|other| format!(" --other-region {}", both(location_at, other)))
                .collect();
            let more = format!(
                "--listen {} --lookup-listen {} --issuer {trust} --location-trust {trust} \
                 --location-server-name {} --fill-from {}{others}",
                location_at(region, server),
                lookup_at(region, server),
                location_host(),
                location_at(region, 1 - server),
            );
            add(
                place,
                name.clone(),
                "location-server",
                shown(&name, &leaf)?,
                more,
            );
        }
    }
    for region in 0..regions {
        let place = Place {
            region,
            devices: false,
        };
        let name = format!("d{}", region + 1);
        let host = server_name(ServerRole::Director, &name);
        let leaf = issuer
            .server_role(ServerRole::Director, &name, &host)
            .map_err(failed)?;
        // Each director's own region is its home, then the others in turn.
        let order: String = (0..regions)
            .map(|step| format!(" r{}", (region + step) % regions + 1))
            .collect();
        std::fs::write(
            files.join(format!("{name}.plan")),
            format!("valid-for {}\nregions{order}\n", plan.valid_for),
        )?;
        let joins: String = (0..regions)
            .filter(|other| *other != region)
            .map(|other| format!(" --join {}", director_at(other)))
            .collect();
        let more = format!(
            "--listen {at} --announce {at} --issuer {trust} --factory {factory} --plan {} \
             --per-address 1000000 --per-second 100000{joins}",
            file(&format!("{name}.plan")),
            at = director_at(region),
        );
        add(place, name.clone(), "director", shown(&name, &leaf)?, more);
    }
    for region in 0..regions {
        let place = Place {
            region,
            devices: false,
        };
        for relay in 0..plan.relays {
            let name = relay_name(region, relay);
            let host = server_name(ServerRole::CoreRelay, &name);
            let leaf = issuer
                .server_role(ServerRole::CoreRelay, &name, &host)
                .map_err(failed)?;
            let more = format!(
                "--name {name} --listen {at} --internal {at} --announce {at} --stats 1 --cores {} \
                 --reset-key {} --device-issuer {trust} --location-server {} \
                 --location-trust {trust} --location-server-name {ls} --lookup {} \
                 --lookup-trust {trust} --lookup-name {ls} --region r{} \
                 --director d{}={} --director-trust {trust}{rules}{across}",
                plan.cores,
                file(&format!("{name}.reset")),
                both(location_at, region),
                both(lookup_at, region),
                region + 1,
                region + 1,
                director_at(region),
                at = relay_at(region, relay),
                ls = location_host(),
            );
            add(
                place,
                name.clone(),
                "moqt-relay",
                shown(&name, &leaf)?,
                more,
            );
        }
    }
    for region in 0..regions {
        let place = Place {
            region,
            devices: true,
        };
        let name = format!("l{}", region + 1);
        let host = server_name(ServerRole::Relay, &name);
        let serves = format!("xx/site{}/**", region + 1);
        let leaf = issuer
            .relay_serving(&name, &host, &[&serves, "pool/**"], &[])
            .map_err(failed)?;
        let directors: String = (0..regions)
            .map(|step| (region + step) % regions)
            .map(|at| format!(" --director d{}={}", at + 1, director_at(at)))
            .collect();
        let more = format!(
            "--name {name} --listen {} --stats 1 --device-issuer {trust} --upstream directors \
             --upstream-trust {trust} --director-trust {trust}{directors}{rules}",
            local_relay_at(region),
        );
        add(
            place,
            name.clone(),
            "moqt-relay",
            shown(&name, &leaf)?,
            more,
        );
    }
    Ok(programs)
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_string).collect()
}

/// A relay a device may connect to.
#[derive(Clone)]
struct Relay {
    address: SocketAddr,
    /// The name its certificate shows.
    name: String,
    core: Option<u64>,
    /// As `Device::at` gives it.
    at: u8,
}

/// A device. Times are milliseconds since the trial's start, 0 for not yet.
struct Device {
    region: usize,
    below: bool,
    name: String,
    /// Its call, among `World::legs`.
    leg: Option<usize>,
    /// Its place among those rung, for `World::rings`.
    rung: Option<usize>,
    /// It puts calls into the pool.
    pools: bool,
    /// Where it has a session, and since when.
    at: AtomicU8,
    up: AtomicU64,
    sessions_lost: AtomicU64,
    /// The newest of its sessions on which its call was heard, by the
    /// connect count the session was opened with.
    heard_on: AtomicU64,
}

/// Which session carries a voice now, and on which alias.
type Via = Mutex<Option<(Session, u64)>>;

/// One way of a call's voice.
#[derive(Default)]
struct Voice {
    via: Via,
    /// The frames that came in time.
    heard: Mutex<Bits>,
    twice: AtomicU64,
    /// Frames that came too late to be played, and the longest on its way.
    late: AtomicU64,
    latest: AtomicU64,
    /// Milliseconds the frames heard before the fault were on their way.
    took: Mutex<Vec<u64>>,
    /// When one was heard last.
    last: AtomicU64,
    /// Its publisher was asked to pause it.
    paused: AtomicBool,
}

struct Leg {
    device: usize,
    /// The server's region and which of its sessions.
    server: usize,
    seat: usize,
    /// Heard by the server, and by the device.
    up: Voice,
    down: Voice,
    /// Held with a second subscription that is not paused (`--hold`).
    warm: bool,
    hold: Hold,
}

/// A call's hold, in ms of the trial; 0 for not yet.
#[derive(Default)]
struct Hold {
    /// When the server asked to resume the device's voice, when that was
    /// answered, and when the first frame after it came.
    resumed: AtomicU64,
    answered: AtomicU64,
    back: AtomicU64,
    /// Frames the device sent while held.
    sent: AtomicU64,
}

impl Hold {
    fn heard(&self, now: u64) {
        if self.resumed.load(Relaxed) != 0 {
            let _ = self.back.compare_exchange(0, now, Relaxed, Relaxed);
        }
    }
}

/// A device rung by one region's server.
#[derive(Default)]
struct Ring {
    /// The highest ring the device heard, and when.
    heard: AtomicU64,
    at: AtomicU64,
    /// Each ring: when it began and how long it took, `None` for not heard.
    tries: Mutex<Vec<(u64, Option<u64>)>>,
    /// Why those after the fault were not: how many, the first and the last.
    refused: Mutex<BTreeMap<String, (u64, u64, u64)>>,
}

/// A call that was in the pool, in ms of the trial.
struct Pooled {
    device: usize,
    began: u64,
    /// How long until each region saw it.
    seen: Vec<Option<u64>>,
    /// Its device took it out: its session was there to the end.
    whole: bool,
}

struct World {
    plan: Plan,
    start: Instant,
    issuer: Issuer,
    roots: RootCertStore,
    devices: Vec<Device>,
    legs: Vec<Leg>,
    /// Device `rung` by region `server`, at `rung * regions + server`.
    rings: Vec<Ring>,
    pooled: Mutex<Vec<Pooled>>,
    /// The devices' sockets, by region.
    sockets: Vec<Vec<Endpoint>>,
    /// The servers' sessions, by region and core relay, and with `--hold`
    /// their second ones there, which only subscribe.
    seats: Vec<Vec<watch::Sender<Option<Session>>>>,
    twins: Vec<Vec<watch::Sender<Option<Session>>>>,
    server_sockets: Vec<Endpoint>,
    /// The core relay above each region's local relay, as a location server
    /// outside the struck region says, each time it changes, and since when.
    above: Vec<Mutex<Vec<(u64, String)>>>,
    /// The voice runs; it has run.
    talk: AtomicBool,
    /// The calls are held (`--hold`).
    holding: watch::Sender<bool>,
    stop: AtomicBool,
    /// Frames each way of each call was sent.
    frames: AtomicU64,
    struck: AtomicBool,
    /// Sessions the devices and the servers opened at core relays.
    opened: AtomicU64,
}

impl World {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// The core relay `at` of `Device::at`, as its region and number.
    fn relay_of(&self, at: u8) -> Option<(usize, usize)> {
        let number = usize::from(at).checked_sub(1)?;
        (at < BELOW).then(|| (number / self.plan.relays, number % self.plan.relays))
    }

    /// The core relay whose certificate shows `name`, as `Device::at`.
    fn at_of(&self, name: &str) -> Option<u8> {
        (0..self.plan.ways.len() * self.plan.relays)
            .find(|number| {
                let short = relay_name(number / self.plan.relays, number % self.plan.relays);
                name == server_name(ServerRole::CoreRelay, &short)
            })
            .map(|number| number as u8 + 1)
    }

    /// The core relay a device hangs on, its own or its local relay's, at
    /// `at` as it was at the fault: its region and number.
    fn core_relay_of(&self, device: &Device, was_at: u8, fault: u64) -> Option<(usize, usize)> {
        if !device.below {
            return self.relay_of(was_at);
        }
        let above = self.above[device.region].lock().ok()?;
        let held = above.iter().take_while(|(since, _)| *since <= fault).last();
        let name = server_name(ServerRole::CoreRelay, &held?.1);
        self.relay_of(self.at_of(&name)?)
    }

    /// Whether the fault takes that core relay.
    fn takes(&self, relay: Option<(usize, usize)>) -> bool {
        match self.plan.fault {
            Fault::Dark | Fault::Power => relay.is_some_and(|(region, _)| region == STRUCK),
            Fault::Island | Fault::Site | Fault::Near => false,
            Fault::Stop => relay == Some((STRUCK, 0)),
        }
    }
}

fn namespace_of(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

fn waiting() -> Parameters {
    Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    }
}

/// A session with the relay at `address`.
async fn open(
    endpoint: &Endpoint,
    mut config: ClientConfig,
    relay: &Relay,
    options: Vec<KeyValue>,
) -> Option<Session> {
    if let Some(core) = relay.core {
        shared_port::to_core(&mut config, core as usize);
    }
    let opening = async {
        let connecting = endpoint.connect_with(config, relay.address, &relay.name)?;
        Ok::<_, Failure>(Session::start(connecting.await?, Role::Client, options).await?)
    };
    match tokio::time::timeout(HANDSHAKE_LIMIT, opening).await {
        Ok(Ok(session)) => Some(session),
        Ok(Err(why)) => {
            say_once(&relay.name, &why.to_string());
            None
        }
        Err(_) => None,
    }
}

/// What the directors answer a device of `region`, its own region's asked
/// first.
async fn ask(
    world: &World,
    region: usize,
    from: &Endpoint,
    config: &ClientConfig,
) -> Option<Answered> {
    let regions = world.plan.ways.len();
    for at in (0..regions).map(|step| (region + step) % regions) {
        if let Some(answered) = ask_one(at, from, config).await {
            return Some(answered);
        }
    }
    None
}

async fn ask_one(director: usize, from: &Endpoint, config: &ClientConfig) -> Option<Answered> {
    let name = server_name(ServerRole::Director, &format!("d{}", director + 1));
    let at = director_at(director);
    let answered = director::ask::ask(from, config.clone(), at, &name, b"", ASK_LIMIT).await;
    answered.map_err(|why| say_once(&name, &why)).ok()
}

/// Says why something could not be had, the first few times: what a trial
/// that does not get going failed at.
fn say_once(what: &str, why: &str) {
    static SAID: AtomicU64 = AtomicU64::new(0);
    if SAID.fetch_add(1, Relaxed) < 10 {
        eprintln!("{what}: {why}");
    }
}

/// How to ask a director with a device's certificate.
fn asking(world: &World, leaf: &Leaf) -> Result<ClientConfig, Failure> {
    let credentials = Credentials::new(leaf.certificate.clone(), leaf.private_key())?;
    director::ask::client_config(world.roots.clone(), &credentials, false)
}

/// A device's life: it finds a relay, holds what it holds there, and finds
/// another when that one is gone.
async fn device(world: Arc<World>, index: usize) -> Result<(), Failure> {
    let plan = &world.plan;
    let own = &world.devices[index];
    let sockets = &world.sockets[own.region];
    let endpoint = &sockets[index % sockets.len()];
    let leaf = world
        .issuer
        .client(&own.name)
        .map_err(|error| error.to_string())?;
    let config = moqt_quic::device_client_config(
        world.roots.clone(),
        transport(64, 64, plan.idle, Some(plan.keepalive))?,
        Some((leaf.certificate.clone(), leaf.private_key())),
        moqt_quic::KeyExchange::HybridOrP256,
    )?;
    let question = asking(&world, &leaf)?;
    let mut count = 0;
    let mut window = WINDOW;
    let mut relays: Vec<Relay> = Vec::new();
    let mut held_until = Instant::now();
    if own.below {
        relays.push(Relay {
            address: local_relay_at(own.region),
            name: server_name(ServerRole::Relay, &format!("l{}", own.region + 1)),
            core: None,
            at: BELOW,
        });
    }
    let connect = async |relay: &Relay, count: &mut u64| {
        *count = moqt_location::next_connect_count(*count);
        let options = vec![KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, *count)];
        let opened = open(endpoint, config.clone(), relay, options).await;
        let there = opened.is_some() && relay.at != BELOW;
        world.opened.fetch_add(u64::from(there), Relaxed);
        opened
    };
    loop {
        if !own.below && (relays.is_empty() || Instant::now() >= held_until) {
            if let Some(answer) = ask(&world, own.region, endpoint, &question).await {
                held_until = Instant::now() + Duration::from_secs(answer.valid_for);
                relays = (answer.relays().iter())
                    .filter_map(|place| {
                        Some(Relay {
                            address: place.address?,
                            name: place.name.clone(),
                            core: place.core,
                            at: world.at_of(&place.name)?,
                        })
                    })
                    .collect();
            }
        }
        let mut up = None;
        for relay in &relays {
            if let Some(session) = connect(relay, &mut count).await {
                up = Some((session, relay.at));
                break;
            }
        }
        let began = Instant::now();
        let held = up.is_some();
        while let Some((session, at)) = up.take() {
            own.up.store(world.now(), Relaxed);
            own.at.store(at, Relaxed);
            hold(&world, index, &session, count);
            // It ends with the session, with a GOAWAY that led to another
            // relay, or, with `--silence`, with a call gone silent.
            tokio::select! {
                goaway = session.goaway_received() => {
                    let Ok(goaway) = goaway else { break };
                    let named = goaway_address(&goaway.uri).and_then(|address| {
                        let number = (0..plan.ways.len() * plan.relays).find(|number| {
                            relay_at(number / plan.relays, number % plan.relays) == address
                        })?;
                        let name = relay_name(number / plan.relays, number % plan.relays);
                        let name = server_name(ServerRole::CoreRelay, &name);
                        Some(Relay { address, name, core: None, at: number as u8 + 1 })
                    });
                    let Some(named) = named else { session.closed().await; break };
                    while session.connection().close_reason().is_none() {
                        if let Some(new) = connect(&named, &mut count).await {
                            let (world, old) = (world.clone(), session.clone());
                            tokio::spawn(leave(world, index, old, new.clone(), count));
                            up = Some((new, named.at));
                            break;
                        }
                        tokio::time::sleep(GOAWAY_RETRY).await;
                    }
                }
                _ = silent(&world, own) => session.close(0, "silent"),
            }
        }
        own.at.store(0, Relaxed);
        own.sessions_lost.fetch_add(u64::from(held), Relaxed);
        if began.elapsed() > WINDOW_RESET_AFTER {
            window = WINDOW;
        }
        tokio::time::sleep(spread(index, world.now(), window)).await;
        window = (window * 2).min(WINDOW_MAX);
    }
}

/// Closes a device's old session once its new one carries its call both
/// ways, or at once without a call.
async fn leave(world: Arc<World>, index: usize, old: Session, new: Session, count: u64) {
    let device = &world.devices[index];
    if let Some(leg) = device.leg {
        let id = new.connection().stable_id();
        let carried = || {
            let via = world.legs[leg].up.via.lock();
            let up = via.is_ok_and(|via| {
                via.as_ref()
                    .is_some_and(|(session, _)| session.connection().stable_id() == id)
            });
            up && device.heard_on.load(Relaxed) >= count
        };
        let begun = Instant::now();
        while !carried() && begun.elapsed() < MOVED_WITHIN {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    tokio::time::sleep(OLD_KEPT).await;
    old.close(0, "moved");
}

/// Returns once the device's call has been heard on this session and then
/// not for `--silence`.
async fn silent(world: &World, device: &Device) {
    let (Some(leg), false) = (device.leg, world.plan.silence.is_zero()) else {
        return std::future::pending().await;
    };
    let last = &world.legs[leg].down.last;
    let limit = world.plan.silence.as_millis() as u64;
    let since = world.now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let last = last.load(Relaxed);
        if last > since && world.now() - last > limit && world.talk.load(Relaxed) {
            return;
        }
    }
}

/// What a device holds on each session until that ends: a subscription
/// waiting for each region's ring, and its call's two tracks.
fn hold(world: &Arc<World>, index: usize, session: &Session, count: u64) {
    let device = &world.devices[index];
    let namespace = namespace_of(&device.name);
    // Only those that are rung wait for every region's ring.
    let rings = if device.rung.is_some() {
        world.plan.ways.len()
    } else {
        1
    };
    for server in 0..rings {
        let (session, namespace) = (session.clone(), namespace.clone());
        let name = format!("ring{server}").into_bytes();
        tokio::spawn(async move { listen(&session, namespace, name, None).await });
    }
    if let Some(leg) = device.leg {
        let (listening, named) = (session.clone(), namespace.clone());
        tokio::spawn(async move { listen(&listening, named, b"voice".to_vec(), None).await });
        let (world, session) = (world.clone(), session.clone());
        tokio::spawn(async move {
            let voice = &world.legs[leg].up;
            offer(&session, namespace, b"out".to_vec(), voice).await
        });
    }
    if device.pools {
        tokio::spawn(pool(world.clone(), index, session.clone()));
    }
    let (world, session) = (world.clone(), session.clone());
    tokio::spawn(async move {
        while let Ok(datagram) = session.read_datagram().await {
            match read(&datagram) {
                Some((VOICE, leg, group, sent)) => {
                    let Some(leg) = world.legs.get(leg) else {
                        continue;
                    };
                    world.devices[index].heard_on.fetch_max(count, Relaxed);
                    hear(&world, &leg.down, group, sent);
                }
                Some((RING, ring, group, _)) => {
                    let Some(ring) = world.rings.get(ring) else {
                        continue;
                    };
                    // When first, so that who sees it heard sees when, too.
                    if ring.heard.load(Relaxed) < group {
                        ring.at.store(world.now(), Relaxed);
                        ring.heard.fetch_max(group, Release);
                    }
                }
                _ => {}
            }
        }
    });
}

/// Puts one call after another into the pool, for as long as the device's
/// session lasts and is to stay.
async fn pool(world: Arc<World>, index: usize, session: Session) {
    let namespace = Namespace::new(["pool".to_string(), format!("d{index}")]);
    let there = || session.connection().close_reason().is_none() && session.goaway().is_none();
    while there() && !world.stop.load(Relaxed) {
        tokio::time::sleep(spread(index, world.now(), RING_EVERY * 2)).await;
        let Some(number) = world.pooled.lock().ok().map(|mut pooled| {
            pooled.push(Pooled {
                device: index,
                began: world.now(),
                seen: vec![None; world.plan.ways.len()],
                whole: false,
            });
            pooled.len() - 1
        }) else {
            return;
        };
        while there() {
            let alias = NEXT_ALIAS.fetch_add(1, Relaxed);
            let name = number.to_string().into_bytes();
            let offered = session.publish(
                namespace.clone(),
                name,
                alias,
                Parameters::default(),
                vec![],
            );
            let Ok(publication) = offered.await else {
                tokio::time::sleep(POOL_AGAIN).await;
                continue;
            };
            tokio::time::sleep(POOL_HELD).await;
            let done = publication.done(publish_done::TRACK_ENDED, 0, "").await;
            if let (Ok(()), Ok(mut pooled)) = (done, world.pooled.lock()) {
                pooled[number].whole = there();
            }
            break;
        }
    }
}

/// A server's watch of the pool on one of its sessions in `region`: when it
/// sees each call.
async fn watch_pool(world: Arc<World>, region: usize, session: Session) {
    let asked = session.subscribe_tracks(Namespace::new(["pool"]), Parameters::default());
    let Ok(_watch) = asked.await else {
        return;
    };
    while let Ok(incoming) = session.accept_request().await {
        let world = world.clone();
        tokio::spawn(async move {
            let Ok(Some(request)) = incoming.request().await else {
                return;
            };
            let Message::Publish { name, .. } = &request.message else {
                return;
            };
            let number = std::str::from_utf8(name).ok();
            let number = number.and_then(|number| number.parse::<usize>().ok());
            if let (Some(number), Ok(mut pooled)) = (number, world.pooled.lock()) {
                if let Some(call) = pooled.get_mut(number) {
                    let took = world.now() - call.began;
                    call.seen[region].get_or_insert(took);
                }
            }
            if let Ok(mut subscription) = request.accept_publish().await {
                let _ = subscription.done().await;
            }
        });
    }
}

/// Waits for a track on `session`, again each time it ends. With `call`,
/// the track is that call's voice to its server, held with the calls
/// ([`held`]).
async fn listen(
    session: &Session,
    namespace: Namespace,
    name: Vec<u8>,
    call: Option<(&World, &Leg)>,
) {
    while session.connection().close_reason().is_none() {
        let asked = session.subscribe(namespace.clone(), name.clone(), waiting());
        match (asked.await, call) {
            (Ok(mut subscription), None) => {
                let _ = subscription.done().await;
            }
            (Ok(mut subscription), Some(call)) => {
                held(call, (&namespace, &name), &mut subscription).await;
            }
            (Err(_), _) => tokio::time::sleep(AGAIN).await,
        }
    }
}

/// Takes a server's subscription to a call's voice until it ends: paused
/// while the calls are held, then resumed. A warm call subscribes once more
/// before, from the second session at the same core relay, not paused, and
/// lets that go once the resume is answered.
async fn held(
    (world, leg): (&World, &Leg),
    (namespace, name): (&Namespace, &[u8]),
    subscription: &mut Subscription,
) {
    let mut holding = world.holding.subscribe();
    let mut twin = None;
    loop {
        let hold = *holding.borrow_and_update();
        if hold != subscription.paused() && !subscription.updating() {
            let second = world.twins[leg.server][leg.seat].borrow().clone();
            if let (true, true, None, Some(second)) = (hold, leg.warm, &twin, second) {
                let asked = second.subscribe(namespace.clone(), name.to_vec(), waiting());
                twin = asked.await.ok();
            }
            let paused = Parameters {
                paused: Some(hold),
                ..Parameters::default()
            };
            if subscription.update(paused).is_err() {
                return;
            }
            if !hold {
                leg.hold.resumed.store(world.now(), Relaxed);
            }
        }
        tokio::select! {
            event = subscription.next() => match event {
                Ok(Event::Updated) if !subscription.paused() => {
                    leg.hold.answered.store(world.now(), Relaxed);
                    twin = None;
                }
                Ok(Event::Done(_)) | Err(_) => return,
                Ok(_) => {}
            },
            _ = holding.changed() => {}
        }
    }
}

/// Offers a voice on `session` until it is taken, again each time it ends;
/// not again on one that was told to go elsewhere, as the next one has it.
/// Paused and resumed as its subscriber asks.
async fn offer(session: &Session, namespace: Namespace, name: Vec<u8>, voice: &Voice) {
    let via = &voice.via;
    while session.connection().close_reason().is_none() && session.goaway().is_none() {
        let alias = NEXT_ALIAS.fetch_add(1, Relaxed);
        let parameters = Parameters::default();
        let offered = session.publish(namespace.clone(), name.clone(), alias, parameters, vec![]);
        if let Ok(mut publication) = offered.await {
            voice.paused.store(false, Relaxed);
            if let Ok(mut via) = via.lock() {
                *via = Some((session.clone(), alias));
            }
            publication
                .serve(|update| {
                    if let Some(paused) = update.paused {
                        voice.paused.store(paused, Relaxed);
                    }
                    Ok(())
                })
                .await;
            if let Ok(mut via) = via.lock() {
                if via.as_ref().is_some_and(|(_, held)| *held == alias) {
                    *via = None;
                }
            }
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// Sends object `group` of leg or ring `index` on `alias`.
fn send(session: &Session, alias: u64, kind: u8, index: usize, group: u64, now: u64) {
    let mut payload = [0x55u8; VOICE_PAYLOAD];
    payload[0] = kind;
    payload[1..5].copy_from_slice(&(index as u32).to_be_bytes());
    payload[5..13].copy_from_slice(&now.to_be_bytes());
    let _ = session.send_object(&ObjectDatagram {
        track_alias: alias,
        group,
        object: 0,
        priority: None,
        properties: None,
        end_of_group: false,
        content: ObjectContent::Payload(&payload),
    });
}

/// Its kind, index, group and when it was sent.
fn read(datagram: &[u8]) -> Option<(u8, usize, u64, u64)> {
    let object = ObjectDatagram::decode(datagram).ok()?;
    let ObjectContent::Payload(payload) = object.content else {
        return None;
    };
    let index = u32::from_be_bytes(payload.get(1..5)?.try_into().ok()?);
    let sent = u64::from_be_bytes(payload.get(5..13)?.try_into().ok()?);
    Some((payload[0], index as usize, object.group, sent))
}

fn hear(world: &World, voice: &Voice, group: u64, sent: u64) {
    let now = world.now();
    let took = now.saturating_sub(sent);
    voice.last.store(now, Relaxed);
    mark(voice, group, took);
    if !world.struck.load(Relaxed) {
        if let Ok(mut all) = voice.took.lock() {
            all.push(took);
        }
    }
}

/// Counts a frame that was `took` ms on its way. One over [`IN_TIME`] is
/// late, not heard: a relay whose way on is broken keeps voice, and sends it
/// once the way is back.
fn mark(voice: &Voice, group: u64, took: u64) {
    if u128::from(took) > IN_TIME.as_millis() {
        voice.late.fetch_add(1, Relaxed);
        voice.latest.fetch_max(took, Relaxed);
    } else if voice.heard.lock().is_ok_and(|mut heard| heard.set(group)) {
        voice.twice.fetch_add(1, Relaxed);
    }
}

/// Sends every call's voice both ways, a frame each 20 ms with the same
/// number on all, from when the talk starts until it stops. A frame no
/// session carries is lost; none is sent while paused.
async fn speak(world: Arc<World>) {
    let mut tick = tokio::time::interval(PACKET_INTERVAL);
    let mut group = 0;
    while !world.stop.load(Relaxed) {
        tick.tick().await;
        let now = world.now();
        let held = *world.holding.borrow();
        for (index, leg) in world.legs.iter().enumerate() {
            for (voice, up) in [(&leg.up, true), (&leg.down, false)] {
                let via = voice.via.lock().ok().and_then(|via| via.clone());
                if let (Some((session, alias)), false) = (via, voice.paused.load(Relaxed)) {
                    send(&session, alias, VOICE, index, group, now);
                    leg.hold.sent.fetch_add(u64::from(up && held), Relaxed);
                }
            }
        }
        group += 1;
        world.frames.store(group, Relaxed);
    }
}

/// A server's session at core relay `seat` of its region, at the next one
/// when that is gone. A `twin` only subscribes, and hears nothing.
async fn serve(world: Arc<World>, region: usize, seat: usize, twin: bool) -> Result<(), Failure> {
    let name = format!("{}{}{}", if twin { "w" } else { "s" }, region + 1, seat + 1);
    let host = server_name(ServerRole::CallServer, &name);
    let leaf = world
        .issuer
        .server_role(ServerRole::CallServer, &name, &host)
        .map_err(|error| error.to_string())?;
    // A server's line is its own: it keeps alive every second.
    let config = moqt_quic::server_client_config(
        world.roots.clone(),
        transport(
            65_536,
            65_536,
            Duration::from_secs(5),
            Some(Duration::from_secs(1)),
        )?,
        leaf.certificate.clone(),
        leaf.private_key(),
    )?;
    let endpoint = &world.server_sockets[region];
    let held = match twin {
        false => &world.seats[region][seat],
        true => &world.twins[region][seat],
    };
    for turn in seat.. {
        let relay = turn % world.plan.relays;
        let relay = Relay {
            address: relay_at(region, relay),
            name: server_name(ServerRole::CoreRelay, &relay_name(region, relay)),
            core: None,
            at: 0,
        };
        let Some(session) = open(endpoint, config.clone(), &relay, vec![]).await else {
            tokio::time::sleep(AGAIN).await;
            continue;
        };
        world.opened.fetch_add(u64::from(!twin), Relaxed);
        held.send_replace(Some(session.clone()));
        if world.plan.pools > 0 && !twin {
            tokio::spawn(watch_pool(world.clone(), region, session.clone()));
        }
        while let Ok(datagram) = session.read_datagram().await {
            if let (Some((VOICE, leg, group, sent)), false) = (read(&datagram), twin) {
                if let Some(leg) = world.legs.get(leg) {
                    hear(&world, &leg.up, group, sent);
                    leg.hold.heard(world.now());
                }
            }
        }
        held.send_replace(None);
    }
    Ok(())
}

/// The server's side of a call, on whatever session its seat has: it waits
/// for the device's voice and offers its own, both by the device's name.
async fn call(world: Arc<World>, index: usize) {
    let leg = &world.legs[index];
    let namespace = namespace_of(&world.devices[leg.device].name);
    let mut seat = world.seats[leg.server][leg.seat].subscribe();
    loop {
        let session = seat.borrow_and_update().clone();
        if let Some(session) = session {
            tokio::select! {
                _ = listen(&session, namespace.clone(), b"out".to_vec(), Some((&world, leg))) => {}
                _ = offer(&session, namespace.clone(), b"voice".to_vec(), &leg.down) => {}
                _ = session.closed() => {}
            }
        }
        if seat.changed().await.is_err() {
            return;
        }
    }
}

/// Rings a device from `server` again and again, each time with a track of
/// its own, and writes down how long until the device heard it.
async fn ring(world: Arc<World>, index: usize, device: usize, server: usize) {
    let ring = &world.rings[index];
    let namespace = namespace_of(&world.devices[device].name);
    let name = format!("ring{server}").into_bytes();
    let seat = world.seats[server][device % world.plan.relays].subscribe();
    tokio::time::sleep(spread(index, 1, RING_EVERY)).await;
    for number in 1.. {
        let began = world.now();
        let session = seat.borrow().clone();
        let ringing = async {
            let session = session.ok_or("the server has no session")?;
            let alias = NEXT_ALIAS.fetch_add(1, Relaxed);
            let parameters = Parameters::default();
            let offered =
                session.publish(namespace.clone(), name.clone(), alias, parameters, vec![]);
            let publication = offered.await.map_err(|error| error.to_string())?;
            // A datagram may be lost: it is sent again until one is heard.
            while ring.heard.load(Acquire) < number {
                send(&session, alias, RING, index, number, began);
                for _ in 0..100 {
                    if ring.heard.load(Acquire) >= number {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            let _ = publication.done(publish_done::TRACK_ENDED, 0, "").await;
            Ok::<_, String>(ring.at.load(Relaxed) - began)
        };
        let took = tokio::time::timeout(RING_LIMIT, ringing)
            .await
            .unwrap_or_else(|_| Err("not heard in time".to_string()));
        if world.stop.load(Relaxed) {
            return;
        }
        if let (Err(why), true, Ok(mut refused)) =
            (&took, world.struck.load(Relaxed), ring.refused.lock())
        {
            let held = refused.entry(why.clone()).or_insert((0, began, 0));
            (held.0, held.2) = (held.0 + 1, began);
        }
        let took = took.ok();
        if let Ok(mut tries) = ring.tries.lock() {
            tries.push((began, took));
        }
        let wait = match took {
            Some(_) => RING_EVERY,
            None => Duration::from_millis(100),
        };
        tokio::time::sleep(wait).await;
    }
}

/// Asks director `director` every second, as a device of the struck region,
/// and gives when it last named a relay that is gone and when it first did
/// not.
async fn watch_director(
    world: Arc<World>,
    director: usize,
    gone: Vec<String>,
) -> Result<(u64, u64), Failure> {
    let name = format!("xx/r{}/asker{director}", STRUCK + 1);
    let leaf = (world.issuer.client(&name)).map_err(|error| error.to_string())?;
    let config = asking(&world, &leaf)?;
    let (mut last_named, mut first_not) = (0, 0);
    while !world.stop.load(Relaxed) {
        let began = world.now();
        if let Some(answer) = ask_one(director, &world.sockets[STRUCK][0], &config).await {
            let named = answer.relays().iter().any(|at| gone.contains(&at.name));
            if named {
                last_named = began;
            } else if first_not == 0 {
                first_not = began;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok((last_named, first_not))
}

/// How a server in `region` asks the location servers `at`.
fn lookups(world: &World, at: Vec<SocketAddr>, region: usize) -> Result<LookupClient, Failure> {
    let host = server_name(ServerRole::CallServer, "asker");
    let leaf = world
        .issuer
        .server_role(ServerRole::CallServer, "asker", &host)
        .map_err(|error| error.to_string())?;
    let config = lookup::identified_client_config(
        world.roots.clone(),
        leaf.certificate.clone(),
        leaf.private_key(),
    )?;
    let endpoint = world.server_sockets[region].clone();
    Ok(LookupClient::new(endpoint, config, at, &location_host()))
}

/// Writes down which core relay a region's local relay hangs on, asking for
/// one of its devices four times a second.
async fn watch_above(world: Arc<World>, region: usize) -> Result<(), Failure> {
    let mut devices = world.devices.iter();
    let Some(device) = devices.find(|device| device.below && device.region == region) else {
        return Ok(());
    };
    let from = (STRUCK + 1) % world.plan.ways.len();
    let asked = lookups(&world, vec![lookup_at(from, 0), lookup_at(from, 1)], from)?;
    while !world.stop.load(Relaxed) {
        let answer = asked.lookup(device.name.as_bytes(), Duration::ZERO).await;
        let relay = match answer {
            Ok(Answer::Found { relay, .. }) => relay,
            Ok(_) => "nowhere".to_string(),
            Err(_) => "unanswered".to_string(),
        };
        if let Ok(mut above) = world.above[region].lock() {
            if above.last().is_none_or(|(_, held)| *held != relay) {
                above.push((world.now(), relay));
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
}

/// The frames `from..to` not heard: how many, the most in a row, and the
/// last of them.
fn gaps(heard: &Bits, from: u64, to: u64) -> (u64, u64, Option<u64>) {
    let (mut lost, mut run, mut most, mut last) = (0, 0, 0, None);
    for group in from..to {
        if heard.has(group) {
            run = 0;
            continue;
        }
        lost += 1;
        run += 1;
        most = most.max(run);
        last = Some(group);
    }
    (lost, most, last)
}

/// The median, the 99th percentile and the most, or dashes for none.
fn spread_of(mut values: Vec<u64>) -> String {
    values.sort_unstable();
    let at = |share: f64| {
        let rank = (values.len() as f64 * share).ceil() as usize;
        values.get(rank.max(1) - 1).copied()
    };
    match (at(0.5), at(0.99), values.last()) {
        (Some(middle), Some(high), Some(most)) => {
            format!("p50={middle} p99={high} max={most}")
        }
        _ => "p50=- p99=- max=-".to_string(),
    }
}

/// Waits until `done`, at most `limit`.
async fn until(what: &str, limit: Duration, done: impl Fn() -> bool) -> Result<(), Failure> {
    let begun = Instant::now();
    while !done() {
        if begun.elapsed() > limit {
            return Err(format!("not within {} s: {what}", limit.as_secs()).into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    eprintln!(
        "progress: {what} after {:.1} s",
        begun.elapsed().as_secs_f64()
    );
    Ok(())
}

fn options(arguments: &[String]) -> Result<Plan, Failure> {
    let mut plan = Plan {
        fault: Fault::Dark,
        ways: ways("90,160,220")?,
        access: Duration::from_millis(10),
        relays: 2,
        cores: 1,
        devices: 1000,
        below: 100,
        calls: 5,
        sample: 30,
        keepalive: Duration::from_secs(25),
        idle: Duration::from_secs(75),
        silence: Duration::ZERO,
        valid_for: 3600,
        rate: 200,
        settle: Duration::from_secs(35),
        steady: Duration::from_secs(10),
        down: Duration::from_secs(120),
        times: 1,
        up: Duration::from_secs(10),
        loss: [100.0, 0.0],
        after: Duration::from_secs(40),
        hold: Duration::ZERO,
        pools: 0,
        files: std::env::temp_dir().join("regions"),
    };
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        let seconds =
            || -> Result<Duration, Failure> { Ok(Duration::try_from_secs_f64(value.parse()?)?) };
        match pair[0].as_str() {
            "--fault" => {
                plan.fault = match value.as_str() {
                    "dark" => Fault::Dark,
                    "power" => Fault::Power,
                    "island" => Fault::Island,
                    "stop" => Fault::Stop,
                    "site" => Fault::Site,
                    "near" => Fault::Near,
                    other => return Err(format!("unknown fault {other}").into()),
                }
            }
            "--ways" => plan.ways = ways(value)?,
            "--access" => plan.access = Duration::from_secs_f64(value.parse::<f64>()? / 2000.0),
            "--relays" => plan.relays = value.parse::<usize>()?.clamp(1, 8),
            "--cores" => plan.cores = value.parse::<usize>()?.clamp(1, 255),
            "--devices" => plan.devices = value.parse()?,
            "--below" => plan.below = value.parse()?,
            "--calls" => plan.calls = value.parse()?,
            "--sample" => plan.sample = value.parse()?,
            "--keepalive" => plan.keepalive = seconds()?,
            "--idle" => plan.idle = seconds()?,
            "--silence" => plan.silence = seconds()?,
            "--valid-for" => plan.valid_for = value.parse()?,
            "--rate" => plan.rate = value.parse::<u64>()?.max(1),
            "--settle" => plan.settle = seconds()?,
            "--steady" => plan.steady = seconds()?,
            "--down" => plan.down = seconds()?,
            "--times" => plan.times = value.parse::<u32>()?.max(1),
            "--up" => plan.up = seconds()?,
            "--loss" => {
                let (cut, between) = value.split_once(',').unwrap_or((value, "0"));
                plan.loss = [cut.parse()?, between.parse()?];
            }
            "--after" => plan.after = seconds()?,
            "--hold" => plan.hold = seconds()?,
            "--pools" => plan.pools = value.parse()?,
            "--files" => plan.files = value.into(),
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    if plan.times > 1 && matches!(plan.fault, Fault::Power | Fault::Stop) {
        return Err("--times is for a line that is cut: dark, island, site or near".into());
    }
    Ok(plan)
}

/// The trial as `--part regions`, with the options after it.
pub fn run(arguments: &[String]) -> Result<(), Failure> {
    let plan = options(arguments)?;
    let _ = std::fs::remove_dir_all(&plan.files);
    std::fs::create_dir_all(&plan.files)?;
    let issuer = Issuer::new("regions-issuer").map_err(|error| error.to_string())?;
    networks(&plan)?;
    let mut programs = programs(&plan, &issuer)?;
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    let runtime = runtime.worker_threads(6).enable_all().build()?;
    let outcome = runtime.block_on(trial(plan, issuer, &mut programs));
    runtime.shutdown_timeout(Duration::from_secs(1));
    outcome
}

/// The devices and calls of `plan`, not yet connected.
fn world(plan: Plan, issuer: Issuer) -> Result<World, Failure> {
    let regions = plan.ways.len();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.certificate().to_vec()))?;
    let mut devices = Vec::new();
    let mut legs = Vec::new();
    let mut rung = 0;
    for region in 0..regions {
        let device = |below: bool, name: String| Device {
            region,
            below,
            name,
            leg: None,
            rung: None,
            pools: false,
            at: AtomicU8::new(0),
            up: AtomicU64::new(0),
            sessions_lost: AtomicU64::new(0),
            heard_on: AtomicU64::new(0),
        };
        for number in 0..plan.devices + plan.below {
            let below = number >= plan.devices;
            let name = match below {
                false => format!("xx/r{}/d{number}", region + 1),
                true => format!("xx/site{}/d{number}", region + 1),
            };
            let place = if below { number - plan.devices } else { number };
            let mut new = device(below, name);
            if place < plan.sample {
                new.rung = Some(rung);
                rung += 1;
            }
            new.pools = place < plan.pools;
            devices.push(new);
        }
        // Every region calls `--calls` of these devices, of which each fifth
        // is at the local relay.
        for call in 0..plan.calls * regions {
            let below = call % 5 == 4 && plan.below > 0;
            let mut new = device(below, String::new());
            new.name = match below {
                false => format!("xx/r{}/call{call}", region + 1),
                true => format!("xx/site{}/call{call}", region + 1),
            };
            new.leg = Some(legs.len());
            legs.push(Leg {
                device: devices.len(),
                server: call % regions,
                seat: call / regions % plan.relays,
                up: Voice::default(),
                down: Voice::default(),
                warm: (call / regions).is_multiple_of(2),
                hold: Hold::default(),
            });
            devices.push(new);
        }
    }
    let in_network = |region, devices| endpoint_in(Place { region, devices });
    Ok(World {
        start: Instant::now(),
        roots,
        issuer,
        devices,
        legs,
        rings: (0..rung * regions).map(|_| Ring::default()).collect(),
        pooled: Mutex::default(),
        sockets: (0..regions)
            .map(|region| (0..8).map(|_| in_network(region, true)).collect())
            .collect::<Result<_, _>>()?,
        seats: (0..regions)
            .map(|_| (0..plan.relays).map(|_| watch::channel(None).0).collect())
            .collect(),
        twins: (0..regions)
            .map(|_| (0..plan.relays).map(|_| watch::channel(None).0).collect())
            .collect(),
        server_sockets: (0..regions)
            .map(|region| in_network(region, false))
            .collect::<Result<_, _>>()?,
        above: (0..regions).map(|_| Mutex::default()).collect(),
        talk: AtomicBool::new(false),
        holding: watch::channel(false).0,
        stop: AtomicBool::new(false),
        frames: AtomicU64::new(0),
        struck: AtomicBool::new(false),
        opened: AtomicU64::new(0),
        plan,
    })
}

async fn trial(plan: Plan, issuer: Issuer, programs: &mut [Program]) -> Result<(), Failure> {
    let world = Arc::new(world(plan, issuer)?);
    let plan = &world.plan;
    let regions = plan.ways.len();
    // The local relays ask the directors at their start: they come once
    // those know every core relay.
    let (first, local) = programs.split_at_mut(programs.len() - regions);
    for program in first {
        program.start(&plan.files)?;
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    for program in local {
        program.start(&plan.files)?;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (region, seats) in world.seats.iter().enumerate() {
        for seat in 0..seats.len() {
            tokio::spawn(serve(world.clone(), region, seat, false));
            if !plan.hold.is_zero() {
                tokio::spawn(serve(world.clone(), region, seat, true));
            }
        }
    }
    let starting = world.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1) / starting.plan.rate as u32);
        for index in 0..starting.devices.len() {
            tick.tick().await;
            // Every region's devices in turn.
            let each = starting.devices.len() / starting.plan.ways.len();
            let at = index % starting.plan.ways.len() * each + index / starting.plan.ways.len();
            tokio::spawn(device(starting.clone(), at));
        }
    });
    let devices = &world.devices;
    until(
        &format!("{} devices connected", devices.len()),
        Duration::from_secs(20 + devices.len() as u64 / plan.rate * 2),
        || devices.iter().all(|device| device.at.load(Relaxed) != 0),
    )
    .await?;
    for leg in 0..world.legs.len() {
        tokio::spawn(call(world.clone(), leg));
    }
    for region in 0..regions {
        tokio::spawn(watch_above(world.clone(), region));
    }
    let carried = |voice: &Voice| voice.via.lock().is_ok_and(|via| via.is_some());
    until("every call up", Duration::from_secs(60), || {
        let mut legs = world.legs.iter();
        legs.all(|leg| carried(&leg.up) && carried(&leg.down))
    })
    .await?;
    for (index, device) in devices.iter().enumerate() {
        let Some(rung) = device.rung else { continue };
        for server in 0..regions {
            tokio::spawn(ring(world.clone(), rung * regions + server, index, server));
        }
    }
    world.talk.store(true, Relaxed);
    tokio::spawn(speak(world.clone()));
    tokio::time::sleep(plan.settle).await;
    if !plan.hold.is_zero() {
        eprintln!(
            "progress: every call held for {} s",
            plan.hold.as_secs_f64()
        );
        world.holding.send_replace(true);
        tokio::time::sleep(plan.hold).await;
        world.holding.send_replace(false);
        let back = |leg: &Leg| leg.hold.back.load(Relaxed) != 0;
        // One that is not back is in the report.
        let _ = until("every call back from hold", Duration::from_secs(10), || {
            world.legs.iter().all(back)
        })
        .await;
    }
    let steady = world.frames.load(Relaxed);
    let steady_at = world.now();
    tokio::time::sleep(plan.steady).await;
    for program in programs.iter_mut() {
        program.sample();
        program.cpu_most = 0.0;
    }

    // The fault.
    let was_at: Vec<u8> = devices
        .iter()
        .map(|device| device.at.load(Relaxed))
        .collect();
    let gone: Vec<String> = match plan.fault {
        Fault::Stop => 0..1,
        _ => 0..plan.relays,
    }
    .map(|relay| server_name(ServerRole::CoreRelay, &relay_name(STRUCK, relay)))
    .collect();
    let line = plan.line();
    let counted = counted(&world, programs);
    world.struck.store(true, Relaxed);
    let fault = world.now();
    let struck_program =
        |program: &Program| program.place.region == STRUCK && !program.place.devices;
    match plan.fault {
        Fault::Dark | Fault::Island | Fault::Site | Fault::Near => lose(plan, line[0].1)?,
        Fault::Power => {
            let struck = programs
                .iter_mut()
                .filter(|program| struck_program(program));
            struck.for_each(Program::kill);
        }
        Fault::Stop => {
            let relay = relay_name(STRUCK, 0);
            let stopped = programs.iter().find(|program| program.name == relay);
            let child = stopped.and_then(|program| program.child.as_ref());
            command(&format!(
                "kill -TERM {}",
                child.ok_or("no relay to stop")?.id()
            ))?;
        }
    }
    eprintln!("progress: fault {:?} at {fault} ms", plan.fault);
    let directors: Vec<_> = (0..regions)
        .filter(|director| {
            *director != STRUCK || matches!(plan.fault, Fault::Stop | Fault::Site | Fault::Near)
        })
        .map(|director| {
            let watching = watch_director(world.clone(), director, gone.clone());
            (director, tokio::spawn(watching))
        })
        .collect();
    let mut timeline: Vec<(u64, Vec<u64>)> = Vec::new();
    let mut joined = 0;
    let begun = tokio::time::Instant::now();
    let last = line.last().map_or(plan.down, |(at, _)| *at);
    let mut changes = line.into_iter().skip(1).peekable();
    let mut second = Duration::from_secs(1);
    while second <= last + plan.after {
        if let Some((at, loss)) = changes.next_if(|(at, _)| *at <= second) {
            tokio::time::sleep_until(begun + at).await;
            match plan.fault {
                Fault::Dark | Fault::Island | Fault::Site | Fault::Near => lose(plan, loss)?,
                Fault::Power => {
                    for program in programs
                        .iter_mut()
                        .filter(|program| struck_program(program))
                    {
                        program.start(&plan.files)?;
                    }
                }
                Fault::Stop => {}
            }
            joined = world.now();
            match plan.fault {
                Fault::Power => eprintln!("progress: started again at {joined} ms"),
                Fault::Stop => {}
                _ => eprintln!("progress: the line loses {loss} % from {joined} ms on"),
            }
            continue;
        }
        tokio::time::sleep_until(begun + second).await;
        second += Duration::from_secs(1);
        programs.iter_mut().for_each(Program::sample);
        let mut at = vec![0; regions * plan.relays + 1];
        for device in devices.iter().filter(|device| !device.below) {
            at[usize::from(device.at.load(Relaxed))] += 1;
        }
        timeline.push((world.now() - fault, at));
    }
    world.stop.store(true, Relaxed);
    let sent = world.frames.load(Relaxed);
    // What is still on its way arrives.
    tokio::time::sleep(Duration::from_secs(1)).await;

    report(&world, &was_at, (steady, steady_at, sent), fault, joined);
    let after = |at: u64| match at {
        0 => "-".to_string(),
        at => (at - fault).to_string(),
    };
    for (director, watched) in directors {
        let (last_named, first_not) = watched.await??;
        println!(
            "DIRECTOR region={} last_named_a_lost_relay_ms={} first_without_ms={}",
            director + 1,
            after(last_named),
            after(first_not),
        );
    }
    links(&world, programs, &counted);
    for program in programs.iter() {
        println!(
            "CPU {} most_in_a_second={:.2}",
            program.name, program.cpu_most
        );
    }
    for (at, counts) in timeline {
        let counts: Vec<String> = counts.iter().map(u64::to_string).collect();
        println!("T {:.0} {}", at as f64 / 1000.0, counts.join(" "));
    }
    known(&world).await
}

/// What a relay counts, by the names in its `--stats`: handshakes done, hops
/// from one link up to another, and tracks looked for anew.
const COUNTERS: [&str; 4] = ["handshakes_hybrid", "handshakes_p256", "hops", "rerouted"];

/// The counters in the last whole line of a relay's `--stats`, 0 before the
/// first one. A name that is not there is a fault of this tool, not a 0.
fn counters(said: &str) -> [u64; 4] {
    let whole = said.rsplit_once('\n').map_or("", |(whole, _)| whole);
    let Some(last) = whole.lines().rev().find(|line| line.contains("Stats {")) else {
        return [0; 4];
    };
    COUNTERS.map(|name| {
        let value = last.split(&format!(" {name}: ")).nth(1);
        let digits = value.and_then(|value| value.split([',', ' ']).next());
        let count = digits.and_then(|digits| digits.parse().ok());
        count.unwrap_or_else(|| panic!("no {name} in {last}"))
    })
}

/// What each relay has counted so far, 0 for the programs that are none, and
/// the sessions that the devices and the servers opened at core relays.
fn counted(world: &World, programs: &[Program]) -> (Vec<[u64; 4]>, u64) {
    let said = |program: &Program| {
        if program.program != "moqt-relay" {
            return [0; 4];
        }
        let file = world.plan.files.join(format!("{}.out", program.name));
        counters(&std::fs::read_to_string(file).unwrap_or_default())
    };
    (
        programs.iter().map(said).collect(),
        world.opened.load(Relaxed),
    )
}

/// How often core relays were connected to since the fault by relays, all
/// but what the devices and the servers opened; and what each counted.
fn links(world: &World, programs: &[Program], before: &(Vec<[u64; 4]>, u64)) {
    let (now, opened) = counted(world, programs);
    let mut handshakes = 0;
    for ((program, now), before) in programs.iter().zip(&now).zip(&before.0) {
        if program.program != "moqt-relay" {
            continue;
        }
        // One started again counts from 0.
        let since = |at: usize| now[at].checked_sub(before[at]).unwrap_or(now[at]);
        if !program.place.devices {
            handshakes += since(0) + since(1);
        }
        println!(
            "LINKS {} handshakes={} hops={} tracks_looked_for_anew={}",
            program.name,
            since(0) + since(1),
            since(2),
            since(3)
        );
    }
    println!(
        "LINKS opened_by_relays_at_core_relays={}",
        handshakes.saturating_sub(opened - before.1)
    );
}

/// What the devices, the rings and the calls went through.
fn report(
    world: &World,
    was_at: &[u8],
    (steady, steady_at, sent): (u64, u64, u64),
    fault: u64,
    joined: u64,
) {
    let plan = &world.plan;
    let regions = plan.ways.len();
    let devices = &world.devices;
    println!(
        "TRIAL fault={:?} regions={regions} devices={} keepalive_s={} idle_s={} silence_s={} \
         times={} down_s={} up_s={} loss={},{} over_after_s={}",
        plan.fault,
        devices.len(),
        plan.keepalive.as_secs(),
        plan.idle.as_secs(),
        plan.silence.as_secs_f64(),
        plan.times,
        plan.down.as_secs_f64(),
        plan.up.as_secs_f64(),
        plan.loss[0],
        plan.loss[1],
        (joined.saturating_sub(fault)) as f64 / 1000.0,
    );
    // The proof that the distances are there: voice one way, by the
    // device's and the server's region.
    let mut took: BTreeMap<(usize, usize), Vec<u64>> = BTreeMap::new();
    for leg in &world.legs {
        let regions = (devices[leg.device].region + 1, leg.server + 1);
        for voice in [&leg.up, &leg.down] {
            if let Ok(each) = voice.took.lock() {
                took.entry(regions).or_default().extend(each.iter());
            }
        }
    }
    for ((device, server), took) in took {
        println!(
            "VOICE-MS device=r{device} server=r{server} {}",
            spread_of(took)
        );
    }

    // The hold: how long the voice took to come back, by kind and regions.
    let mut held: BTreeMap<(bool, usize, usize), [Vec<u64>; 3]> = BTreeMap::new();
    for leg in world.legs.iter().filter(|_| !plan.hold.is_zero()) {
        let regions = (devices[leg.device].region + 1, leg.server + 1);
        let [back, answered, sent] = held.entry((leg.warm, regions.0, regions.1)).or_default();
        let hold = &leg.hold;
        let resumed = hold.resumed.load(Relaxed);
        let after =
            |at: &AtomicU64| Some(at.load(Relaxed)).filter(|at| *at >= resumed && resumed != 0);
        // Not back: as long as the trial ran after the resume.
        back.push(after(&hold.back).map_or(u64::MAX, |at| at - resumed));
        answered.extend(after(&hold.answered).map(|at| at - resumed));
        sent.push(hold.sent.load(Relaxed));
    }
    for ((warm, device, server), [back, answered, sent]) in held {
        println!(
            "HOLD {} device=r{device} server=r{server} legs={} frames_held={} back_ms {} | answer_ms {} | sent_held {}",
            if warm { "warm" } else { "cold" },
            back.len(),
            plan.hold.as_millis() / PACKET_INTERVAL.as_millis(),
            spread_of(back),
            spread_of(answered),
            spread_of(sent),
        );
    }

    // The direct devices that lost their relay, and where they went.
    for (region, below) in (0..regions).flat_map(|region| [(region, false), (region, true)]) {
        let all = || {
            let each = devices.iter().zip(was_at);
            each.filter(move |(device, _)| device.region == region && device.below == below)
        };
        let struck: Vec<&Device> = all()
            .filter(|(device, was)| world.takes(world.core_relay_of(device, **was, fault)))
            .map(|(device, _)| device)
            .collect();
        let back: Vec<u64> = struck
            .iter()
            .filter(|device| device.at.load(Relaxed) != 0)
            .map(|device| device.up.load(Relaxed))
            .filter(|up| *up > fault)
            .map(|up| up - fault)
            .collect();
        println!(
            "DEVICES region=r{} below={} all={} lost_relay={} sessions_lost={} last_up_ms {}",
            region + 1,
            u8::from(below),
            all().count(),
            struck.len(),
            all()
                .map(|(device, _)| device.sessions_lost.load(Relaxed))
                .sum::<u64>(),
            spread_of(back),
        );
        if below {
            let above = world.above[region].lock();
            let above: Vec<String> = above
                .iter()
                .flat_map(|above| above.iter())
                .map(|(since, relay)| format!("{relay}@{}", *since as i64 - fault as i64))
                .collect();
            println!("ABOVE l{} {}", region + 1, above.join(" "));
        }
        let mut now: BTreeMap<u8, u64> = BTreeMap::new();
        for (device, _) in all().filter(|_| !below) {
            *now.entry(device.at.load(Relaxed)).or_default() += 1;
        }
        let now: Vec<String> = now
            .iter()
            .map(|(at, count)| match world.relay_of(*at) {
                Some((region, relay)) => format!("{}={count}", relay_name(region, relay)),
                None => format!("nowhere={count}"),
            })
            .collect();
        if !below {
            println!("WHERE region=r{} {}", region + 1, now.join(" "));
        }
    }

    // The rings, by who rings whom: before the fault, how long until each
    // device was first heard again, and what failed after that.
    for (region, below) in (0..regions).flat_map(|region| [(region, false), (region, true)]) {
        for server in 0..regions {
            let (mut before, mut again, mut after) = (Vec::new(), Vec::new(), Vec::new());
            let (mut failed_before, mut failed_after, mut never, mut rung) = (0, 0, 0, 0);
            let mut refused: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
            for rings in devices
                .iter()
                .filter(|device| device.region == region && device.below == below)
                .filter_map(|device| Some(device.rung? * regions))
            {
                let Ok(tries) = world.rings[rings + server].tries.lock() else {
                    continue;
                };
                rung += 1;
                if let Ok(each) = world.rings[rings + server].refused.lock() {
                    for (why, (count, first, last)) in each.iter() {
                        let all = refused.entry(why.clone()).or_insert((0, *first, 0));
                        *all = (all.0 + count, all.1.min(*first), all.2.max(*last));
                    }
                }
                for (began, took) in tries.iter().filter(|(began, _)| *began >= steady_at) {
                    match took {
                        Some(took) if began + took < fault => before.push(*took),
                        None if began + 3000 < fault => failed_before += 1,
                        _ => {}
                    }
                }
                // Every ring from the first that failed to the last is the
                // time the device could not be reached.
                let failed: Vec<u64> = tries
                    .iter()
                    .filter(|(began, took)| took.is_none() && began + 3000 >= fault)
                    .map(|(began, _)| *began)
                    .collect();
                failed_after += failed.len();
                if let Some(last) = failed.last() {
                    match tries
                        .iter()
                        .find(|(began, took)| began > last && took.is_some())
                    {
                        Some((began, took)) => {
                            again.push((began + took.unwrap_or(0)).saturating_sub(fault));
                        }
                        None => never += 1,
                    }
                }
                after.extend(
                    (tries.iter())
                        .filter(|(began, _)| *began > fault)
                        .filter_map(|(_, took)| *took),
                );
            }
            println!(
                "RING to=r{}{} from=r{} devices={rung} before_ms {} failed={failed_before} | \
                 after failed={failed_after} unreached={} never_again={never} \
                 reached_for_good_ms {} | heard_after_ms {}",
                region + 1,
                if below { "-below" } else { "" },
                server + 1,
                spread_of(before),
                again.len() + never,
                spread_of(again),
                spread_of(after),
            );
            for (why, (count, first, last)) in refused {
                let after = |at: u64| at.saturating_sub(fault);
                println!(
                    "  not heard {count} times, {} to {} ms: {why}",
                    after(first),
                    after(last)
                );
            }
        }
    }

    // The calls in the pool, by whose they were and where they were seen:
    // one that began before the fault, and one that began after it.
    for (region, server) in (0..regions).flat_map(|a| (0..regions).map(move |b| (a, b))) {
        let Ok(pooled) = world.pooled.lock() else {
            continue;
        };
        let calls = || {
            let each = pooled.iter().filter(|call| call.whole);
            each.filter(|call| devices[call.device].region == region && call.began >= steady_at)
        };
        if calls().next().is_none() {
            continue;
        }
        let seen = |after: bool| {
            let calls = calls().filter(move |call| (call.began >= fault) == after);
            spread_of(calls.filter_map(|call| call.seen[server]).collect())
        };
        let unseen = |after: bool| {
            let calls = calls().filter(move |call| (call.began >= fault) == after);
            let calls = calls.filter(|call| call.seen[server].is_none());
            calls.map(|call| call.began).collect::<Vec<u64>>()
        };
        let missed = unseen(true);
        let at = |began: Option<&u64>| began.map_or("-".to_string(), |at| (at - fault).to_string());
        println!(
            "POOL of=r{} seen_in=r{} before calls={} unseen={} ms {} | after calls={} unseen={} \
             first_ms={} last_ms={} ms {}",
            region + 1,
            server + 1,
            calls().filter(|call| call.began < fault).count(),
            unseen(false).len(),
            seen(false),
            calls().filter(|call| call.began >= fault).count(),
            missed.len(),
            at(missed.first()),
            at(missed.last()),
            seen(true),
        );
    }

    // The calls, by what the fault took from them.
    let frame = PACKET_INTERVAL.as_millis() as u64;
    let when = |group: u64| steady_at + (group - steady) * frame;
    let mut kinds: BTreeMap<&str, Vec<&Leg>> = BTreeMap::new();
    for leg in &world.legs {
        let device = &devices[leg.device];
        let relay = world.core_relay_of(device, was_at[leg.device], fault);
        let there = leg.server == STRUCK;
        let here = relay.is_some_and(|(region, _)| region == STRUCK);
        let kind = match plan.fault {
            Fault::Dark | Fault::Power if there => "server-lost",
            Fault::Island if there != here => "between-the-cut",
            Fault::Stop if there && leg.seat == 0 => "server-lost",
            Fault::Site | Fault::Near if device.region == STRUCK && device.below => {
                "device-below-the-line"
            }
            Fault::Site | Fault::Near if device.region == STRUCK => "device-behind-the-line",
            _ if world.takes(relay) && device.below => "device-below-lost-relay",
            _ if world.takes(relay) => "device-lost-relay",
            _ => "apart",
        };
        kinds.entry(kind).or_default().push(leg);
    }
    for (kind, legs) in kinds {
        for (way, voice) in [
            ("up", (|leg| &leg.up) as fn(&Leg) -> &Voice),
            ("down", |leg| &leg.down),
        ] {
            let (mut lost, mut twice, mut before) = (0, 0, 0);
            let (mut late, mut latest) = (0, 0);
            let (mut most, mut until, mut silent_at_end) = (Vec::new(), Vec::new(), 0);
            let struck = steady + (fault - steady_at) / frame;
            for leg in &legs {
                let voice = voice(leg);
                let Ok(heard) = voice.heard.lock() else {
                    continue;
                };
                before += gaps(&heard, steady, struck.saturating_sub(50)).0;
                let (missing, longest, last) = gaps(&heard, struck.saturating_sub(50), sent);
                lost += missing;
                twice += voice.twice.load(Relaxed);
                late += voice.late.load(Relaxed);
                latest = latest.max(voice.latest.load(Relaxed));
                most.push(longest * frame);
                if missing > 0 {
                    until.push(when(last.unwrap_or(0)).saturating_sub(fault));
                }
                if gaps(&heard, sent.saturating_sub(100), sent).0 == 100 {
                    silent_at_end += 1;
                }
            }
            println!(
                "CALLS {kind} {way} legs={} lost_before={before} lost_after={lost} \
                 lost_s_each={:.2} late={late} \
                 latest_ms={latest} twice={twice} \
                 gap_ms {} | hurt={} last_lost_ms {} | silent_at_end={silent_at_end}",
                legs.len(),
                (lost * frame) as f64 / 1000.0 / legs.len().max(1) as f64,
                spread_of(most),
                until.len(),
                spread_of(until.clone()),
            );
        }
    }
}

/// Asks every location server where every device is, and compares it with
/// where the device is.
async fn known(world: &Arc<World>) -> Result<(), Failure> {
    for region in 0..world.plan.ways.len() {
        for server in 0..2 {
            let client = lookups(world, vec![lookup_at(region, server)], region)?;
            let at_once = Arc::new(Semaphore::new(64));
            let mut asked = tokio::task::JoinSet::new();
            for index in 0..world.devices.len() {
                let (world, client, at_once) = (world.clone(), client.clone(), at_once.clone());
                asked.spawn(async move {
                    let _turn = at_once.acquire().await;
                    let device = &world.devices[index];
                    let answer = client.lookup(device.name.as_bytes(), Duration::ZERO).await;
                    let at = device.at.load(Relaxed);
                    match answer {
                        Ok(Answer::Found { relay, local, .. }) => {
                            let right = match world.relay_of(at) {
                                Some((region, number)) => relay == relay_name(region, number),
                                None => {
                                    at == BELOW && local == Some(format!("l{}", device.region + 1))
                                }
                            };
                            if right {
                                "right"
                            } else if at == 0 {
                                "known_but_away"
                            } else {
                                "wrong"
                            }
                        }
                        Ok(Answer::NotFound) if at == 0 => "right",
                        Ok(Answer::NotFound) => "unknown",
                        Ok(Answer::Busy) => "busy",
                        Err(_) => "no_answer",
                    }
                });
            }
            let mut outcomes: BTreeMap<&str, u64> = BTreeMap::new();
            while let Some(outcome) = asked.join_next().await {
                *outcomes.entry(outcome?).or_default() += 1;
            }
            let outcomes: Vec<String> = outcomes
                .iter()
                .map(|(outcome, count)| format!("{outcome}={count}"))
                .collect();
            println!(
                "KNOWN ls{}{} {}",
                region + 1,
                server + 1,
                outcomes.join(" ")
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ways_between_regions_are_half_the_round_trips_both_ways() {
        let ways = ways("90,160,220").unwrap();
        let ms = |a: usize, b: usize| ways[a][b].as_millis();
        assert_eq!((ms(0, 1), ms(0, 2), ms(1, 2)), (45, 80, 110));
        assert_eq!((ms(1, 0), ms(2, 0), ms(2, 1)), (45, 80, 110));
        assert_eq!(ms(1, 1), 0);
        assert!(
            super::ways("90,160").is_err(),
            "no number of regions has two pairs"
        );
    }

    #[test]
    fn a_line_cut_again_and_again_is_whole_in_between_and_at_the_end() {
        let words: Vec<String> = words("--fault site --times 3 --down 3 --up 10 --loss 100,5");
        let seconds = |plan: &Plan| -> Vec<(u64, f64)> {
            let line = plan.line().into_iter();
            line.map(|(at, loss)| (at.as_secs(), loss)).collect()
        };
        assert_eq!(
            seconds(&options(&words).unwrap()),
            [
                (0, 100.0),
                (3, 5.0),
                (13, 100.0),
                (16, 5.0),
                (26, 100.0),
                (29, 0.0)
            ]
        );
        assert_eq!(
            seconds(&options(&[]).unwrap()),
            [(0, 100.0), (120, 0.0)],
            "once, unless told otherwise"
        );
        for fault in ["dark", "island", "near"] {
            assert!(options(&super::words(&format!("--fault {fault} --times 2"))).is_ok());
        }
        for fault in ["stop", "power"] {
            assert!(options(&super::words(&format!("--fault {fault} --times 2"))).is_err());
        }
    }

    #[test]
    fn a_relays_counters_are_read_from_what_it_said_last() {
        let said = "listening\n\
            Stats { sessions: 2, handshakes: 0, handshakes_hybrid: 3, handshakes_p256: 0, hops: 1, hops_unsettled: 9, rerouted: 4 }\n\
            Stats { sessions: 2, handshakes: 7, handshakes_hybrid: 12, handshakes_p256: 5, hops: 2, hops_unsettled: 9, rerouted: 40 }\n\
            LinkStatus { name: \"c11\" }\n";
        assert_eq!(counters(said), [12, 5, 2, 40]);
        let cut_short = format!("{said}Stats {{ sessions: 2, handshakes: 9, handsh");
        assert_eq!(counters(&cut_short), [12, 5, 2, 40], "a line half written");
        assert_eq!(counters("listening\n"), [0; 4]);
    }

    #[test]
    fn voice_that_comes_late_is_not_heard() {
        let voice = Voice::default();
        for (group, took) in [(0, 121), (1, 500), (2, 501), (3, 12_000), (4, 11)] {
            mark(&voice, group, took);
        }
        assert_eq!(gaps(&voice.heard.lock().unwrap(), 0, 5), (2, 2, Some(3)));
        assert_eq!(voice.late.load(Relaxed), 2);
        assert_eq!(voice.latest.load(Relaxed), 12_000);
        mark(&voice, 4, 11);
        assert_eq!(voice.twice.load(Relaxed), 1);
    }

    #[test]
    fn a_call_is_back_from_hold_with_the_first_frame_after_the_resume() {
        let hold = Hold::default();
        hold.heard(5);
        assert_eq!(hold.back.load(Relaxed), 0, "not resumed yet");
        hold.resumed.store(10, Relaxed);
        hold.heard(12);
        hold.heard(15);
        assert_eq!(hold.back.load(Relaxed), 12);
        assert_eq!(
            options(&words("--hold 2.5")).unwrap().hold,
            Duration::from_millis(2500)
        );
        assert!(options(&[]).unwrap().hold.is_zero(), "no hold unless told");
    }

    #[test]
    fn a_gap_is_its_frames_its_longest_run_and_its_last() {
        let mut heard = Bits::default();
        for group in [0, 1, 4, 5, 7, 9] {
            heard.set(group);
        }
        assert_eq!(gaps(&heard, 0, 10), (4, 2, Some(8)));
        assert_eq!(gaps(&heard, 4, 6), (0, 0, None));
        assert_eq!(gaps(&heard, 8, 12), (3, 2, Some(11)), "silent to the end");
    }

    #[test]
    fn every_network_has_addresses_of_its_own() {
        let mut nets: Vec<usize> = places(7).iter().map(|place| place.net()).collect();
        nets.sort_unstable();
        nets.dedup();
        assert_eq!(nets.len(), 14);
        assert_eq!(relay_at(1, 0).ip().to_string(), "10.2.0.11");
        assert_eq!(local_relay_at(1).ip().to_string(), "10.102.0.2");
    }
}
