//! The register of verified devices across a server's cores.
//!
//! Each core runs its own relay and shares nothing on the media path. A
//! device that connects again names no core, so it may land on another
//! core than its older session. The register, one per server and behind
//! one lock, knows each verified device's core and connect count; it is
//! touched only when a device connects or leaves. A newer connect on
//! another core asks the older session's core, over that core's own
//! channel, to end it: at once after a crash, or once its call is
//! over for a device that moves make before break. An older
//! connect is refused, as within one relay.

use moqt::Namespace;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// A core's order to end its session of a device that connected again on
/// another core.
#[derive(Debug, Clone)]
pub(crate) struct Ending {
    pub(crate) name: Namespace,
    /// The connect count of the session to end.
    pub(crate) connect_count: u64,
    /// Whether the device moves make before break, keeping a call.
    pub(crate) moves: bool,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    core: usize,
    connect_count: u64,
}

#[derive(Debug)]
struct Shared {
    devices: Mutex<HashMap<Namespace, Entry>>,
    endings: Vec<mpsc::UnboundedSender<Ending>>,
}

/// One core's part of the register: give it to that core's relay with
/// `Relay::set_register`.
#[derive(Debug)]
pub struct CoreRegister {
    core: usize,
    shared: Arc<Shared>,
    endings: Option<mpsc::UnboundedReceiver<Ending>>,
}

/// The register for `count` cores, one part per core in core order.
pub fn register(count: usize) -> Vec<CoreRegister> {
    let (senders, receivers): (Vec<_>, Vec<_>) =
        (0..count).map(|_| mpsc::unbounded_channel()).unzip();
    let shared = Arc::new(Shared {
        devices: Mutex::new(HashMap::new()),
        endings: senders,
    });
    receivers
        .into_iter()
        .enumerate()
        .map(|(core, endings)| CoreRegister {
            core,
            shared: shared.clone(),
            endings: Some(endings),
        })
        .collect()
}

impl CoreRegister {
    /// How many cores the server has.
    pub(crate) fn cores(&self) -> u64 {
        self.shared.endings.len() as u64
    }

    /// This core's number.
    pub(crate) fn core(&self) -> u8 {
        self.core as u8
    }

    /// The channel this core's endings arrive on, taken once.
    pub(crate) fn take_endings(&mut self) -> Option<mpsc::UnboundedReceiver<Ending>> {
        self.endings.take()
    }

    /// A verified device connects on this core; its older session here is
    /// dealt with after this says yes. Returns false when a session of it with the same
    /// or a higher connect count is on another core: refuse this one.
    /// Otherwise it is entered here, and an older session elsewhere is
    /// ended by its core.
    pub(crate) fn arrive(&self, name: &Namespace, connect_count: u64, moves: bool) -> bool {
        let mut devices = self.devices();
        if let Some(entry) = devices.get(name).copied() {
            if entry.core != self.core {
                if entry.connect_count >= connect_count {
                    return false;
                }
                let _ = self.shared.endings[entry.core].send(Ending {
                    name: name.clone(),
                    connect_count: entry.connect_count,
                    moves,
                });
            }
        }
        devices.insert(
            name.clone(),
            Entry {
                core: self.core,
                connect_count,
            },
        );
        true
    }

    /// A device's session on this core ended: its entry goes, unless a
    /// newer session took its place, here or on another core.
    pub(crate) fn left(&self, name: &Namespace, connect_count: u64) {
        let mut devices = self.devices();
        if devices
            .get(name)
            .is_some_and(|entry| entry.core == self.core && entry.connect_count == connect_count)
        {
            devices.remove(name);
        }
    }

    fn devices(&self) -> std::sync::MutexGuard<'_, HashMap<Namespace, Entry>> {
        // A core that panicked holding the lock left the map whole.
        self.shared
            .devices
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name() -> Namespace {
        Namespace::new(["xx", "acme", "4711"])
    }

    #[test]
    fn a_newer_connect_elsewhere_ends_the_older_and_an_older_one_is_refused() {
        let mut parts = register(2);
        let mut endings = parts[0].take_endings().unwrap();
        assert!(parts[0].arrive(&name(), 1, false));
        assert!(!parts[1].arrive(&name(), 1, false), "same count");
        assert!(parts[1].arrive(&name(), 2, true));
        let ending = endings.try_recv().unwrap();
        assert_eq!((ending.connect_count, ending.moves), (1, true));
        // The older session's end leaves the newer entry in place.
        parts[0].left(&name(), 1);
        assert!(!parts[0].arrive(&name(), 2, false));
        parts[1].left(&name(), 2);
        assert!(parts[0].arrive(&name(), 2, false));
    }
}

/// The CPUs a server's cores are pinned to, in core order, from the CPUs
/// the process may use: the first left to the kernel's network work when
/// there are more than `cores` (relays on every core cost about a quarter
/// more a datagram on Graviton4, measured on AWS). Wraps when there are
/// fewer CPUs than cores; empty without CPUs.
pub fn placement(allowed: &[usize], cores: usize) -> Vec<usize> {
    if allowed.is_empty() {
        return Vec::new();
    }
    let skip = usize::from(allowed.len() > cores);
    (0..cores)
        .map(|core| allowed[(core + skip) % allowed.len()])
        .collect()
}

/// [`placement`] over the CPUs this process may use. Empty where pinning
/// is not built.
#[cfg(target_os = "linux")]
pub fn cpus_for(cores: usize) -> Vec<usize> {
    // SAFETY: `set` is a plain bit set the kernel fills, of the size given.
    let allowed: Vec<usize> = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return Vec::new();
        }
        (0..libc::CPU_SETSIZE as usize)
            .filter(|&cpu| libc::CPU_ISSET(cpu, &set))
            .collect()
    };
    placement(&allowed, cores)
}

#[cfg(not(target_os = "linux"))]
pub fn cpus_for(_cores: usize) -> Vec<usize> {
    Vec::new()
}

/// Pins the calling thread to `cpu`.
#[cfg(target_os = "linux")]
pub fn pin_to(cpu: usize) -> std::io::Result<()> {
    // SAFETY: as in `cpus_for`; pid 0 is the calling thread.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn pin_to(_cpu: usize) -> std::io::Result<()> {
    Err(std::io::Error::other("pinning needs Linux"))
}

#[cfg(test)]
mod placement_tests {
    use super::placement;

    #[test]
    fn the_first_cpu_is_left_to_the_kernel_when_there_are_more_than_cores() {
        let sixteen: Vec<usize> = (0..16).collect();
        assert_eq!(placement(&sixteen, 15), (1..16).collect::<Vec<_>>());
        assert_eq!(placement(&sixteen, 4), vec![1, 2, 3, 4]);
        // As many cores as CPUs: every CPU, the first too.
        assert_eq!(placement(&sixteen, 16), sixteen);
    }

    #[test]
    fn the_cpus_the_process_may_use_are_taken_in_order_and_wrap() {
        assert_eq!(placement(&[2, 3, 5, 7], 3), vec![3, 5, 7]);
        assert_eq!(placement(&[0, 1, 2, 3], 6), vec![0, 1, 2, 3, 0, 1]);
        assert_eq!(placement(&[], 4), Vec::<usize>::new());
    }
}
