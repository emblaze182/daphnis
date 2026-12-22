//! daphnis: the datagrams of many connections, read by one task.

use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Poll, Waker};

use bytes::Bytes;

/// Datagrams that wait at most; those that come on top are dropped. The
/// reader has its turn soon after each of the driver's, so on one thread a
/// pool holds little more than one turn's.
const MOST: usize = 16_384;

/// The datagrams of many connections, read by one task
///
/// Reading each connection's with [`Connection::read_datagram()`] takes a task for each, woken for
/// every datagram. One that passes many connections' datagrams on takes them here at once: see
/// [`Connection::pool_datagrams()`].
///
/// [`Connection::read_datagram()`]: crate::Connection::read_datagram
/// [`Connection::pool_datagrams()`]: crate::Connection::pool_datagrams
#[derive(Debug, Clone, Default)]
pub struct DatagramPool(Arc<Mutex<Pooled>>);

#[derive(Debug, Default)]
struct Pooled {
    /// Each with the number its connection was given.
    datagrams: Vec<(u64, Bytes)>,
    reader: Option<Waker>,
}

impl DatagramPool {
    /// Waits for datagrams and puts all there are into `into`, in place of what it held: each with
    /// the number its connection was given, a connection's own in the order they came
    ///
    /// For one reader at a time. Cancel-safe.
    pub async fn read(&self, into: &mut Vec<(u64, Bytes)>) {
        std::future::poll_fn(|cx| {
            let mut pooled = self.lock();
            if pooled.datagrams.is_empty() {
                pooled.reader = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(())
        })
        .await;
        self.take(into);
    }

    /// Puts all datagrams there are into `into`, as [`read()`](Self::read) does, without waiting
    ///
    /// The tasks that streams wake may have their turn before the reader, though the datagrams were
    /// sent first. One that ends what datagrams belong to takes those that came until then here. On
    /// the thread of the endpoint's driver that is all of them.
    pub fn take(&self, into: &mut Vec<(u64, Bytes)>) {
        into.clear();
        std::mem::swap(&mut self.lock().datagrams, into);
    }

    /// Adds all of `from`, which is empty after it, and wakes the reader.
    pub(crate) fn add(&self, from: &mut Vec<(u64, Bytes)>) {
        let reader = {
            let mut pooled = self.lock();
            let room = MOST - pooled.datagrams.len();
            if from.len() > room {
                tracing::debug!("a datagram pool is full: {} dropped", from.len() - room);
                from.truncate(room);
            }
            if pooled.datagrams.is_empty() {
                std::mem::swap(&mut pooled.datagrams, from);
            } else {
                pooled.datagrams.append(from);
            }
            pooled.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }

    /// Whether both are the same pool.
    pub(crate) fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// A panic while the lock is held leaves the pool whole.
    fn lock(&self) -> MutexGuard<'_, Pooled> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
