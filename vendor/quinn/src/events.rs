//! daphnis: the events an endpoint passes to one of its connections, in
//! order. One queue per connection, shared by its two ends: storage is
//! taken when the first event comes, and an emptied queue keeps room for
//! `KEPT` events only. A tokio unbounded channel took a block of 32
//! events at once, 6,688 bytes, for the connection's whole life.
//!
//! It needs only `std`, so `crates/moqt-quic/tests/quinn_events.rs` runs
//! its tests: this copy's own tests are not built with the workspace.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

/// Room an emptied queue keeps: a few events come while a connection's
/// driver waits for its turn, and a burst's room is given back.
const KEPT: usize = 4;

/// The endpoint's end. There is one per connection.
#[derive(Debug)]
pub(crate) struct EventSender<T>(Arc<Mutex<Queue<T>>>);

/// The connection's end.
#[derive(Debug)]
pub(crate) struct EventReceiver<T>(Arc<Mutex<Queue<T>>>);

#[derive(Debug)]
struct Queue<T> {
    events: VecDeque<T>,
    /// The connection's driver, to wake when an event comes or the
    /// endpoint goes.
    waker: Option<Waker>,
    sender_gone: bool,
    receiver_gone: bool,
}

pub(crate) fn channel<T>() -> (EventSender<T>, EventReceiver<T>) {
    let queue = Arc::new(Mutex::new(Queue {
        events: VecDeque::new(),
        waker: None,
        sender_gone: false,
        receiver_gone: false,
    }));
    (EventSender(queue.clone()), EventReceiver(queue))
}

/// A panic while the lock is held, as in the clone or drop of a waker in
/// `poll_recv`, leaves the queue whole, so a poisoned lock is taken as it
/// is.
fn lock<T>(queue: &Mutex<Queue<T>>) -> MutexGuard<'_, Queue<T>> {
    queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl<T> EventSender<T> {
    /// Passes one event on, and wakes the connection's driver. The event
    /// comes back when the connection's end is gone.
    pub(crate) fn send(&self, event: T) -> Result<(), T> {
        let waker = {
            let mut queue = lock(&self.0);
            if queue.receiver_gone {
                return Err(event);
            }
            queue.events.push_back(event);
            queue.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }
}

impl<T> Drop for EventSender<T> {
    fn drop(&mut self) {
        let waker = {
            let mut queue = lock(&self.0);
            queue.sender_gone = true;
            queue.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> EventReceiver<T> {
    /// The next event in order; `None` once the endpoint's end is gone
    /// and nothing is left; else pending, and the driver is woken when
    /// that changes.
    pub(crate) fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let mut queue = lock(&self.0);
        if let Some(event) = queue.events.pop_front() {
            if queue.events.is_empty() && queue.events.capacity() > KEPT {
                queue.events.shrink_to(KEPT);
            }
            return Poll::Ready(Some(event));
        }
        if queue.sender_gone {
            return Poll::Ready(None);
        }
        match &queue.waker {
            Some(waker) if waker.will_wake(cx.waker()) => {}
            _ => queue.waker = Some(cx.waker().clone()),
        }
        Poll::Pending
    }
}

impl<T> Drop for EventReceiver<T> {
    fn drop(&mut self) {
        // The events still queued are dropped after the lock is released.
        let _left = {
            let mut queue = lock(&self.0);
            queue.receiver_gone = true;
            std::mem::take(&mut queue.events)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    /// A waker that counts how often it was woken.
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counting() -> (Arc<Count>, Waker) {
        let count = Arc::new(Count(AtomicUsize::new(0)));
        (count.clone(), Waker::from(count))
    }

    fn next(receiver: &mut EventReceiver<u32>) -> Poll<Option<u32>> {
        receiver.poll_recv(&mut Context::from_waker(Waker::noop()))
    }

    #[test]
    fn events_come_out_in_order() {
        let (sender, mut receiver) = channel();
        for event in 0..3 {
            sender.send(event).unwrap();
        }
        assert_eq!(next(&mut receiver), Poll::Ready(Some(0)));
        assert_eq!(next(&mut receiver), Poll::Ready(Some(1)));
        assert_eq!(next(&mut receiver), Poll::Ready(Some(2)));
        assert_eq!(next(&mut receiver), Poll::Pending);
    }

    #[test]
    fn an_event_comes_back_once_the_connection_is_gone() {
        let (sender, receiver) = channel();
        drop(receiver);
        assert_eq!(sender.send(7), Err(7));
    }

    #[test]
    fn the_queued_events_come_before_the_end() {
        let (sender, mut receiver) = channel();
        sender.send(1).unwrap();
        drop(sender);
        assert_eq!(next(&mut receiver), Poll::Ready(Some(1)));
        assert_eq!(next(&mut receiver), Poll::Ready(None));
    }

    #[test]
    fn a_send_and_the_end_wake_a_waiting_connection() {
        let (sender, mut receiver) = channel::<u32>();
        let (count, waker) = counting();
        let mut cx = Context::from_waker(&waker);
        assert_eq!(receiver.poll_recv(&mut cx), Poll::Pending);
        sender.send(1).unwrap();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(receiver.poll_recv(&mut cx), Poll::Ready(Some(1)));
        assert_eq!(receiver.poll_recv(&mut cx), Poll::Pending);
        drop(sender);
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        assert_eq!(receiver.poll_recv(&mut cx), Poll::Ready(None));
    }

    #[test]
    fn a_new_waker_takes_the_place_of_the_old() {
        let (sender, mut receiver) = channel::<u32>();
        let (old, old_waker) = counting();
        let (new, new_waker) = counting();
        assert_eq!(
            receiver.poll_recv(&mut Context::from_waker(&old_waker)),
            Poll::Pending
        );
        assert_eq!(
            receiver.poll_recv(&mut Context::from_waker(&new_waker)),
            Poll::Pending
        );
        sender.send(1).unwrap();
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
        assert_eq!(new.0.load(Ordering::Relaxed), 1);
    }

    /// An event that counts its drops.
    #[derive(Debug)]
    struct Dropped(Arc<AtomicUsize>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn the_queued_events_go_with_the_connection() {
        let drops = Arc::new(AtomicUsize::new(0));
        let (sender, receiver) = channel();
        sender.send(Dropped(drops.clone())).unwrap();
        sender.send(Dropped(drops.clone())).unwrap();
        drop(receiver);
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        let refused = sender.send(Dropped(drops.clone()));
        assert!(refused.is_err());
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        drop(refused);
        assert_eq!(drops.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn an_emptied_queue_keeps_little_room() {
        let (sender, mut receiver) = channel();
        for event in 0..40 {
            sender.send(event).unwrap();
        }
        for event in 0..40 {
            assert_eq!(next(&mut receiver), Poll::Ready(Some(event)));
        }
        assert!(lock(&receiver.0).events.capacity() <= KEPT);
    }
}
