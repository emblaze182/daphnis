//! Many tasks that take one turn at a time on their thread.
//!
//! A relay below has thousands of requests open on one session, a task
//! each. When its link closes they all wake at once, and in the thread's
//! one queue everything else, voice too, would wait behind all of them.
//! In a `LocalSet` of their own they have one place in that queue
//! together, and [`in_turns`] gives it back after each round of the set.

use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::task::{Context, Wake, Waker};

/// Passes a wake on to the task, but only notes one that comes while the
/// task is being polled: a `LocalSet` with tasks left wakes itself so, and
/// would be polled again before the thread looked at its sockets.
struct Turn {
    task: Waker,
    polling: AtomicBool,
    again: AtomicBool,
}

impl Wake for Turn {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    // Another core's thread may wake too. Noted first, then looked: either
    // this sees that the poll is over, or the poll's end sees the note.
    fn wake_by_ref(self: &Arc<Self>) {
        self.again.store(true, SeqCst);
        if !self.polling.load(SeqCst) {
            self.task.wake_by_ref();
        }
    }
}

/// Runs a `LocalSet`, or a future in one, a round at a time: what is left
/// after a round runs once the thread has looked at its sockets and timers
/// and the other tasks have had their turn.
pub(crate) async fn in_turns<F: Future>(set: F) -> F::Output {
    let mut set = pin!(set);
    let mut turn: Option<(Arc<Turn>, Waker)> = None;
    std::future::poll_fn(move |context| {
        if !matches!(&turn, Some((turn, _)) if turn.task.will_wake(context.waker())) {
            let new = Arc::new(Turn {
                task: context.waker().clone(),
                polling: AtomicBool::new(false),
                again: AtomicBool::new(false),
            });
            turn = Some((new.clone(), Waker::from(new)));
        }
        let (turn, waker) = turn.as_ref().expect("just made");
        turn.again.swap(false, SeqCst);
        turn.polling.store(true, SeqCst);
        let polled = set.as_mut().poll(&mut Context::from_waker(waker));
        turn.polling.store(false, SeqCst);
        if polled.is_pending() && turn.again.load(SeqCst) {
            // Its first poll asks for a wake after the sockets and timers.
            let _ = pin!(tokio::task::yield_now()).poll(context);
        }
        polled
    })
    .await
}
