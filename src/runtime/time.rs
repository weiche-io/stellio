//! sleep and set deadlines on the current worker's monotonic clock.
//!
//! a timeout checks the inner future first. a long synchronous operation can
//! run past its deadline because the worker can only check between polls.
use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use slab::Slab;

use super::{Local, current};

#[derive(Default)]
pub(super) struct Timers {
    // keep equal deadlines in registration order, even when slots are reused.
    deadlines: BTreeMap<(Instant, u64), usize>,
    wakers: Slab<Option<Waker>>,
}

impl Timers {
    pub fn next_deadline(&self) -> Option<Instant> {
        self.deadlines.first_key_value().map(|(&(at, _), _)| at)
    }

    pub fn pop_due(&mut self, now: Instant) -> Option<Waker> {
        let entry = self.deadlines.first_entry()?;
        // never wake a timer before its deadline. the sleep owns the slot
        // until drop, and an empty slot means expiry already removed the key.
        if entry.key().0 > now {
            return None;
        }
        self.wakers[entry.remove()].take()
    }
}

struct Sleep {
    owner: Weak<Local>,
    key: (Instant, u64),
    slot: Option<usize>,
}

impl Sleep {
    fn register(&mut self, waker: &Waker) {
        let owner = self.owner.upgrade().expect("timer outlived its worker");
        if let Some(slot) = self.slot {
            // a timeout can be polled for every I/O event on the inner future.
            // only a new waiter needs to replace the registered waker.
            if owner.timers.borrow().wakers[slot].as_ref().unwrap().will_wake(waker) {
                return;
            }
            // custom waker callbacks may themselves manipulate timers.
            let new = waker.clone();
            let old = owner.timers.borrow_mut().wakers[slot].replace(new);
            drop(old);
        } else {
            let waker = waker.clone();
            let mut timers = owner.timers.borrow_mut();
            let slot = timers.wakers.insert(Some(waker));
            timers.deadlines.insert(self.key, slot);
            self.slot = Some(slot);
        }
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        // a deadline reached on the first poll never allocated a slot.
        if let Some(slot) = self.slot
            && let Some(owner) = self.owner.upgrade()
        {
            let mut timers = owner.timers.borrow_mut();
            let waker = timers.wakers.remove(slot);
            if waker.is_some() {
                timers.deadlines.remove(&self.key);
            }
            drop(timers);
            drop(waker);
        }
    }
}

/// wait until a monotonic deadline. dropping the future removes its entry.
pub async fn sleep_until(deadline: Instant) {
    let mut sleep = {
        let local = current();
        Sleep {
            owner: Rc::downgrade(&local),
            key: (deadline, local.id()),
            slot: None,
        }
    };
    poll_fn(move |cx| {
        if Instant::now() >= sleep.key.0 {
            return Poll::Ready(());
        }
        sleep.register(cx.waker());
        Poll::Pending
    })
    .await
}

/// wait for `delay` starting when the future is first polled.
/// dropping the future cancels the timer.
pub async fn sleep(delay: Duration) {
    sleep_until(Instant::now() + delay).await
}

/// prefer an already available result on a tie. timeout drops the inner
/// future, including an owned relay, before returning to the caller.
pub async fn timeout_at<F: Future>(
    deadline: Instant,
    future: F,
) -> io::Result<F::Output> {
    let mut future = pin!(future);
    let mut timer = pin!(sleep_until(deadline));
    poll_fn(|cx| {
        if let Poll::Ready(result) = future.as_mut().poll(cx) {
            return Poll::Ready(Ok(result));
        }
        timer.as_mut().poll(cx).map(|()| Err(io::ErrorKind::TimedOut.into()))
    })
    .await
}

/// give `future` up to `delay` from the first poll. on expiry, drop it and
/// return [`io::ErrorKind::TimedOut`]. use [timeout_at] to share a single
/// deadline across several operations.
///
/// the outer result reports the timeout. the inner result below comes from
/// the read itself.
///
/// ```no_run
/// use stellio::{net::TcpStream, time::timeout};
/// use std::time::Duration;
///
/// # async fn read_header(stream: &TcpStream) -> std::io::Result<()> {
/// let mut header = [0; 8];
/// timeout(Duration::from_secs(2), stream.read_exact(&mut header)).await??;
/// # Ok(()) }
/// ```
///
/// a timeout can leave a partially read header. see [`TcpStream::read_exact`](super::super::net::TcpStream::read_exact).
pub async fn timeout<F: Future>(delay: Duration, future: F) -> io::Result<F::Output> {
    timeout_at(Instant::now() + delay, future).await
}

#[cfg(test)]
mod tests {
    use super::super::Runtime;
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use std::task::{Context, Wake};

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Relaxed);
        }
    }

    #[test]
    fn repeated_polls_only_update_a_changed_waker() -> io::Result<()> {
        Runtime::with_capacity(1)?.block_on(poll_fn(|cx| {
            let owner = current();
            let due = Instant::now() + Duration::from_secs(60);
            let mut timer = Box::pin(sleep_until(due));
            let target = Arc::new(Count::default());
            let waker = Waker::from(target.clone());
            // while the waiter is unchanged, even a shared borrow of the
            // timer table must suffice for every subsequent poll.
            assert!(timer.as_mut().poll(cx).is_pending());
            {
                let timers = owner.timers.borrow();
                for _ in 0..16 {
                    assert!(timer.as_mut().poll(cx).is_pending());
                }
                assert_eq!(timers.deadlines.len(), 1);
            }
            // moving a future to another task must redirect the only wake.
            assert!(timer.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            let wake = owner.timers.borrow_mut().pop_due(due).unwrap();
            wake.wake();
            assert_eq!(target.0.load(Relaxed), 1);
            drop(timer);
            // expiry consumes the deadline and drop releases its slot.
            let timers = owner.timers.borrow();
            assert!(timers.deadlines.is_empty() && timers.wakers.is_empty());
            Poll::Ready(())
        }))
    }

    #[test]
    fn cancelled_slots_do_not_reorder_equal_deadlines() -> io::Result<()> {
        Runtime::with_capacity(1)?.block_on(poll_fn(|cx| {
            let owner = current();
            let now = Instant::now();
            let due = now + Duration::from_secs(60);
            let mut first = Box::pin(sleep_until(due));
            let mut second = pin!(sleep_until(due));
            let mut third = pin!(sleep_until(due));
            // the third timer reuses the first slot but must follow the second.
            assert!(first.as_mut().poll(cx).is_pending());
            assert!(second.as_mut().poll(cx).is_pending());
            drop(first);
            let target = Arc::new(Count::default());
            let waker = Waker::from(target.clone());
            let mut other = Context::from_waker(&waker);
            assert!(third.as_mut().poll(&mut other).is_pending());
            let mut timers = owner.timers.borrow_mut();
            // cancellation leaves only two live timers, neither eligible early.
            assert_eq!(timers.wakers.len(), 2);
            assert!(timers.pop_due(now).is_none());
            let earlier = timers.pop_due(due).unwrap();
            let later = timers.pop_due(due).unwrap();
            assert!(timers.pop_due(due).is_none());
            drop(timers);
            // the new waiter owns only the last wake.
            earlier.wake();
            assert_eq!(target.0.load(Relaxed), 0);
            later.wake();
            assert_eq!(target.0.load(Relaxed), 1);
            Poll::Ready(())
        }))
    }
}
