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
    slot: usize,
}

impl Sleep {
    fn new(owner: &Rc<Local>, deadline: Instant, waker: &Waker) -> Self {
        let key = (deadline, owner.id());
        let waker = waker.clone();
        let mut timers = owner.timers.borrow_mut();
        let slot = timers.wakers.insert(Some(waker));
        timers.deadlines.insert(key, slot);
        Self { owner: Rc::downgrade(owner), key, slot }
    }

    fn update(&self, owner: &Local, waker: &Waker) {
        // most polls come from the same task driving an inner I/O future.
        if owner.timers.borrow().wakers[self.slot]
            .as_ref()
            .unwrap()
            .will_wake(waker)
        {
            return;
        }
        // custom waker callbacks may themselves manipulate timers.
        let new = waker.clone();
        let old = owner.timers.borrow_mut().wakers[self.slot].replace(new);
        drop(old);
    }
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut timers = owner.timers.borrow_mut();
            let waker = timers.wakers.remove(self.slot);
            if waker.is_some() {
                timers.deadlines.remove(&self.key);
            }
            drop(timers);
            drop(waker);
        }
    }
}

/// wait until a monotonic deadline. dropping the future removes its entry.
/// polling on another runtime on this thread moves the timer without restarting it.
pub async fn sleep_until(deadline: Instant) {
    let mut registration: Option<Sleep> = None;
    poll_fn(move |cx| {
        if Instant::now() >= deadline {
            return Poll::Ready(());
        }
        let owner = current();
        match &registration {
            Some(sleep) if sleep.owner.as_ptr() == Rc::as_ptr(&owner) => {
                sleep.update(&owner, cx.waker());
            }
            // a stopped or dormant worker cannot drive this deadline. allocate
            // a fresh ordering key in the destination and retire the old slot.
            _ => registration = Some(Sleep::new(&owner, deadline, cx.waker())),
        }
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
    fn pending_timer_follows_the_polling_worker() -> io::Result<()> {
        let mut a = Runtime::with_capacity(1)?;
        let mut b = Runtime::with_capacity(1)?;
        let due = Instant::now() + Duration::from_secs(60);
        let mut timer = Box::pin(sleep_until(due));
        let mut register = |worker: &mut Runtime| {
            worker.block_on(poll_fn(|cx| {
                // a migration must keep the original deadline and only one slot.
                assert!(timer.as_mut().poll(cx).is_pending());
                let owner = current();
                assert_eq!(owner.next_deadline(), Some(due));
                assert_eq!(owner.timers.borrow().wakers.len(), 1);
                Poll::Ready(Rc::downgrade(&owner))
            }))
        };
        let first = register(&mut a)?;
        let second = register(&mut b)?;
        // the dormant worker must have neither a wake nor a deadline left.
        let empty = |owner: &Weak<Local>| {
            let owner = owner.upgrade().unwrap();
            let timers = owner.timers.borrow();
            assert!(timers.deadlines.is_empty() && timers.wakers.is_empty());
        };
        empty(&first);
        drop(b);
        // a timer must not keep a dead worker alive or require it for migration.
        assert!(second.upgrade().is_none());
        register(&mut a)?;
        drop(timer);
        empty(&first);
        Ok(())
    }

    #[test]
    fn timeout_moves_even_when_the_old_worker_is_gone() -> io::Result<()> {
        let mut a = Runtime::with_capacity(1)?;
        let mut b = Runtime::with_capacity(1)?;
        let mut wait =
            pin!(timeout(Duration::from_millis(20), std::future::pending::<()>()));
        a.block_on(poll_fn(|cx| {
            // arm the nested sleep before destroying the original ring.
            assert!(wait.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }))?;
        drop(a);
        let result = b.block_on(timeout(Duration::from_secs(1), wait))??;
        // the inner timer must still expire with the original error kind.
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        Ok(())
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
