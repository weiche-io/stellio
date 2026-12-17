//! sleep and set deadlines on the current worker's monotonic clock.
//!
//! a timeout checks the inner future first. a long synchronous operation can
//! run past its deadline because the worker can only check between polls.
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::rc::Weak;
use std::task::Poll;
use std::time::{Duration, Instant};

use super::{Local, current};

struct Sleep {
    owner: Weak<Local>,
    key: (Instant, u64),
}

impl Drop for Sleep {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            owner.timers.borrow_mut().remove(&self.key);
        }
    }
}

/// wait until a monotonic deadline. dropping the future removes its entry.
pub async fn sleep_until(deadline: Instant) {
    let sleep = {
        let local = current();
        Sleep {
            owner: std::rc::Rc::downgrade(&local),
            key: (deadline, local.id()),
        }
    };
    poll_fn(|cx| {
        if Instant::now() >= deadline {
            return Poll::Ready(());
        }
        let owner = sleep.owner.upgrade().expect("timer outlived its worker");
        owner.timers.borrow_mut().insert(sleep.key, cx.waker().clone());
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
