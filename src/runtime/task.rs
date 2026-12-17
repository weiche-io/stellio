//! only the signal crosses threads. even a detached future stays local.
use std::cell::Cell;
use std::error::Error;
use std::fmt;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use futures_channel::oneshot;

use super::{current, notify::Signal};

/// the worker dropped a [Task] before it produced a result.
///
/// this happens after [Task::abort] or when the owning runtime shuts down.
/// a panic in a task unwinds the worker's call to [super::Runtime::block_on].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinError;

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("task was cancelled")
    }
}

impl Error for JoinError {}

pub struct Runnable {
    future: Pin<Box<dyn Future<Output = ()>>>,
    cancelled: Rc<Cell<bool>>,
}

impl Runnable {
    pub fn poll(&mut self, waker: &Waker) -> Poll<()> {
        // drop aborted futures on the issuer, outside any task table borrow.
        if self.cancelled.get() {
            return Poll::Ready(());
        }
        self.future.as_mut().poll(&mut Context::from_waker(waker))
    }
}

/// the result of a local future scheduled by [spawn].
///
/// await the task to get its output or a [JoinError]. dropping a pending task
/// requests cancellation. use [Task::detach] to let it run independently.
#[must_use = "await the task or explicitly detach it"]
pub struct Task<T> {
    receiver: oneshot::Receiver<T>,
    cancelled: Rc<Cell<bool>>,
    signal: Option<Arc<Signal>>,
}

impl<T> Task<T> {
    /// request cancellation on the worker. await the task to wait for the
    /// future to be dropped. an already completed task keeps its result.
    pub fn abort(&self) {
        if let Some(signal) = &self.signal {
            self.cancelled.set(true);
            signal.wake_by_ref();
        }
    }

    /// discard the result and let the worker keep polling the future.
    /// the task still needs the runtime to be driven by [super::Runtime::block_on].
    pub fn detach(mut self) {
        self.signal = None;
    }
}

impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.abort();
    }
}

impl<T> Future for Task<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = Pin::new(&mut self.receiver).poll(cx);
        if result.is_ready() {
            self.signal = None;
        }
        result.map_err(|_| JoinError)
    }
}

/// schedule a future on the current worker. it can capture local values such
/// as `Rc`. keep the returned [Task] alive or call [Task::detach].
///
/// # panics
///
/// panics outside [super::Runtime::block_on].
pub fn spawn<T: 'static>(future: impl Future<Output = T> + 'static) -> Task<T> {
    let local = current();
    let id = local.id();
    let signal = local.ready.signal(id);
    let cancelled = Rc::new(Cell::new(false));
    let (sender, receiver) = oneshot::channel();
    let future = Box::pin(async move {
        let _ = sender.send(future.await);
    });
    local
        .tasks
        .borrow_mut()
        .insert(id, Runnable { future, cancelled: cancelled.clone() });
    signal.wake_by_ref();
    Task { receiver, cancelled, signal: Some(signal) }
}

/// give other runnable tasks a turn before resuming this one.
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await
}
