//! only the signal crosses threads. even a detached future stays local.
mod group;
pub use group::{TaskGroup, TaskSpawner};

use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fmt;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll};

use futures_channel::oneshot;
use slab::Slab;

use super::{Local, current, notify::Registration};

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

struct Runnable {
    future: RefCell<Pin<Box<dyn Future<Output = ()>>>>,
    cancelled: Cell<bool>,
    registration: Registration,
}

#[derive(Default)]
pub struct Tasks(RefCell<Slab<Rc<Runnable>>>);

impl Tasks {
    pub fn poll(&self, slot: usize, id: u64) {
        // a poll or destructor can spawn and grow the slab. keep just the
        // runnable alive across user code and leave its slot occupied.
        // a stale wake can also arrive after the task has left the slab.
        let Some(task) = self.0.borrow().get(slot).cloned() else { return };
        let Some(mut cx) = task.registration.context(id) else { return };
        let mut retire = Retire { tasks: self, slot: Some(slot) };
        if !task.cancelled.get()
            && task.future.borrow_mut().as_mut().poll(&mut cx).is_pending()
        {
            retire.slot = None;
        }
    }
}

// release the slot on completion, cancellation or unwinding from poll.
// the local Rc outlives this guard so no future drops under a slab borrow.
struct Retire<'a> {
    tasks: &'a Tasks,
    slot: Option<usize>,
}

impl Drop for Retire<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            self.tasks.0.borrow_mut().remove(slot);
        }
    }
}

/// the result of a local future scheduled by [spawn].
///
/// await the task to get its output or a [JoinError]. dropping a pending task
/// requests cancellation. use [Task::detach] to let it run independently.
#[must_use = "await the task or explicitly detach it"]
pub struct Task<T> {
    receiver: oneshot::Receiver<T>,
    runnable: Weak<Runnable>,
}

impl<T> Task<T> {
    /// request cancellation on the worker. await the task to wait for the
    /// future to be dropped. an already completed task keeps its result.
    pub fn abort(&self) {
        abort(&self.runnable);
    }

    /// discard the result and let the worker keep polling the future.
    /// the task still needs the runtime to be driven by [super::Runtime::block_on].
    pub fn detach(mut self) {
        self.runnable = Weak::new();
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
            self.runnable = Weak::new();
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
    let (sender, receiver) = oneshot::channel();
    let future = Box::pin(async move {
        let _ = sender.send(future.await);
    });
    Task { receiver, runnable: schedule(&local, future) }
}

fn abort(runnable: &Weak<Runnable>) {
    if let Some(task) = runnable.upgrade() {
        task.cancelled.set(true);
        task.registration.waker.wake_by_ref();
    }
}

// group children report retirement directly and need no result channel.
fn schedule(local: &Local, future: Pin<Box<dyn Future<Output = ()>>>) -> Weak<Runnable> {
    let mut tasks = local.tasks.0.borrow_mut();
    let entry = tasks.vacant_entry();
    let registration = local.ready.schedule(local.id(), Some(entry.key()));
    let runnable = entry.insert(Rc::new(Runnable {
        future: RefCell::new(future),
        cancelled: Cell::new(false),
        registration,
    }));
    Rc::downgrade(runnable)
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
