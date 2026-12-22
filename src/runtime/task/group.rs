//! worker-local children with one owner and one completion waiter.
use super::{Local, Runnable, abort, current, schedule};
use slab::Slab;
use std::{
    cell::{Cell, RefCell},
    future::poll_fn,
    rc::{Rc, Weak},
    task::{Poll, Waker},
};

/// a set of local tasks owned by one scope. completed children leave immediately.
///
/// dropping the group requests cancellation of all remaining children. use
/// [Self::cancel] to also wait for their futures to be dropped. a child panic
/// unwinds the runtime just like a task started with [super::spawn].
///
/// ```no_run
/// # async fn example() {
/// let group = stellio::TaskGroup::new();
/// group.spawn(async { stellio::yield_now().await });
/// group.join().await;
/// # }
/// ```
#[must_use = "dropping the group cancels its children"]
pub struct TaskGroup(Rc<State>);

/// a weak submission handle for callbacks that must not keep a scope alive.
#[derive(Clone)]
pub struct TaskSpawner(Weak<State>);

struct State {
    owner: Weak<Local>,
    children: RefCell<Slab<Weak<Runnable>>>,
    closed: Cell<bool>,
    waiter: Cell<Option<Waker>>,
}

// retiring the guard removes a child even on cancellation before its first poll.
struct Member {
    group: Weak<State>,
    slot: usize,
}

impl Drop for Member {
    fn drop(&mut self) {
        let Some(group) = self.group.upgrade() else { return };
        let mut children = group.children.borrow_mut();
        children.remove(self.slot);
        if children.is_empty() {
            drop(children);
            if let Some(waiter) = group.waiter.take() {
                waiter.wake();
            }
        }
    }
}

impl State {
    fn spawn(self: &Rc<Self>, future: impl Future<Output = ()> + 'static) {
        let local = current();
        // a different issuer cannot drive these children during join.
        assert_eq!(self.owner.as_ptr(), Rc::as_ptr(&local), "foreign task group");
        let slot = self.children.borrow_mut().insert(Weak::new());
        let member = Member { group: Rc::downgrade(self), slot };
        let child = schedule(
            &local,
            Box::pin(async move {
                let _member = member;
                future.await;
            }),
        );
        // scheduling queues the first poll and never runs the child inline.
        self.children.borrow_mut()[slot] = child;
    }

    fn abort_all(&self) {
        self.closed.set(true);
        for (_, child) in self.children.borrow().iter() {
            abort(child);
        }
    }
}

impl TaskGroup {
    /// create a group on the current runtime.
    ///
    /// # panics
    ///
    /// panics outside a running Stellio worker.
    pub fn new() -> Self {
        Self(Rc::new(State {
            owner: Rc::downgrade(&current()),
            children: RefCell::default(),
            closed: Cell::new(false),
            waiter: Cell::default(),
        }))
    }

    /// start a child on this group's worker without allocating a result channel.
    ///
    /// # panics
    ///
    /// panics outside the owning worker.
    pub fn spawn(&self, future: impl Future<Output = ()> + 'static) {
        self.0.spawn(future);
    }

    /// allow callbacks to submit children until shutdown begins.
    pub fn spawner(&self) -> TaskSpawner {
        TaskSpawner(Rc::downgrade(&self.0))
    }

    /// stop admissions and wait for all children. dropping this wait cancels them.
    ///
    /// # panics
    ///
    /// panics if polled with live children outside the owning worker.
    pub async fn join(self) {
        self.0.closed.set(true);
        poll_fn(|cx| {
            if self.0.children.borrow().is_empty() {
                return Poll::Ready(());
            }
            // never park a foreign worker on a queue it cannot drive.
            assert_eq!(
                self.0.owner.as_ptr(),
                Rc::as_ptr(&current()),
                "foreign task group"
            );
            self.0.waiter.set(Some(cx.waker().clone()));
            Poll::Pending
        })
        .await;
    }

    /// request cancellation and wait until every child future has been dropped.
    /// like [Self::join], this must run on the owning worker.
    pub async fn cancel(self) {
        self.0.abort_all();
        self.join().await;
    }
}

impl Default for TaskGroup {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for TaskGroup {
    fn drop(&mut self) {
        self.0.abort_all();
    }
}

impl TaskSpawner {
    /// drop the future and return false if the group or worker has closed.
    ///
    /// # panics
    ///
    /// panics for a live group outside its owning worker.
    pub fn spawn(&self, future: impl Future<Output = ()> + 'static) -> bool {
        let Some(group) = self.0.upgrade() else { return false };
        // an external group handle can outlive its runtime.
        if group.closed.get() || group.owner.strong_count() == 0 {
            return false;
        }
        group.spawn(future);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{Runtime, time::timeout, yield_now};
    use super::*;
    use std::{future::pending, io, time::Duration};

    struct Guard(Rc<Cell<usize>>);

    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn group_reaps_children_and_closes_weak_admission() -> io::Result<()> {
        Runtime::with_capacity(1)?.block_on(async {
            let group = TaskGroup::new();
            let spawner = group.spawner();
            for _ in 0..32 {
                group.spawn(async {});
                yield_now().await;
                // completed children must not accumulate on a long-lived listener.
                assert!(group.0.children.borrow().is_empty());
            }
            let gate = Rc::new(Cell::new(0));
            let observed = gate.clone();
            assert!(spawner.spawn(async move {
                yield_now().await;
                observed.set(1);
            }));
            let mut join = std::pin::pin!(group.join());
            // a callback cannot add work after the owner starts draining.
            assert!(futures::poll!(&mut join).is_pending());
            assert!(!spawner.spawn(async { panic!("late admission") }));
            join.await;
            assert_eq!(gate.get(), 1);
            assert!(!spawner.spawn(async { panic!("dead owner") }));
        })
    }

    #[test]
    fn cancellation_waits_for_parked_and_unpolled_children() -> io::Result<()> {
        Runtime::with_capacity(1)?.block_on(async {
            let dropped = Rc::new(Cell::new(0));
            let group = TaskGroup::new();
            let first = Guard(dropped.clone());
            group.spawn(async move {
                let _guard = first;
                pending::<()>().await;
            });
            yield_now().await;
            let second = Guard(dropped.clone());
            group.spawn(async move {
                drop(second);
                panic!("cancelled before first poll");
            });
            group.cancel().await;
            // both payloads must be gone when cancellation returns.
            assert_eq!(dropped.get(), 2);
        })
    }

    #[test]
    fn shutdown_retires_children_before_the_group_owner() -> io::Result<()> {
        let mut runtime = Runtime::with_capacity(1)?;
        let dropped = Rc::new(Cell::new(0));
        let group = runtime.block_on(async {
            let group = TaskGroup::new();
            let guard = Guard(dropped.clone());
            group.spawn(async move {
                let _guard = guard;
                pending::<()>().await;
            });
            group
        })?;
        runtime.shutdown()?;
        // a callback may still have a live group but no worker to run it.
        assert!(!group.spawner().spawn(async {}));
        assert_eq!(dropped.get(), 1);
        futures::executor::block_on(group.join());
        Ok(())
    }

    #[test]
    fn timed_out_join_cancels_the_remaining_children() -> io::Result<()> {
        Runtime::with_capacity(1)?.block_on(async {
            let group = TaskGroup::new();
            let spawner = group.spawner();
            let dropped = Rc::new(Cell::new(0));
            let guard = Guard(dropped.clone());
            group.spawn(async move {
                let _guard = guard;
                pending::<()>().await;
            });
            let result = timeout(Duration::from_millis(5), group.join()).await;
            // an abandoned join must close admission and wake the parked child.
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            assert!(!spawner.spawn(async {}));
            yield_now().await;
            assert_eq!(dropped.get(), 1);
        })
    }
}
