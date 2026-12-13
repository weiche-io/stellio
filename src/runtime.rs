//! a worker-local executor. tasks, timers and relays share a single issuer.
//! ordinary futures are polled only in Rust, including on the BPF paths.
mod notify;
pub mod readiness;
mod relay;
mod task;
pub mod time;

pub use self::relay::relay;
pub use self::task::{Task, spawn, yield_now};

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use self::notify::{Clock, Ready};
use self::relay::Completion;
use self::task::Runnable;
use super::{Backend, MAX_RELAYS, Pool, Strategy, Window, pool};

thread_local! {
    static CURRENT: RefCell<Weak<Local>> = const { RefCell::new(Weak::new()) };
}

fn current() -> Rc<Local> {
    CURRENT.with_borrow(Weak::upgrade).expect("outside a stellio runtime")
}

struct Enter;

impl Drop for Enter {
    fn drop(&mut self) {
        CURRENT.set(Weak::new());
    }
}

struct Local {
    pool: RefCell<Pool<u64>>,
    waits: RefCell<readiness::Waits>,
    ready: Arc<Ready>,
    next: Cell<u64>,
    tasks: RefCell<HashMap<u64, Runnable>>,
    timers: RefCell<BTreeMap<(Instant, u64), Waker>>,
    admissions: RefCell<BTreeMap<u64, Waker>>,
    relays: RefCell<HashMap<u64, Completion>>,
}

impl Local {
    fn id(&self) -> u64 {
        // old wakers must never refer to a new task, timer or relay.
        let id = self.next.get();
        self.next.set(id.checked_add(1).expect("worker id space exhausted"));
        id
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.timers
            .borrow()
            .first_key_value()
            .map(|(&(deadline, _), _)| deadline)
    }

    fn expire(&self) {
        let now = Instant::now();
        // expedited timers bypass a burst of new connections. reserve at
        // least half the small task budget for ordinary FIFO progress.
        if self.next_deadline().is_some_and(|t| t <= now) {
            self.ready.prioritize(|| {
                for _ in 0..4 {
                    let mut timers = self.timers.borrow_mut();
                    if !timers.first_key_value().is_some_and(|(&(t, _), _)| t <= now) {
                        break;
                    }
                    let (_, waker) = timers.pop_first().unwrap();
                    drop(timers);
                    waker.wake();
                }
            });
        }
    }
}

/// one thread and one ring. construct the worker on its issuing thread.
/// spawned tasks persist between calls to block_on and stop on runtime drop.
///
/// ```no_run
/// use stellio::{Runtime, spawn, time::sleep};
/// use std::time::Duration;
/// let mut worker = Runtime::new()?;
/// let answer = worker.block_on(async {
///     let job = spawn(async {
///         sleep(Duration::from_millis(1)).await;
///         42
///     });
///     job.await
/// })??;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Runtime {
    local: Rc<Local>,
    clock: Clock,
    capacity: usize,
}

impl Runtime {
    /// use the unprivileged splice path unless a strategy is requested.
    pub fn new() -> io::Result<Self> {
        Self::with_strategy(Strategy::Splice(Backend::User, Window::Small), MAX_RELAYS)
    }

    /// fix one strategy for this worker. BPF setup errors reach the caller.
    pub fn with_strategy(strategy: Strategy, capacity: usize) -> io::Result<Self> {
        let pool = RefCell::new(strategy.pool(capacity)?);
        let ready = Ready::new()?;
        let clock = Clock::new(&ready)?;
        let local = Rc::new(Local {
            pool,
            waits: RefCell::default(),
            ready,
            next: Cell::default(),
            tasks: RefCell::default(),
            timers: RefCell::default(),
            admissions: RefCell::default(),
            relays: RefCell::default(),
        });
        Ok(Self { local, clock, capacity })
    }

    /// change a compatible tuning between runs while no relay is active.
    /// reuse the same ring, including any locked buffer descriptor pages.
    pub fn retune(&mut self, strategy: Strategy) -> io::Result<()> {
        self.local.pool.borrow_mut().retune(strategy)
    }

    /// drive a borrowed root together with local tasks. the outer result
    /// reports ring or timer failures. user errors remain in the output.
    pub fn block_on<F: Future>(&mut self, root: F) -> io::Result<F::Output> {
        // a nested driver would park the issuer of its parent's requests.
        if CURRENT.with_borrow(Weak::upgrade).is_some() {
            return Err(io::Error::other("nested stellio runtime"));
        }
        let local = &self.local;
        CURRENT.set(Rc::downgrade(local));
        let _enter = Enter;
        let mut root = pin!(root);
        let root_id = local.id();
        local.ready.signal(root_id).wake();

        loop {
            // a self-waking task cannot monopolize the ring or defer timers.
            local.expire();
            for polls in 0..64 {
                // head back to the kernel sooner when a deadline is close.
                if polls == 8 && notify::urgent(local.next_deadline()) {
                    break;
                }
                let Some(signal) = local.ready.pop() else { break };
                let id = signal.id;
                let waker = Waker::from(signal);
                if id == root_id {
                    if let Poll::Ready(output) =
                        root.as_mut().poll(&mut Context::from_waker(&waker))
                    {
                        return Ok(output);
                    }
                } else {
                    // release the table borrow before polling, spawning or dropping.
                    let task = local.tasks.borrow_mut().remove(&id);
                    if let Some(mut task) = task
                        && task.poll(&waker).is_pending()
                    {
                        local.tasks.borrow_mut().insert(id, task);
                    }
                }
            }

            let next = local.next_deadline();
            let more = local.waits.borrow_mut().prepare(&mut self.clock.control);
            let active = local.pool.borrow().available() < self.capacity
                || self.clock.control.count > 0;
            if !local.ready.prepare(active, more) {
                continue;
            }
            self.clock.arm(next)?;
            let result =
                pool::turn(&mut local.pool.borrow_mut(), &mut self.clock.control);
            local.ready.resume();
            if let Some((id, report)) = result? {
                local.complete(id, report);
            }
            let wake = local.waits.borrow_mut().finish(&self.clock.control)?;
            if let Some(waker) = wake {
                waker.wake();
            }
            self.clock.consume()?;
        }
    }
}
