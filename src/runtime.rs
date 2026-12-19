//! a worker-local executor. tasks, timers and relays share a single `io_uring` ring.
//! ordinary futures are polled only in Rust, including on the BPF paths.
mod capacity;
pub mod datagram;
pub use capacity::{Handle, Pressure, RelayPermit};
mod notify;
mod pressure;

pub mod readiness;
mod relay;
mod task;
pub mod time;

pub use self::relay::{Admission, relay};
pub use self::task::{JoinError, Task, spawn, yield_now};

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
use super::{Driver, MAX_RELAYS, pool::Pool};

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
    pool: RefCell<Pool>,
    handle: Handle,
    waits: RefCell<readiness::Waits>,
    ready: Arc<Ready>,
    next: Cell<u64>,
    tasks: RefCell<HashMap<u64, Runnable>>,
    timers: RefCell<BTreeMap<(Instant, u64), Waker>>,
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

/// a single-threaded `io_uring` runtime. construct it on the thread that will
/// drive it. spawned tasks persist between calls to [Runtime::block_on] and
/// are cancelled when the runtime is dropped.
///
/// dropping the runtime drives cancellation of outstanding multishot UDP
/// receives without polling tasks. the drain has a one-second deadline.
/// for an explicit port handoff, await [super::net::MultishotUdp::close]
/// while the runtime is still running.
///
/// ```no_run
/// use stellio::{Runtime, spawn, time::sleep};
/// use std::time::Duration;
///
/// let mut rt = Runtime::new()?;
/// let answer = rt.block_on(async {
///     let job = spawn(async {
///         sleep(Duration::from_millis(1)).await;
///         42
///     });
///     job.await
/// })??;
/// assert_eq!(answer, 42);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Runtime {
    local: Rc<Local>,
    clock: Clock,
    monitor: pressure::Monitor,
    capacity: usize,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        self.local.handle.close();
        // keep the clock and the issuer alive until the kernel releases UDP
        // listeners. pool retirement still cancels requests on a broken ring.
        let _ = self.drain_udp();
    }
}

impl Runtime {
    /// create a runtime with the default relay capacity ([MAX_RELAYS]).
    /// prefers [Driver::Multishot] and falls back to [Driver::Splice] if
    /// BPF `io_uring` ops are unavailable.
    pub fn new() -> io::Result<Self> {
        Self::with_capacity(MAX_RELAYS)
    }

    /// create a runtime with a custom maximum number of concurrent relays.
    /// `capacity` must be between one and [MAX_RELAYS], inclusive.
    pub fn with_capacity(capacity: usize) -> io::Result<Self> {
        Self::build(capacity, None)
    }

    /// create a runtime as worker `index` in a pool of `workers`, spreading
    /// backend drivers across workers at startup.
    ///
    /// call this once on each worker thread with a zero-based index less than
    /// `workers`. the caller creates the threads. each worker has its own
    /// `capacity` as in [Self::with_capacity].
    pub fn for_worker(capacity: usize, index: usize, workers: usize) -> io::Result<Self> {
        // an out-of-range index would publish a role for the wrong slot.
        if index >= workers {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Self::build(capacity, (workers > 1).then_some(index))
    }

    /// return a shareable handle to this runtime for cross-thread slot
    /// reservation and load inspection.
    ///
    /// ```
    /// use stellio::{Handle, Runtime};
    ///
    /// # fn main() -> std::io::Result<()> {
    /// let mut runtime = Runtime::with_capacity(1)?;
    /// let handle = runtime.handle();
    /// let permit = handle.try_reserve().unwrap();
    /// runtime.block_on(async {
    ///     // both handles draw from the same slot budget.
    ///     assert!(Handle::current().try_reserve().is_none());
    /// })?;
    /// drop(permit);
    /// assert_eq!(handle.pressure().available(), 1);
    /// # Ok(()) }
    /// ```
    pub fn handle(&self) -> Handle {
        self.local.handle.clone()
    }

    fn build(capacity: usize, index: Option<usize>) -> io::Result<Self> {
        let fallback = Driver::Splice;
        let driver = match index.map(|i| i % 4) {
            None | Some(0 | 2) => Driver::Multishot,
            Some(1) => Driver::BpfSplice,
            _ => fallback,
        };
        let (pool, setup_error) = match Pool::new(driver, capacity) {
            Err(e) if driver != fallback => (Pool::new(fallback, capacity)?, Some(e)),
            other => (other?, None),
        };
        let handle = Handle::new(capacity, pool.driver, setup_error);
        let ready = Ready::new()?;
        let clock = Clock::new(&ready)?;
        let local = Rc::new(Local {
            pool: RefCell::new(pool),
            handle,
            waits: RefCell::default(),
            ready,
            next: Cell::default(),
            tasks: RefCell::default(),
            timers: RefCell::default(),
            relays: RefCell::default(),
        });
        Ok(Self {
            local,
            clock,
            capacity,
            monitor: pressure::Monitor::default(),
        })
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
        self.monitor.reset(&mut self.clock.control.probe);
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
                let Some((signal, queued, pending)) = local.ready.pop() else { break };
                self.monitor.poll(queued, pending);
                let id = signal.id;
                let waker = Waker::from(signal);
                if id == root_id {
                    if let Poll::Ready(output) =
                        root.as_mut().poll(&mut Context::from_waker(&waker))
                    {
                        self.monitor.publish(&local.handle, Instant::now());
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

            let next = self.monitor.update(&local.handle, local.next_deadline());
            let (udp, backlog) =
                local.pool.borrow_mut().streams.prepare(&mut self.clock.control);
            let more =
                local.waits.borrow_mut().prepare(&mut self.clock.control) || backlog;
            let active = udp
                || local.pool.borrow().available() < self.capacity
                || local.waits.borrow().active();
            if !local.ready.prepare(active, more) {
                continue;
            }
            self.clock.arm(next)?;
            let begin = Instant::now();
            self.monitor.begin(&mut self.clock.control.probe, begin);
            let result = local.pool.borrow_mut().turn(&mut self.clock.control);
            local.ready.resume();
            let result = result?;
            self.monitor
                .finish(&mut self.clock.control.probe, begin, Instant::now());
            if let Some((id, report)) = result {
                local.complete(id, report);
            }
            for &packet in
                &self.clock.control.packets[..self.clock.control.received as usize]
            {
                local.receive(packet)?;
            }
            let (wake, retired) = local.waits.borrow_mut().finish(&self.clock.control)?;
            drop(retired);
            if let Some(waker) = wake {
                waker.wake();
            }
            self.clock.consume()?;
        }
    }
}
