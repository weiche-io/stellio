//! a worker-local executor. tasks, timers and relays share a single `io_uring` ring.
//! ordinary futures are polled only in Rust, including on the BPF paths.
mod capacity;
pub mod datagram;
pub use capacity::{Capacity, Handle, Pressure, RelayPermit, RuntimeState, Telemetry};
mod notify;
mod pressure;

pub mod operation;
mod relay;
pub mod request;
mod slots;
pub mod socket;
mod task;
#[cfg(test)]
mod tests;
pub mod time;

pub use self::relay::{Admission, Relay, relay};
pub use self::task::{JoinError, Task, TaskGroup, TaskSpawner, spawn, yield_now};

use self::slots::Slots;
use std::cell::{Cell, RefCell};
use std::io;
use std::pin::{Pin, pin};
use std::rc::{Rc, Weak};
use std::task::Poll;
use std::time::Instant;

use self::notify::{Clock, Ready};
use self::relay::Completion;
use self::task::Tasks;
use super::{Control, Driver, MAX_RELAYS, UDP_TAG, driver, pool::Pool};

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
    waits: RefCell<operation::Waits>,
    ready: Ready,
    next: Cell<u64>,
    tasks: Tasks,
    timers: RefCell<time::Timers>,
    relays: RefCell<Slots<Completion>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.retire();
    }
}

impl Worker {
    fn retire(&self) {
        let _ = self.retire_until(super::uring::retirement_deadline());
    }

    fn retire_until(&self, deadline: Instant) -> io::Result<()> {
        let mut pool = self.local.pool.borrow_mut();
        if let Ok((fd, _)) = pool.udp() {
            self.local.waits.borrow_mut().quiesce(
                fd,
                self.clock.control.events(),
                deadline,
            );
        }
        pool.retire(deadline)
    }
}

impl Local {
    fn id(&self) -> u64 {
        // old wakers must never refer to a new task, timer or relay.
        let id = self.next.get();
        self.next.set(id.checked_add(1).expect("worker id space exhausted"));
        id
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.timers.borrow().next_deadline()
    }

    fn expire(&self) {
        let Some(deadline) = self.next_deadline() else { return };
        let now = Instant::now();
        // expedited timers bypass a burst of new connections. reserve at
        // least half the small task budget for ordinary FIFO progress.
        if deadline <= now {
            self.ready.prioritize(|| {
                for _ in 0..Budget::URGENT.tasks / 2 {
                    // a waker can drop another timer. release the borrow first.
                    let Some(waker) = self.timers.borrow_mut().pop_due(now) else {
                        break;
                    };
                    waker.wake();
                }
            });
        }
    }
}

/// a single-threaded `io_uring` runtime. construct it on the thread that will
/// drive it. spawned tasks persist between calls to [Runtime::block_on] and
/// are cancelled on shutdown or a fatal driver error.
///
/// dropping the runtime drives cancellation of outstanding socket
/// requests without polling tasks. the drain has a one-second deadline.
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
    handle: Handle,
    worker: Option<Worker>,
}

struct Worker {
    local: Rc<Local>,
    clock: Clock,
    monitor: pressure::Monitor,
}

// a drain error or a panic in a task destructor must not strand handles
// in Draining after the runtime has relinquished its worker.
struct Shutdown<'a> {
    handle: &'a Handle,
    outcome: RuntimeState,
}

impl Drop for Shutdown<'_> {
    fn drop(&mut self) {
        self.handle.set_state(self.outcome);
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// startup policy for one worker. obtain it with [Runtime::builder].
#[derive(Clone, Copy, Debug)]
pub struct Builder {
    capacity: usize,
    driver: Driver,
    fallback: bool,
}

impl Builder {
    /// set the maximum number of simultaneous relays, from one to [MAX_RELAYS].
    pub fn capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// try this driver first, falling back to [Driver::Splice] on setup failure.
    pub fn prefer(mut self, driver: Driver) -> Self {
        self.driver = driver;
        self.fallback = true;
        self
    }

    /// require this driver. return its setup error instead of falling back.
    pub fn driver(mut self, driver: Driver) -> Self {
        self.driver = driver;
        self.fallback = false;
        self
    }

    /// open the worker on the calling thread.
    pub fn build(self) -> io::Result<Runtime> {
        let selected = driver::open(self.capacity, self.driver, self.fallback)?;
        let handle = Handle::new(self.capacity, selected.driver, selected.setup_error);
        let pool = Pool::new(self.capacity, selected.backend);
        let ready = Ready::new()?;
        let clock = Clock::new(&ready)?;
        let local = Rc::new(Local {
            pool: RefCell::new(pool),
            handle: handle.clone(),
            waits: RefCell::default(),
            ready,
            next: Cell::default(),
            tasks: Tasks::default(),
            timers: RefCell::default(),
            relays: RefCell::default(),
        });
        let worker = Worker {
            local,
            clock,
            monitor: pressure::Monitor::default(),
        };
        Ok(Runtime { handle, worker: Some(worker) })
    }
}

impl Runtime {
    /// prefer [Driver::Multishot] with a [Driver::Splice] fallback and [MAX_RELAYS] slots.
    pub fn builder() -> Builder {
        Builder {
            capacity: MAX_RELAYS,
            driver: Driver::Multishot,
            fallback: true,
        }
    }

    /// open a worker with the default policy.
    pub fn new() -> io::Result<Self> {
        Self::builder().build()
    }

    /// open a worker with the default driver policy and a custom capacity.
    pub fn with_capacity(capacity: usize) -> io::Result<Self> {
        Self::builder().capacity(capacity).build()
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
    /// assert_eq!(handle.capacity().available(), 1);
    /// # Ok(()) }
    /// ```
    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }

    /// stop accepting work and release the worker without polling user tasks.
    /// share one second of kernel wait time across drain and forced cancellation.
    /// a failed drain retires the ring and returns the error. repeated clean
    /// shutdowns succeed.
    pub fn shutdown(&mut self) -> io::Result<()> {
        // a failed issuer must never re-enter its ring or become closed.
        let Some(mut worker) = self.worker.take() else {
            return match self.handle.state() {
                RuntimeState::Failed => Err(io::ErrorKind::BrokenPipe.into()),
                _ => Ok(()),
            };
        };
        self.handle.set_state(RuntimeState::Draining);
        let mut shutdown = Shutdown {
            handle: &self.handle,
            outcome: RuntimeState::Failed,
        };
        let deadline = super::uring::retirement_deadline();
        let drained = worker.drain(deadline);
        let retired = worker.retire_until(deadline);
        drained.and(retired)?;
        drop(worker);
        shutdown.outcome = RuntimeState::Closed;
        Ok(())
    }

    /// drive a borrowed root together with local tasks. the outer result
    /// reports ring or timer failures. user errors remain in the output.
    /// a fatal driver error stops this worker. later calls after failure or
    /// shutdown return [io::ErrorKind::BrokenPipe] without polling the root.
    pub fn block_on<F: Future>(&mut self, root: F) -> io::Result<F::Output> {
        // a nested driver would park the issuer of its parent's requests.
        if CURRENT.with_borrow(Weak::upgrade).is_some() {
            return Err(io::Error::other("nested stellio runtime"));
        }
        // a stopped runtime retains only its handle for diagnostics.
        let worker = self.worker.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        CURRENT.set(Rc::downgrade(&worker.local));
        // keep the issuer context alive through root destruction on failure.
        let retired;
        let _enter = Enter;
        let root = pin!(root);
        let result = worker.drive(root);
        if result.is_err() {
            // close remote admission before retiring any descriptors or guards.
            self.handle.set_state(RuntimeState::Failed);
            retired = self.worker.take().unwrap();
            retired.retire();
        }
        result
    }
}

// a duplex start is one admission regardless of how many SQEs or BPF
// callbacks it takes. poll commands have their own fixed array bound.
#[derive(Clone, Copy)]
struct Budget {
    tasks: usize,
    starts: usize,
    cqes: u32,
    events: u32,
}

impl Budget {
    const NORMAL: Self = Self { tasks: 64, starts: 8, cqes: 128, events: 16 };
    const URGENT: Self = Self { tasks: 8, starts: 4, cqes: 24, events: 8 };

    fn urgent(next: Option<Instant>) -> bool {
        next.is_some_and(|t| {
            t.saturating_duration_since(Instant::now())
                <= std::time::Duration::from_millis(2)
        })
    }

    fn for_deadline(next: Option<Instant>) -> Self {
        if Self::urgent(next) { Self::URGENT } else { Self::NORMAL }
    }
}

impl Control {
    /// start a fresh event batch and build the shared submission stack.
    /// shutdown submits only cancellations, preserving the same FIFO order.
    fn prepare(
        &mut self,
        streams: &mut datagram::Streams,
        waits: Option<&mut operation::Waits>,
    ) -> (bool, bool) {
        self.received = 0;
        self.count = 0;
        let (udp, backlog) = streams.prepare(self);
        let more = waits.is_some_and(|waits| waits.prepare(self));
        // both drivers pop from the end. reverse once after all producers append.
        self.polls[..self.count as usize].reverse();
        (udp, more || backlog)
    }
}

impl Worker {
    fn drive<F: Future>(&mut self, mut root: Pin<&mut F>) -> io::Result<F::Output> {
        let local = &self.local;
        self.monitor.reset(&mut self.clock.control.probe);
        let root_task = local.ready.schedule(local.id(), None);

        loop {
            // a self-waking task cannot monopolize the ring or defer timers.
            local.expire();
            for polls in 0..Budget::NORMAL.tasks {
                // head back to the kernel sooner when a deadline is close.
                if polls == Budget::URGENT.tasks && Budget::urgent(local.next_deadline())
                {
                    break;
                }
                let Some((key, queued, pending)) = local.ready.pop() else { break };
                self.monitor.poll(queued, pending);
                if let Some(slot) = key.slot {
                    local.tasks.poll(slot, key.id);
                } else if let Some(mut cx) = root_task.context(key.id)
                    && let Poll::Ready(output) = root.as_mut().poll(&mut cx)
                {
                    self.monitor.publish(&local.handle, Instant::now());
                    return Ok(output);
                }
            }

            let next = self.monitor.update(&local.handle, local.next_deadline());
            let budget = Budget::for_deadline(next);
            let (active, more) = {
                let mut pool = local.pool.borrow_mut();
                let mut waits = local.waits.borrow_mut();
                let (udp, more) =
                    self.clock.control.prepare(&mut pool.streams, Some(&mut waits));
                let active = udp || pool.running() != 0 || waits.active();
                // unstarted relays cannot generate a CQE to wake a sleeping worker.
                (active, more || pool.has_backlog(budget.starts))
            };
            let Some(turn) = local.ready.prepare(active, more) else {
                continue;
            };
            self.clock.arm(next, turn.nonblocking(), budget)?;
            let begin = Instant::now();
            self.monitor.begin(&mut self.clock.control.probe, begin);
            let result =
                local.pool.borrow_mut().turn(&mut self.clock.control, budget.starts);
            drop(turn);
            let result = result?;
            self.monitor.finish(&self.clock.control.probe, begin, Instant::now());
            if let Some((id, report)) = result {
                local.complete(id, report);
            }
            for &event in self.clock.control.events() {
                if event.tag & UDP_TAG != 0 {
                    local.receive(event)?;
                } else {
                    // release the table borrow before running guards or wakers.
                    let (wake, retired) = local.waits.borrow_mut().finish(event)?;
                    drop(retired);
                    if let Some(waker) = wake {
                        waker.wake();
                    }
                }
            }
            self.clock.consume()?;
        }
    }
}
