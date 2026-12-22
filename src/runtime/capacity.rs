//! one reservation ledger shared by all handles to a runtime. a reservation covers
//! handoff, upstream setup and kernel drain. telemetry never changes its hard limit.
use super::{super::Driver, pressure::Sample};
use asyncband::semaphore::Semaphore;
use std::sync::{
    Arc, Mutex,
    atomic::{
        AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};

/// reserve TCP relay slots and inspect a [runtime](super::Runtime) from any thread.
///
/// obtain a handle with [super::Runtime::handle] or [Handle::current]. clones
/// share one capacity limit. keeping a handle does not keep the runtime alive.
#[derive(Clone)]
pub struct Handle(Arc<State>);

struct State {
    capacity: usize,
    driver: Driver,
    setup_error: Option<std::io::Error>,
    slots: Semaphore,
    limit: AtomicUsize,
    running: AtomicUsize,
    // outside the reservation path. publish one consistent snapshot per window.
    sample: Mutex<Sample>,
}

/// advisory load and ring telemetry snapshot from [Handle::pressure].
/// only a successful reservation from [Handle::try_reserve] guarantees a slot.
/// the sampled `ready`, `delay_us` and `stalled` fields are absent before
/// the first observation and when the sample is more than two seconds old.
#[derive(Clone, Copy, Debug)]
pub struct Pressure {
    /// physical relay slots configured on the ring.
    pub capacity: usize,
    /// current admission ceiling. zero after runtime drop.
    pub limit: usize,
    /// slots assigned to waiters, held by callers, running or draining.
    pub reserved: usize,
    /// active relays awaiting their final completion. zero after runtime drop.
    pub running: usize,
    /// peak number of tasks queued behind a polled task.
    pub ready: Option<usize>,
    /// peak wake-to-poll delay during the observation interval, in microseconds.
    pub delay_us: Option<usize>,
    /// relays waiting on at least one blocked write direction.
    pub stalled: Option<usize>,
    /// age of the last observation in milliseconds, absent until first publication.
    pub sample_age_ms: Option<u64>,
    /// successful payload completions since worker creation.
    pub data_cqes: u64,
    /// subset already visible at the previous return to Rust.
    pub carried_cqes: u64,
    /// subset already visible two returns ago.
    pub twice_cqes: u64,
    /// cumulative lower bound on queue waiting across turn boundaries, in nanoseconds.
    pub queue_wait_floor_ns: u64,
    /// active TCP relay backend on this worker.
    pub driver: Driver,
    /// whether the preferred driver failed during setup and fell back to splice.
    pub fallback: bool,
}

impl Pressure {
    /// remaining slots available for reservation.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.reserved)
    }
}

/// one TCP relay slot reserved by [Handle::try_reserve].
///
/// you can send the permit to another thread. start the relay on the runtime
/// that issued it. use [Self::connect] and [Self::write_all] to keep the
/// reservation through upstream setup, then pass both streams to [Self::relay].
///
/// dropping an unused permit releases the slot. if you cancel a submitted
/// operation, the slot stays reserved until the worker reaps its last completion.
pub struct RelayPermit {
    owner: Handle,
    guard: Option<Box<dyn Send>>,
}

impl RelayPermit {
    /// keep an application resource alive through cancellation and kernel drain.
    pub fn holding(mut self, guard: impl Send + 'static) -> Self {
        self.guard = Some(Box::new((self.guard.take(), guard)));
        self
    }

    pub(super) fn belongs_to(&self, handle: &Handle) -> bool {
        Arc::ptr_eq(&self.owner.0, &handle.0)
    }
}

impl Drop for RelayPermit {
    fn drop(&mut self) {
        self.owner.0.slots.release(1);
    }
}

impl Handle {
    /// return a handle to the [super::Runtime] driving the current thread.
    ///
    /// # panics
    ///
    /// panics if called outside [super::Runtime::block_on].
    pub fn current() -> Self {
        super::current().handle.clone()
    }

    pub(super) fn new(
        capacity: usize,
        driver: Driver,
        setup_error: Option<std::io::Error>,
    ) -> Self {
        Self(Arc::new(State {
            capacity,
            driver,
            setup_error,
            slots: Semaphore::new(capacity),
            limit: capacity.into(),
            running: 0.into(),
            sample: Mutex::default(),
        }))
    }

    /// reserve one relay slot without waiting.
    /// returns `None` if all slots are reserved or the runtime has been dropped.
    /// a slot assigned to a queued relay is already reserved before it wakes.
    #[inline]
    pub fn try_reserve(&self) -> Option<RelayPermit> {
        // probes through a stale handle must not inflate the draining count.
        if self.0.limit.load(Acquire) == 0 {
            return None;
        }
        let slot = self.0.slots.try_acquire(1)?;
        // shutdown may have raced the acquisition of a newly returned slot.
        if self.0.limit.load(Acquire) == 0 {
            return None;
        }
        // the handle keeps the semaphore alive. transfer the release to
        // RelayPermit without a second Arc for an owned semaphore guard.
        slot.forget();
        Some(RelayPermit { owner: self.clone(), guard: None })
    }

    // only the issuer waits. dropping the acquire future returns even a
    // slot assigned by a remote thread just before cancellation.
    pub(super) async fn reserve(self) -> RelayPermit {
        self.0.slots.acquire(1).await.forget();
        RelayPermit { owner: self, guard: None }
    }

    /// initial setup failure when the runtime had to fall back to [Driver::Splice].
    pub fn setup_error(&self) -> Option<&std::io::Error> {
        self.0.setup_error.as_ref()
    }

    /// read an advisory load and telemetry snapshot for this runtime.
    pub fn pressure(&self) -> Pressure {
        let s = &self.0;
        let sample = *s.sample.lock().unwrap();
        let fresh = sample.fresh();
        Pressure {
            capacity: s.capacity,
            limit: s.limit.load(Acquire),
            reserved: s.capacity - s.slots.available_permits(),
            running: s.running.load(Relaxed),
            ready: fresh.then_some(sample.ready),
            delay_us: fresh.then_some(sample.delay_us),
            stalled: fresh.then_some(sample.stalled),
            sample_age_ms: sample.at.map(|at| at.elapsed().as_millis() as u64),
            data_cqes: sample.data,
            carried_cqes: sample.carried,
            twice_cqes: sample.twice,
            queue_wait_floor_ns: sample.floor_ns,
            driver: s.driver,
            fallback: s.setup_error.is_some(),
        }
    }

    pub(super) fn running(&self) -> bool {
        self.0.running.load(Relaxed) > 0
    }

    pub(super) fn start(&self) {
        self.0.running.fetch_add(1, Relaxed);
    }
    pub(super) fn finish(&self) {
        self.0.running.fetch_sub(1, Relaxed);
    }

    pub(super) fn close(&self) {
        // retiring the ring bypasses complete() for any remaining relays.
        self.0.running.store(0, Relaxed);
        // keep outstanding permits visible to pressure until their owners drop.
        self.0.limit.store(0, Release);
    }

    pub(super) fn capacity(&self) -> usize {
        self.0.capacity
    }

    pub(super) fn publish(&self, sample: Sample) {
        *self.0.sample.lock().unwrap() = sample;
    }
}
