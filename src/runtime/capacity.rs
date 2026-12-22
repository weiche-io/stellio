//! one reservation ledger shared by all handles to a runtime. a reservation covers
//! handoff, upstream setup and kernel drain. telemetry never changes its hard limit.
use super::{super::Driver, pressure::Sample};
use asyncband::semaphore::Semaphore;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::{
    Arc, Mutex,
    atomic::{
        AtomicU8, AtomicU64, AtomicUsize,
        Ordering::{Acquire, Relaxed, Release},
    },
};
use std::task::Poll;

/// lifecycle of a worker, observable through [Handle::state] after it stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RuntimeState {
    /// the issuer can drive tasks and accept reservations.
    Running,
    /// admission has stopped while the issuer drains and releases resources.
    Draining,
    /// orderly shutdown completed.
    Closed,
    /// a driver failure or interrupted shutdown stopped the issuer permanently.
    Failed,
}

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
    state: AtomicU8,
    running: AtomicUsize,
    // outside the reservation path. publish one consistent snapshot per window.
    sample: Mutex<Sample>,
    epoch: std::time::Instant,
    // high bits hold the publication time, low bits hold peak delay.
    delay: AtomicU64,
}

/// advisory relay occupancy. only [Handle::try_reserve] guarantees a slot.
#[derive(Clone, Copy, Debug)]
pub struct Capacity {
    /// physical relay slots configured on the ring.
    pub capacity: usize,
    /// current admission ceiling. zero once the worker stops accepting reservations.
    pub limit: usize,
    /// slots assigned to waiters, held by callers, running or draining.
    pub reserved: usize,
    /// active relays awaiting completion. zero once the issuer stops.
    pub running: usize,
}

/// sampled scheduler load. peaks are absent until publication and after two seconds.
#[derive(Clone, Copy, Debug)]
pub struct Pressure {
    /// peak number of tasks queued behind a polled task.
    pub ready: Option<usize>,
    /// peak wake-to-poll delay during the observation interval, in microseconds.
    pub delay_us: Option<usize>,
    /// relays waiting on at least one blocked write direction.
    pub stalled: Option<usize>,
    /// age of the last observation in milliseconds, absent until first publication.
    pub sample_age_ms: Option<u64>,
}

/// cumulative ring counters and load from one publication.
#[derive(Clone, Copy, Debug)]
pub struct Telemetry {
    /// load measured alongside these counters.
    pub pressure: Pressure,
    /// successful payload completions since worker creation.
    pub data_cqes: u64,
    /// subset already visible at the previous return to Rust.
    pub carried_cqes: u64,
    /// subset already visible two returns ago.
    pub twice_cqes: u64,
    /// cumulative lower bound on queue waiting across turn boundaries, in nanoseconds.
    pub queue_wait_floor_ns: u64,
}

impl Capacity {
    /// remaining slots available for reservation.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.reserved)
    }
}

/// one TCP relay slot reserved by [Handle::try_reserve].
///
/// you can send the permit to another thread. start the relay on the runtime
/// that issued it. use [Self::bind] to reserve through upstream setup,
/// or [Self::relay] when both streams are connected.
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
            state: AtomicU8::new(RuntimeState::Running as u8),
            running: 0.into(),
            sample: Mutex::default(),
            epoch: std::time::Instant::now(),
            delay: 0.into(),
        }))
    }

    /// return the worker lifecycle even after its runtime has been dropped.
    pub fn state(&self) -> RuntimeState {
        use RuntimeState::*;
        // the issuer only stores discriminants of this fieldless enum.
        [Running, Draining, Closed, Failed][self.0.state.load(Acquire) as usize]
    }

    #[inline]
    fn accepting(&self) -> bool {
        self.0.state.load(Acquire) == RuntimeState::Running as u8
    }

    /// reserve one relay slot without waiting.
    /// returns `None` if all slots are reserved or the worker is stopping.
    /// a slot assigned to a queued relay is already reserved before it wakes.
    #[inline]
    pub fn try_reserve(&self) -> Option<RelayPermit> {
        // probes through a stale handle must not inflate the draining count.
        if !self.accepting() {
            return None;
        }
        let slot = self.0.slots.try_acquire(1)?;
        // shutdown may have raced the acquisition of a newly returned slot.
        if !self.accepting() {
            return None;
        }
        // the handle keeps the semaphore alive. transfer the release to
        // RelayPermit without a second Arc for an owned semaphore guard.
        slot.forget();
        Some(RelayPermit { owner: self.clone(), guard: None })
    }

    // only the issuer waits. dropping the acquire future returns even a
    // slot assigned by a remote thread just before cancellation.
    pub(super) async fn reserve(self) -> std::io::Result<RelayPermit> {
        {
            let mut acquire = pin!(self.0.slots.acquire(1));
            poll_fn(|cx| {
                // a borrowed waiter can outlive its issuer. fail even if
                // an external permit prevents this acquisition from completing.
                if !self.accepting() {
                    return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe));
                }
                acquire.as_mut().poll(cx).map(Ok)
            })
            .await?
            .forget();
        }
        Ok(RelayPermit { owner: self, guard: None })
    }

    /// driver actually running on this worker, including any fallback.
    pub fn driver(&self) -> Driver {
        self.0.driver
    }

    /// initial setup failure when the runtime had to fall back to [Driver::Splice].
    pub fn setup_error(&self) -> Option<&std::io::Error> {
        self.0.setup_error.as_ref()
    }

    /// read the admission ledger without taking the telemetry lock.
    pub fn capacity(&self) -> Capacity {
        let s = &self.0;
        let accepting = self.accepting();
        Capacity {
            capacity: s.capacity,
            limit: if accepting { s.capacity } else { 0 },
            reserved: s.capacity - s.slots.available_permits(),
            running: if accepting { s.running.load(Relaxed) } else { 0 },
        }
    }

    /// read the latest scheduler load.
    pub fn pressure(&self) -> Pressure {
        self.telemetry().pressure
    }

    /// test the last wake-to-poll peak without locking the telemetry snapshot.
    /// an unpublished or stale window never triggers a handoff.
    pub fn delayed(&self, threshold: std::time::Duration) -> bool {
        let word = self.0.delay.load(Relaxed);
        let delay = word & 0xffffff;
        if delay == 0 || u128::from(delay) < threshold.as_micros() {
            return false;
        }
        let now = self.0.epoch.elapsed().as_millis() as u64;
        now.saturating_sub(word >> 24) <= super::pressure::STALE.as_millis() as u64
    }

    /// read a consistent snapshot of sampled load and completion counters.
    pub fn telemetry(&self) -> Telemetry {
        let sample = *self.0.sample.lock().unwrap();
        let fresh = sample.fresh();
        Telemetry {
            pressure: Pressure {
                ready: fresh.then_some(sample.ready),
                delay_us: fresh.then_some(sample.delay_us),
                stalled: fresh.then_some(sample.stalled),
                sample_age_ms: sample.at.map(|at| at.elapsed().as_millis() as u64),
            },
            data_cqes: sample.data,
            carried_cqes: sample.carried,
            twice_cqes: sample.twice,
            queue_wait_floor_ns: sample.floor_ns,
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

    // the same store closes admission and changes the reported limit.
    // external permits remain charged until their owners release them.
    pub(super) fn set_state(&self, state: RuntimeState) {
        self.0.state.store(state as u8, Release);
    }

    pub(super) fn publish(&self, sample: Sample) {
        let word = sample
            .at
            .and_then(|at| at.checked_duration_since(self.0.epoch))
            .map_or(0, |elapsed| {
                let ms = elapsed.as_millis() as u64;
                (ms << 24) | sample.delay_us.min(0xffffff) as u64
            });
        self.0.delay.store(word, Relaxed);
        *self.0.sample.lock().unwrap() = sample;
    }
}
