//! one shared reservation ledger per issuer. a reservation covers handoff,
//! upstream setup and kernel drain. telemetry never changes its hard limit.
use super::{super::Driver, pressure::Sample};
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    atomic::{
        AtomicUsize,
        Ordering::{AcqRel, Acquire, Relaxed},
    },
};
use std::task::Waker;

/// a shareable handle to a single live ring.
#[derive(Clone)]
pub struct Issuer(Arc<State>);

struct State {
    capacity: usize,
    driver: Driver,
    setup_error: Option<std::io::Error>,
    // the low half counts both reservations and unreaped physical slots.
    ledger: AtomicUsize,
    running: AtomicUsize,
    waiting: Mutex<BTreeMap<u64, Waker>>,
    // outside the reservation path. publish one consistent snapshot per window.
    sample: Mutex<Sample>,
}

const SHIFT: u32 = usize::BITS / 2;
const MASK: usize = (1 << SHIFT) - 1;

/// advisory telemetry. only a successful reservation promises space.
#[derive(Clone, Copy, Debug)]
pub struct Pressure {
    /// physical relay slots on the resident ring.
    pub capacity: usize,
    /// current admission ceiling. zero after shutdown.
    pub limit: usize,
    /// all outstanding permits including running and draining work.
    pub reserved: usize,
    /// submitted relays awaiting their last completion.
    pub running: usize,
    /// peak number of tasks queued behind a polled task.
    pub ready: Option<usize>,
    /// peak wake-to-poll delay during the observation interval.
    pub delay_us: Option<usize>,
    /// relays waiting on at least one blocked write direction.
    pub stalled: Option<usize>,
    /// age of the last observation, absent until the first publication.
    pub sample_age_ms: Option<u64>,
    /// successful payload completions since worker creation.
    pub data_cqes: u64,
    /// subset already visible at the previous return to Rust.
    pub carried_cqes: u64,
    /// subset already visible two returns ago.
    pub twice_cqes: u64,
    /// cumulative lower bound on waiting across turn boundaries.
    pub queue_wait_floor_ns: u64,
    /// actual resident driver and initial tuning.
    pub driver: Driver,
    /// the preferred driver failed during setup.
    pub fallback: bool,
}

impl Pressure {
    /// remaining credits after charging handoffs, running and draining slots.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.reserved)
    }
}

/// a single-use credit for this issuer. cannot be cloned or used on another ring.
pub struct RelayPermit {
    owner: Issuer,
    guard: Option<Box<dyn Send>>,
}

impl RelayPermit {
    /// keep an application resource alive through cancellation and kernel drain.
    pub fn holding(mut self, guard: impl Send + 'static) -> Self {
        self.guard = Some(Box::new((self.guard.take(), guard)));
        self
    }

    pub(super) fn belongs_to(&self, issuer: &Issuer) -> bool {
        Arc::ptr_eq(&self.owner.0, &issuer.0)
    }
}

impl Drop for RelayPermit {
    fn drop(&mut self) {
        self.owner.0.ledger.fetch_sub(1, AcqRel);
        self.owner.notify();
    }
}

/// the handle may be shared with other threads before they open an upstream.
pub fn issuer() -> Issuer {
    super::current().issuer.clone()
}

impl Issuer {
    pub(super) fn new(
        capacity: usize,
        driver: Driver,
        setup_error: Option<std::io::Error>,
    ) -> Self {
        Self(Arc::new(State {
            capacity,
            driver,
            setup_error,
            ledger: AtomicUsize::new(capacity << SHIFT),
            running: 0.into(),
            waiting: Mutex::default(),
            sample: Mutex::default(),
        }))
    }

    /// reserve without waiting. the limit and outstanding count change atomically.
    pub fn try_reserve(&self) -> Option<RelayPermit> {
        self.0
            .ledger
            .try_update(AcqRel, Acquire, |v| ((v & MASK) < (v >> SHIFT)).then_some(v + 1))
            .ok()
            .map(|_| RelayPermit { owner: self.clone(), guard: None })
    }

    /// initial setup failure when the issuer had to use a fallback ring.
    pub fn setup_error(&self) -> Option<&std::io::Error> {
        self.0.setup_error.as_ref()
    }

    /// concurrent pressure updates may race this advisory snapshot.
    pub fn pressure(&self) -> Pressure {
        let s = &self.0;
        let ledger = s.ledger.load(Acquire);
        let sample = *s.sample.lock().unwrap();
        let fresh = sample.fresh();
        Pressure {
            capacity: s.capacity,
            limit: ledger >> SHIFT,
            reserved: ledger & MASK,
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
        self.0.ledger.fetch_and(MASK, AcqRel);
    }

    // plain relay() retains FIFO waiting. locking across the failed CAS and
    // registration prevents a dropped remote permit from losing the wakeup.
    pub(super) fn poll(&self, id: u64, waker: &Waker) -> Option<RelayPermit> {
        let mut queue = self.0.waiting.lock().unwrap();
        if queue.first_key_value().is_none_or(|(&first, _)| first >= id)
            && let Some(permit) = self.try_reserve()
        {
            queue.remove(&id);
            drop(queue);
            self.notify();
            Some(permit)
        } else {
            queue.insert(id, waker.clone());
            None
        }
    }

    pub(super) fn cancel(&self, id: u64) {
        let removed = self.0.waiting.lock().unwrap().remove(&id);
        if removed.is_some() {
            self.notify();
        }
    }

    fn notify(&self) {
        let next = self
            .0
            .waiting
            .lock()
            .unwrap()
            .first_key_value()
            .map(|(_, w)| w.clone());
        if let Some(waker) = next {
            waker.wake();
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.0.capacity
    }

    pub(super) fn publish(&self, sample: Sample) {
        *self.0.sample.lock().unwrap() = sample;
    }
}
