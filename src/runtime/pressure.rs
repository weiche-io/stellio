//! passive per-issuer telemetry. a turn can sleep, submit or handle controls
//! without completing any payload. only confirmed data CQEs contribute.
use super::{super::Probe, Handle};
use std::time::{Duration, Instant};

const PERIOD: Duration = Duration::from_millis(20);
const REFRESH: Duration = Duration::from_secs(1);
pub(super) const STALE: Duration = Duration::from_secs(2);

#[derive(Default, Clone, Copy)]
pub struct Sample {
    pub at: Option<Instant>,
    pub ready: usize,
    pub delay_us: usize,
    pub stalled: usize,
    pub data: u64,
    pub carried: u64,
    pub twice: u64,
    pub floor_ns: u64,
}

impl Sample {
    /// a long kernel sleep or suspension ends the previous peak interval.
    fn observe(&mut self, now: Instant) {
        if self.at.is_some_and(|t| now.duration_since(t) > STALE) {
            self.ready = 0;
            self.delay_us = 0;
        }
        self.at = Some(now);
    }

    pub fn fresh(&self) -> bool {
        self.at.is_some_and(|at| at.elapsed() <= STALE)
    }
}

#[derive(Default)]
pub struct Monitor {
    sample: Sample,
    prev: Option<Instant>,
    older: Option<Instant>,
    published: Option<Instant>,
}

impl Monitor {
    /// never charge time spent outside block_on to a pending CQE.
    pub fn reset(&mut self, probe: &mut Probe) {
        self.clear_prefix(probe);
        self.sample.ready = 0;
        self.sample.delay_us = 0;
        self.sample.at = None;
    }

    fn clear_prefix(&mut self, probe: &mut Probe) {
        self.prev = None;
        self.older = None;
        *probe = Probe { stalled: probe.stalled, ..Probe::default() };
    }

    pub fn poll(&mut self, queued: Instant, pending: usize) {
        let now = Instant::now();
        self.sample.observe(now);
        self.sample.ready = self.sample.ready.max(pending);
        self.sample.delay_us = self
            .sample
            .delay_us
            .max(now.duration_since(queued).as_micros() as usize);
    }

    /// expire dormant prefixes before the driver can attribute new completions.
    pub fn begin(&mut self, probe: &mut Probe, now: Instant) {
        if self.prev.is_some_and(|t| now.duration_since(t) > STALE) {
            self.clear_prefix(probe);
        } else if self.older.is_some_and(|t| now.duration_since(t) > STALE) {
            self.older = None;
            probe.older = 0;
        }
    }

    /// time from the last confirmed observation until the next turn starts
    /// is a lower bound. never include time spent sleeping in the current turn.
    pub fn finish(&mut self, probe: &Probe, begin: Instant, end: Instant) {
        let age =
            |at: Option<Instant>| at.map_or(0, |t| begin.duration_since(t).as_nanos());
        let floor = u128::from(probe.carried - probe.twice) * age(self.prev)
            + u128::from(probe.twice) * age(self.older);
        let s = &mut self.sample;
        s.data += u64::from(probe.data);
        s.carried += u64::from(probe.carried);
        s.twice += u64::from(probe.twice);
        s.floor_ns = s.floor_ns.saturating_add(floor.min(u128::from(u64::MAX)) as u64);
        s.stalled = probe.stalled as usize;
        s.observe(end);
        self.older = self.prev.replace(end);
    }

    pub fn publish(&mut self, handle: &Handle, now: Instant) {
        handle.publish(self.sample);
        self.published = Some(now);
        self.sample.ready = 0;
        self.sample.delay_us = 0;
    }

    /// aggregate on natural returns. only active or dirty workers need a
    /// low-frequency wake to expose progress or the final release.
    pub fn update(
        &mut self,
        handle: &Handle,
        deadline: Option<Instant>,
    ) -> Option<Instant> {
        let now = Instant::now();
        if self.published.is_none_or(|t| now.duration_since(t) >= PERIOD) {
            self.publish(handle, now);
        }
        if !handle.running() && self.sample.at <= self.published {
            return deadline;
        }
        let due = self.published.unwrap() + REFRESH;
        Some(deadline.map_or(due, |t| t.min(due)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{super::Driver, RuntimeState};
    use super::*;

    #[test]
    fn only_the_remaining_fifo_prefix_can_cross_two_returns() {
        let mut m = Monitor::default();
        let mut p = Probe { left: 4, ..Probe::default() };
        let at = Instant::now();
        let ms = |n| at + Duration::from_millis(n);
        m.finish(&p, at, at);
        p.roll();
        // the first control event consumes a position without counting as data.
        p.consume(false);
        p.consume(true);
        p.left = 3;
        m.finish(&p, ms(5), ms(6));
        p.roll();
        assert_eq!((p.prev, p.older), (3, 2));

        // one old payload, a control, a newer payload and a fresh one.
        for data in [true, false, true, true] {
            p.consume(data);
        }
        m.finish(&p, ms(9), ms(90));
        let s = m.sample;
        assert_eq!((s.data, s.carried, s.twice), (4, 3, 1));
        // 5 + 9 + 3 ms. time sleeping in the current turn is excluded.
        assert_eq!(s.floor_ns, 17_000_000);
    }

    #[test]
    fn long_sleeps_and_reentry_expire_the_prefix() {
        let mut m = Monitor::default();
        let mut p = Probe { left: 2, stalled: 1, ..Probe::default() };
        let now = Instant::now();
        let old = now - STALE - REFRESH;
        m.finish(&p, old, old);
        p.roll();
        m.sample.ready = 8;
        m.sample.delay_us = 500;
        m.begin(&mut p, now);
        assert_eq!((p.prev, p.older, p.stalled), (0, 0, 1));
        p.consume(true);
        p.left = 1;
        m.finish(&p, now, now);
        // a dormant issuer must not make old wake peaks look recent.
        assert_eq!((m.sample.ready, m.sample.delay_us), (0, 0));
        m.reset(&mut p);
        assert_eq!((p.prev, p.older, p.stalled), (0, 0, 1));
        assert_eq!((m.sample.data, m.sample.carried, m.sample.floor_ns), (1, 0, 0));
    }

    #[test]
    fn slow_polls_cannot_change_or_reopen_the_ledger() {
        let handle = Handle::new(4, Driver::Splice, None);
        let mut m = Monitor::default();
        assert!(!handle.delayed(PERIOD));
        for _ in 0..4 {
            // even consecutive delays with queued work are purely observational.
            m.poll(Instant::now() - PERIOD, 128);
            m.publish(&handle, Instant::now());
            assert!(handle.delayed(PERIOD));
            let s = handle.telemetry();
            assert_eq!((s.pressure.ready, handle.capacity().limit), (Some(128), 4));
            assert_eq!((s.data_cqes, s.queue_wait_floor_ns), (0, 0));
        }
        let permits: Vec<_> = (0..4).map(|_| handle.try_reserve().unwrap()).collect();
        assert!(handle.try_reserve().is_none());
        handle.set_state(RuntimeState::Closed);
        drop(permits);
        // a delayed publication cannot grant a permit after shutdown.
        m.sample.at = Some(Instant::now() - STALE - PERIOD);
        m.sample.delay_us = 100_000;
        m.publish(&handle, Instant::now());
        assert!(!handle.delayed(PERIOD));
        let s = handle.pressure();
        assert_eq!((s.ready, s.delay_us, s.stalled), (None, None, None));
        let s = handle.capacity();
        assert_eq!((s.limit, s.reserved), (0, 0));
        assert!(handle.try_reserve().is_none());
    }
}
