//! choose a TCP strategy once per batch. a single model can serve either goal.
//! learned state stays in memory and can be cloned for frozen comparisons.
mod model;
mod pool;
pub use self::pool::{AdaptivePool, Batch, Policy, busy_ticks};

use std::io;

use self::model::Model;
use super::{MAX_RELAYS, Strategy};

/// input known at admission. the size hint is for both directions combined
/// across the entire batch. leave it absent for unknown stream lengths.
#[derive(Clone, Copy, Debug)]
pub struct Workload {
    pub connections: usize,
    pub expected_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Measurement {
    pub gbps: f64,
    pub cpu_seconds_per_gib: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Goal {
    Throughput,
    Cpu,
}

impl Goal {
    fn score(self, measurement: Measurement) -> f64 {
        match self {
            Self::Throughput => measurement.gbps,
            Self::Cpu => -measurement.cpu_seconds_per_gib,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Fixed,
    ColdStart,
    Probe,
    Predicted,
}

#[derive(Clone, Copy, Debug)]
pub struct Decision {
    pub strategy: Strategy,
    pub reason: Reason,
    /// prediction before the batch ran, absent for a new strategy.
    pub estimate: Option<Measurement>,
}

const BANDS: usize = MAX_RELAYS.ilog2() as usize + 1;

/// a contextual bandit with a small neural predictor and bounded replay.
/// each power-of-two concurrency band gets its own exploration counters.
#[derive(Clone, Default)]
pub struct NeuralScheduler {
    model: Model,
    visits: [[usize; Strategy::ALL.len()]; BANDS],
}

impl NeuralScheduler {
    pub fn samples(&self, strategy: Strategy) -> usize {
        self.model.samples(strategy)
    }

    pub fn predict(&self, strategy: Strategy, load: Workload) -> Option<Measurement> {
        // invalid widths are outside the domain of the log features.
        if !(1..=MAX_RELAYS).contains(&load.connections) {
            return None;
        }
        self.model.predict(strategy, load)
    }

    /// supply a successful measurement. use the original admission hint,
    /// even when the transfer eventually delivers a different byte count.
    pub fn observe(
        &mut self,
        strategy: Strategy,
        load: Workload,
        metric: Measurement,
    ) -> io::Result<()> {
        // malformed external rates or zero-tick samples poison log targets.
        if !(1..=MAX_RELAYS).contains(&load.connections)
            || [metric.gbps, metric.cpu_seconds_per_gib]
                .iter()
                .any(|v| !v.is_finite() || *v <= 0.0)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.model.observe(strategy, load, metric);
        self.visits[load.connections.ilog2() as usize][model::index(strategy)] += 1;
        Ok(())
    }

    /// rank only the permitted, observed strategies without exploring.
    pub fn recommend(
        &self,
        load: Workload,
        goal: Goal,
        choices: &[Strategy],
    ) -> Option<Decision> {
        let (strategy, metric) = choices
            .iter()
            .filter_map(|&s| self.predict(s, load).map(|m| (s, m)))
            .max_by(|(_, a), (_, b)| goal.score(*a).total_cmp(&goal.score(*b)))?;
        Some(Decision {
            strategy,
            reason: Reason::Predicted,
            estimate: Some(metric),
        })
    }

    /// try each available choice twice in this band. after that, rotate
    /// one probe per 32 observations so quieter paths can recover.
    pub fn choose(
        &self,
        load: Workload,
        goal: Goal,
        choices: &[Strategy],
    ) -> Option<Decision> {
        // the width must identify an existing exploration band.
        if !(1..=MAX_RELAYS).contains(&load.connections) {
            return None;
        }
        let visits = &self.visits[load.connections.ilog2() as usize];
        let count = |s| visits[model::index(s)];
        let least = *choices.iter().min_by_key(|&&s| count(s))?;
        let total: usize = choices.iter().copied().map(count).sum();
        let (strategy, reason) = if count(least) < 2 {
            (least, Reason::ColdStart)
        } else if total % 32 == 31 {
            (choices[(total / 32) % choices.len()], Reason::Probe)
        } else {
            return self.recommend(load, goal, choices);
        };
        Some(Decision {
            strategy,
            reason,
            estimate: self.predict(strategy, load),
        })
    }
}
