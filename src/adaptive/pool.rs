//! stage complete pairs before deciding, then drive exactly one ring.
use std::io;
use std::net::TcpStream;
use std::time::Instant;

use super::super::{MAX_RELAYS, Pool, Relay, Result};
use super::{Decision, Goal, Measurement, NeuralScheduler, Reason, Strategy, Workload};

#[derive(Clone, Copy, Debug)]
pub enum Policy {
    /// run one strategy without changing the model.
    Fixed(Strategy),
    /// train from a controlled choice.
    Calibrate(Strategy),
    /// rank observed paths without learning or exploring.
    Frozen(Goal),
    /// explore, predict and learn from complete transfers.
    Auto(Goal),
}

impl From<Goal> for Policy {
    fn from(goal: Goal) -> Self {
        Self::Auto(goal)
    }
}

pub struct Batch<K> {
    pub decision: Decision,
    /// absent on partial failure, empty payloads or insufficient timer resolution.
    pub measured: Option<Measurement>,
    pub reports: Vec<(K, Result<Relay>)>,
}

/// one cached ring per available driver. all variants of a driver share it.
/// the caller supplies a whole batch, and its sockets stay on the chosen
/// ring through both FINs. no replay or migration after admission.
///
/// ```no_run
/// # use std::net::TcpStream;
/// # use stellio::adaptive::{AdaptivePool, Goal};
/// # fn serve(pairs: Vec<(TcpStream, TcpStream)>) -> std::io::Result<()> {
/// let mut pool = AdaptivePool::new(64)?;
/// for (key, (client, upstream)) in pairs.into_iter().enumerate() {
///     pool.relay(key, client, upstream)?;
/// }
/// let batch = pool.drain(Goal::Throughput)?;
/// println!("{:?}", batch.decision);
/// # Ok(()) }
/// ```
pub struct AdaptivePool<K> {
    capacity: usize,
    pending: Vec<(K, TcpStream, TcpStream)>,
    pools: Vec<Pool<K>>,
    choices: Vec<Strategy>,
    unavailable: Vec<(Strategy, io::Error)>,
    pub scheduler: NeuralScheduler,
}

impl<K> AdaptivePool<K> {
    pub fn new(capacity: usize) -> io::Result<Self> {
        Self::with_strategies(capacity, &Strategy::ALL)
    }

    /// try each requested driver once. denied BPF access or insufficient
    /// pinned memory removes that driver and all of its tuning variants.
    pub fn with_strategies(capacity: usize, allowed: &[Strategy]) -> io::Result<Self> {
        // reject invalid bounds before allocating pools or loading programs.
        if !(1..=MAX_RELAYS).contains(&capacity) || allowed.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut this = Self {
            capacity,
            pending: Vec::with_capacity(capacity),
            pools: Vec::new(),
            choices: Vec::new(),
            unavailable: Vec::new(),
            scheduler: NeuralScheduler::default(),
        };
        for &s in allowed {
            if this.choices.contains(&s)
                || this.unavailable.iter().any(|(failed, _)| s.shares_ring(*failed))
            {
                continue;
            }
            if !this.pools.iter().any(|p| s.shares_ring(p.strategy())) {
                match s.pool(capacity) {
                    Ok(pool) => this.pools.push(pool),
                    Err(e) => {
                        this.unavailable.push((s, e));
                        continue;
                    }
                }
            }
            this.choices.push(s);
        }
        // without a live driver no queued pair can make progress.
        if this.choices.is_empty() {
            return Err(this.unavailable.pop().unwrap().1);
        }
        Ok(this)
    }

    pub fn strategies(&self) -> &[Strategy] {
        &self.choices
    }

    pub fn unavailable(&self) -> &[(Strategy, io::Error)] {
        &self.unavailable
    }

    pub fn available(&self) -> usize {
        self.capacity - self.pending.len()
    }

    pub fn relay(
        &mut self,
        key: K,
        client: TcpStream,
        upstream: TcpStream,
    ) -> io::Result<()> {
        // pending pairs must fit on any eligible ring in their entirety.
        if self.choices.is_empty() {
            return Err(io::Error::other("all relay drivers retired"));
        }
        if self.available() == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.pending.push((key, client, upstream));
        Ok(())
    }

    pub fn drain(&mut self, policy: impl Into<Policy>) -> io::Result<Batch<K>> {
        self.drain_with_hint(policy, None)
    }

    /// expected bytes cover the whole batch. a rejected policy leaves
    /// the queue intact. once admitted, errors consume the batch.
    pub fn drain_with_hint(
        &mut self,
        policy: impl Into<Policy>,
        expected_bytes: Option<u64>,
    ) -> io::Result<Batch<K>> {
        let policy = policy.into();
        let load = Workload { connections: self.pending.len(), expected_bytes };
        if load.connections == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let decision = match policy {
            Policy::Auto(goal) => self.scheduler.choose(load, goal, &self.choices),
            Policy::Frozen(goal) => self.scheduler.recommend(load, goal, &self.choices),
            Policy::Fixed(s) | Policy::Calibrate(s) => {
                self.choices.contains(&s).then(|| Decision {
                    strategy: s,
                    reason: Reason::Fixed,
                    estimate: self.scheduler.predict(s, load),
                })
            }
        }
        .ok_or_else(|| io::Error::other("no eligible strategy for this policy"))?;
        let selected = decision.strategy;
        let id = self
            .pools
            .iter()
            .position(|p| p.strategy().shares_ring(selected))
            .unwrap();
        let pool = &mut self.pools[id];
        pool.retune(selected)?;
        let cpu = busy_ticks().ok();
        let start = Instant::now();
        let result = self
            .pending
            .drain(..)
            .try_for_each(|(key, client, upstream)| pool.relay(key, client, upstream))
            .and_then(|()| pool.drain());
        let elapsed = start.elapsed().as_secs_f64();
        let reports = match result {
            Ok(reports) => reports,
            Err(e) => {
                // a prefix may already be admitted. never replay sockets.
                self.pools.swap_remove(id);
                self.choices.retain(|s| !s.shares_ring(selected));
                self.unavailable
                    .push((selected, io::Error::new(e.kind(), e.to_string())));
                return Err(e);
            }
        };
        let ticks = cpu.and_then(|before| busy_ticks().ok()?.checked_sub(before));
        let measured = measure(&reports, elapsed, ticks);
        if let Some(metric) = measured
            && matches!(policy, Policy::Calibrate(_) | Policy::Auto(_))
        {
            self.scheduler.observe(selected, load, metric)?;
        }
        Ok(Batch { decision, measured, reports })
    }
}

fn measure<K>(
    reports: &[(K, Result<Relay>)],
    elapsed: f64,
    ticks: Option<u64>,
) -> Option<Measurement> {
    let bytes = reports.iter().try_fold(0u64, |n, (_, report)| {
        let r = report.as_ref().ok()?;
        n.checked_add(r.upload)?.checked_add(r.download)
    })?;
    let ticks = ticks?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    // zero-tick batches cannot establish a CPU cost, even when I/O succeeded.
    if bytes == 0 || elapsed <= 0.0 || ticks == 0 || hz <= 0 {
        return None;
    }
    Some(Measurement {
        gbps: bytes as f64 * 8e-9 / elapsed,
        cpu_seconds_per_gib: ticks as f64 / hz as f64 * (1u64 << 30) as f64
            / bytes as f64,
    })
}

/// aggregate user, nice, system, irq and softirq ticks across all CPUs.
/// this includes io-wq, local peers and unrelated host activity.
/// idle, iowait and steal are not execution. guest is already in user.
pub fn busy_ticks() -> io::Result<u64> {
    let stats = std::fs::read_to_string("/proc/stat")?;
    let mut values = stats.split_whitespace().skip(1);
    let mut total = 0;
    for column in 0..7 {
        let ticks = values
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| io::Error::other("missing CPU counters"))?;
        if matches!(column, 0..=2 | 5 | 6) {
            total += ticks;
        }
    }
    Ok(total)
}
