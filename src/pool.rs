//! one issuer owns all the sockets. only integer tags cross into the kernel.
mod gateway;
pub use self::gateway::Gateway;

use std::io;
use std::net::TcpStream;

use super::{
    Backend, Batch, MAX_RELAYS, Pipes, Relay, Result, Scheduler, multishot::Multishot,
    relay_ops,
};

struct Pending<T> {
    owner: T,
    _pipes: Pipes,
    before: u64,
}

enum Driver {
    Plans(Box<dyn Scheduler>),
    Multishot(Multishot),
}

struct Queue<T> {
    // retire the ring before dropping descriptors on early exit.
    driver: Option<Driver>,
    slots: Vec<Option<Pending<T>>>,
    free: Vec<usize>,
    enters: u64,
}

impl<T> Queue<T> {
    fn new(backend: Backend) -> io::Result<Self> {
        Ok(Self::with(Driver::Plans(backend.scheduler()?), MAX_RELAYS))
    }

    fn with(driver: Driver, capacity: usize) -> Self {
        Self {
            driver: Some(driver),
            slots: (0..capacity).map(|_| None).collect(),
            free: (0..capacity).rev().collect(),
            enters: 0,
        }
    }

    fn driver(&mut self) -> io::Result<&mut Driver> {
        // never re-enter a ring with an unknown submission state.
        self.driver.as_mut().ok_or_else(|| io::Error::other("ring retired"))
    }

    fn admit(&mut self, owner: T, pipes: Pipes) {
        let id = self.free.pop().unwrap();
        self.slots[id] = Some(Pending { owner, _pipes: pipes, before: self.enters });
    }

    fn push(&mut self, owner: T, mut batch: Batch) -> io::Result<()> {
        // reject excess work before overwriting a live slot or its pipes.
        let id = *self.free.last().ok_or(io::ErrorKind::WouldBlock)?;
        let pipes = batch.pipes()?;
        let Driver::Plans(driver) = self.driver()? else { unreachable!() };
        driver.schedule(id, batch);
        self.admit(owner, pipes);
        Ok(())
    }

    fn wait(&mut self, count: usize) -> io::Result<()> {
        let result = match self.driver()? {
            Driver::Plans(driver) => driver.wait(count),
            Driver::Multishot(driver) => driver.wait(count),
        };
        match result {
            Ok(n) => self.enters += n,
            Err(e) => {
                self.driver = None;
                return Err(e);
            }
        }
        Ok(())
    }

    fn release(&mut self, id: usize) -> (T, u64) {
        let pending = self.slots[id].take().unwrap();
        self.free.push(id);
        (pending.owner, self.enters - pending.before)
    }

    fn pop(&mut self) -> (T, Batch, u64) {
        let Some(Driver::Plans(driver)) = &mut self.driver else { unreachable!() };
        let (id, batch) = driver.pop();
        let (owner, enters) = self.release(id);
        (owner, batch, enters)
    }
}

/// initial splice demand. the existing per-completion controller then
/// grows or shrinks this window according to the actual transfer sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    Small,
    Large,
}

/// when to submit a fresh receive after a terminal multishot CQE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rearm {
    Drained,
    HalfFree,
}

/// a valid combination of scheduler, data path and initial tuning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    Splice(Backend, Window),
    Multishot(Rearm),
}

impl Strategy {
    pub const ALL: [Self; 6] = [
        Self::Splice(Backend::User, Window::Small),
        Self::Splice(Backend::User, Window::Large),
        Self::Splice(Backend::Bpf, Window::Small),
        Self::Splice(Backend::Bpf, Window::Large),
        Self::Multishot(Rearm::Drained),
        Self::Multishot(Rearm::HalfFree),
    ];

    /// allocate the selected ring explicitly. setup errors are propagated.
    pub fn pool<K>(self, capacity: usize) -> io::Result<Pool<K>> {
        // the shared tag and group tables have exactly MAX_RELAYS slots.
        if !(1..=MAX_RELAYS).contains(&capacity) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let driver = match self {
            Self::Splice(backend, _) => Driver::Plans(backend.scheduler()?),
            Self::Multishot(_) => Driver::Multishot(Multishot::new(capacity)?),
        };
        Ok(Pool {
            queue: Queue::with(driver, capacity),
            strategy: self,
        })
    }

    pub fn shares_ring(self, other: Self) -> bool {
        match (self, other) {
            (Self::Splice(a, _), Self::Splice(b, _)) => a == b,
            (Self::Multishot(_), Self::Multishot(_)) => true,
            _ => false,
        }
    }
}

/// a single-threaded driver for up to [MAX_RELAYS] full-duplex transfers.
/// each relay owns two sockets. splice adds two pipes, while multishot
/// reserves two buffer groups with eight 16 KiB payloads each.
/// calls to [Pool::wait_one] and [Pool::drain] drive the ring synchronously.
/// dropping the pool abandons any outstanding transfers.
pub struct Pool<K> {
    queue: Queue<(K, [TcpStream; 2])>,
    strategy: Strategy,
}

impl Backend {
    /// create one ring for many independent relays. keys stay in Rust.
    ///
    /// ```no_run
    /// # use std::net::TcpStream;
    /// # use stellio::Backend;
    /// # fn run(pairs: Vec<(TcpStream, TcpStream)>) -> stellio::Result<()> {
    /// let mut pool = Backend::Bpf.pool()?;
    /// for (id, (client, upstream)) in pairs.into_iter().enumerate() {
    ///     pool.relay(id, client, upstream)?;
    /// }
    /// for (id, report) in pool.drain()? {
    ///     println!("{id}: {report:?}");
    /// }
    /// # Ok(()) }
    /// ```
    pub fn pool<K>(self) -> io::Result<Pool<K>> {
        self.pool_with_capacity(MAX_RELAYS)
    }

    /// use a single ring for up to capacity connections. multishot pins
    /// 8 KiB of descriptors per slot on hosts with 4 KiB pages.
    pub fn pool_with_capacity<K>(self, capacity: usize) -> io::Result<Pool<K>> {
        match self {
            Self::User => Strategy::Splice(self, Window::Small),
            Self::Bpf => Strategy::Multishot(Rearm::Drained),
        }
        .pool(capacity)
    }

    /// run the pipe-based plan scheduler on either backend for comparison.
    pub fn splice_pool<K>(self) -> io::Result<Pool<K>> {
        Strategy::Splice(self, Window::Small).pool(MAX_RELAYS)
    }
}

fn relay_plan(client: &TcpStream, upstream: &TcpStream) -> io::Result<Batch> {
    client.set_nonblocking(true)?;
    upstream.set_nonblocking(true)?;
    let [up, down] = relay_ops(client, upstream);
    Ok(Batch::compile(&up, &down))
}

fn report(batch: Batch, enters: u64) -> Result<Relay> {
    batch.check()?;
    let [up, down] = batch.branches;
    Ok(Relay::from_reports(up.report(enters), down.report(enters)))
}

impl<K> Pool<K> {
    pub fn strategy(&self) -> Strategy {
        self.strategy
    }

    /// change the tuning of an empty ring without replacing its registrations.
    pub fn retune(&mut self, strategy: Strategy) -> io::Result<()> {
        // a live slot must finish with its original tuning and ring ABI.
        if self.available() != self.queue.slots.len() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if !self.strategy.shares_ring(strategy) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.strategy = strategy;
        Ok(())
    }

    /// queue a pair for the next wait. ownership transfers even on failure.
    /// check [Pool::available] before accepting more traffic.
    pub fn relay(
        &mut self,
        key: K,
        client: TcpStream,
        upstream: TcpStream,
    ) -> io::Result<()> {
        // do not change socket flags or touch a live buffer group on overflow.
        let id = *self.queue.free.last().ok_or(io::ErrorKind::WouldBlock)?;
        match (self.strategy, self.queue.driver()?) {
            (Strategy::Multishot(rearm), Driver::Multishot(driver)) => {
                let watermark = match rearm {
                    Rearm::Drained => 0,
                    Rearm::HalfFree => super::multishot::HALF,
                };
                driver.schedule(id, &client, &upstream, watermark);
                self.queue.admit((key, [client, upstream]), [None, None]);
                Ok(())
            }
            (Strategy::Splice(_, window), Driver::Plans(_)) => {
                let mut batch = relay_plan(&client, &upstream)?;
                for lane in &mut batch.branches {
                    lane.window = match window {
                        Window::Small => 4096,
                        Window::Large => 65536,
                    };
                }
                self.queue.push((key, [client, upstream]), batch)
            }
            _ => unreachable!(),
        }
    }

    /// number of slots available for immediate reuse.
    pub fn available(&self) -> usize {
        self.queue.free.len()
    }

    /// cumulative ring enters shared by all sessions, excluding setup.
    pub fn enters(&self) -> u64 {
        self.queue.enters
    }

    fn pop(&mut self) -> io::Result<(K, Result<Relay>)> {
        if let Driver::Multishot(driver) = self.queue.driver()? {
            let (id, result) = match driver.pop() {
                Ok(pair) => pair,
                Err(e) => {
                    // an unknown PBUF cursor makes reuse unsafe.
                    self.queue.driver = None;
                    return Err(e);
                }
            };
            let ((key, _streams), enters) = self.queue.release(id);
            return Ok((key, result.map(|r| Relay { enters, ..r }).map_err(Into::into)));
        }
        let ((key, _streams), batch, enters) = self.queue.pop();
        Ok((key, report(batch, enters)))
    }

    /// wait for any one relay, leaving all other requests in flight.
    /// returns None on an empty pool. only driver errors retire the ring.
    pub fn wait_one(&mut self) -> io::Result<Option<(K, Result<Relay>)>> {
        if self.available() == self.queue.slots.len() {
            return Ok(None);
        }
        self.queue.wait(1)?;
        self.pop().map(Some)
    }

    /// run until every active relay has finished, in unspecified order.
    /// an idle peer can delay this entire call. use [Pool::wait_one] for refill.
    pub fn drain(&mut self) -> io::Result<Vec<(K, Result<Relay>)>> {
        let count = self.queue.slots.len() - self.available();
        if count > 0 {
            self.queue.wait(count)?;
        }
        (0..count).map(|_| self.pop()).collect()
    }
}

/// run at most one budget of work. a control wake has no relay result.
pub fn turn<K>(
    pool: &mut Pool<K>,
    control: &mut super::Control,
) -> io::Result<Option<(K, Result<Relay>)>> {
    let queue = &mut pool.queue;
    let result = match queue.driver()? {
        Driver::Plans(driver) => driver.turn(control),
        Driver::Multishot(driver) => driver.turn(control),
    };
    match result {
        Ok((enters, completed)) => {
            queue.enters += enters;
            if completed { pool.pop().map(Some) } else { Ok(None) }
        }
        Err(e) => {
            // a failed enter may have consumed an unknown prefix of the SQ.
            queue.driver = None;
            Err(e)
        }
    }
}

/// wake even idle socket polls on cancellation. the ring retains ownership
/// of the pair and all buffers until both directions have been reaped.
pub fn cancel(pool: &Pool<u64>, key: u64) {
    for pending in pool.queue.slots.iter().flatten() {
        // the owner key, not a reusable slot index, identifies this future.
        if pending.owner.0 == key {
            for stream in &pending.owner.1 {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            break;
        }
    }
}
