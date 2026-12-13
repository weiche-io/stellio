//! one issuer owns all the sockets. only integer tags cross into the kernel.
mod gateway;
pub use self::gateway::Gateway;

use std::io;
use std::net::TcpStream;

use super::{
    Backend, Batch, MAX_RELAYS, Pipes, Relay, Result, Scheduler, bpf, relay_ops, user,
};

struct Pending<T> {
    owner: T,
    _pipes: Pipes,
    before: u64,
}

struct Queue<T> {
    // retire the ring before dropping descriptors on early exit.
    driver: Option<Box<dyn Scheduler>>,
    slots: Vec<Option<Pending<T>>>,
    free: Vec<usize>,
    enters: u64,
}

impl<T> Queue<T> {
    fn new(backend: Backend) -> io::Result<Self> {
        let driver: Box<dyn Scheduler> = match backend {
            Backend::User => Box::new(user::User::new()?),
            Backend::Bpf => Box::new(bpf::Bpf::new()?),
        };
        Ok(Self {
            driver: Some(driver),
            slots: (0..MAX_RELAYS).map(|_| None).collect(),
            free: (0..MAX_RELAYS).rev().collect(),
            enters: 0,
        })
    }

    fn driver(&mut self) -> io::Result<&mut Box<dyn Scheduler>> {
        // never re-enter a ring with an unknown submission state.
        self.driver.as_mut().ok_or_else(|| io::Error::other("ring retired"))
    }

    fn push(&mut self, owner: T, mut batch: Batch) -> io::Result<()> {
        // reject excess work before overwriting a live slot or its pipes.
        let id = *self.free.last().ok_or(io::ErrorKind::WouldBlock)?;
        let pipes = batch.pipes()?;
        self.driver()?.schedule(id, batch);
        self.free.pop();
        self.slots[id] = Some(Pending { owner, _pipes: pipes, before: self.enters });
        Ok(())
    }

    fn wait(&mut self, count: usize) -> io::Result<()> {
        match self.driver()?.wait(count) {
            Ok(n) => self.enters += n,
            Err(e) => {
                self.driver = None;
                return Err(e);
            }
        }
        Ok(())
    }

    fn pop(&mut self) -> (T, Batch, u64) {
        let (id, batch) = self.driver.as_mut().unwrap().pop();
        let pending = self.slots[id].take().unwrap();
        self.free.push(id);
        (pending.owner, batch, self.enters - pending.before)
    }
}

/// a single-threaded driver for up to [MAX_RELAYS] full-duplex transfers.
/// each active relay owns two sockets and two pipes (six descriptors).
/// calls to [Pool::wait_one] and [Pool::drain] drive the ring synchronously.
/// dropping the pool abandons any outstanding transfers.
pub struct Pool<K> {
    queue: Queue<(K, [TcpStream; 2])>,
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
        Ok(Pool { queue: Queue::new(self)? })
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
    /// queue a pair for the next wait. ownership transfers even on failure.
    /// check [Pool::available] before accepting more traffic.
    pub fn relay(
        &mut self,
        key: K,
        client: TcpStream,
        upstream: TcpStream,
    ) -> io::Result<()> {
        let batch = relay_plan(&client, &upstream)?;
        self.queue.push((key, [client, upstream]), batch)
    }

    /// number of slots available for immediate reuse.
    pub fn available(&self) -> usize {
        self.queue.free.len()
    }

    /// cumulative ring enters shared by all sessions, excluding setup.
    pub fn enters(&self) -> u64 {
        self.queue.enters
    }

    fn pop(&mut self) -> (K, Result<Relay>) {
        let ((key, _streams), batch, enters) = self.queue.pop();
        (key, report(batch, enters))
    }

    /// wait for any one relay, leaving all other requests in flight.
    /// returns None on an empty pool. only driver errors retire the ring.
    pub fn wait_one(&mut self) -> io::Result<Option<(K, Result<Relay>)>> {
        if self.available() == MAX_RELAYS {
            return Ok(None);
        }
        self.queue.wait(1)?;
        Ok(Some(self.pop()))
    }

    /// run until every active relay has finished, in unspecified order.
    /// an idle peer can delay this entire call. use [Pool::wait_one] for refill.
    pub fn drain(&mut self) -> io::Result<Vec<(K, Result<Relay>)>> {
        let count = MAX_RELAYS - self.available();
        if count > 0 {
            self.queue.wait(count)?;
        }
        Ok((0..count).map(|_| self.pop()).collect())
    }
}
