//! one issuer owns the ring and descriptors until the last completion.
use std::collections::{VecDeque, vec_deque};
use std::io;
use std::net::{Shutdown, TcpStream};

use super::runtime::datagram::Streams;
use super::{
    Control, MAX_RELAYS, RelayProgress, RelayStats, Scheduler, bpf::Bpf,
    multishot::Multishot, splice::Batch, user::User,
};

/// the TCP relay driver selected at worker startup. inspect [super::Pressure::driver]
/// to see which one is running after any fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Driver {
    /// user-space `io_uring` splice loop.
    Splice,
    /// BPF-driven `io_uring` splice loop.
    BpfSplice,
    /// use BPF to drive receives and sends with a pool of provided buffer rings.
    ///
    /// each direction starts with a private 4 KiB receive. after forwarding a
    /// full read it can borrow a ring until the relay retires. the worker has
    /// two rings per eight relay slots (rounded up), each with eight 16 KiB
    /// buffers and a 4 KiB descriptor page. when all rings are busy, other
    /// directions keep using their private buffers.
    Multishot,
}

// the pool owns admission order. each driver receives only this turn's
// FIFO prefix and must start both directions before servicing completions.
pub type Starts<'a> = vec_deque::Drain<'a, u32>;

enum Backend {
    Splice(Box<dyn Scheduler>, u32),
    Multishot(Multishot),
}

struct Pending {
    key: u64,
    streams: [TcpStream; 2],
    _pipes: Option<[(io::PipeReader, io::PipeWriter); 2]>,
    before: u64,
}

pub struct Pool {
    // retire the ring before releasing descriptors on early exit.
    backend: Option<Backend>,
    pub streams: Streams,
    slots: Vec<Option<Pending>>,
    free: Vec<usize>,
    starts: VecDeque<u32>,
    enters: u64,
    pub driver: Driver,
}

impl Pool {
    pub fn new(driver: Driver, capacity: usize) -> io::Result<Self> {
        // the shared tag and group tables have exactly MAX_RELAYS slots.
        if !(1..=MAX_RELAYS).contains(&capacity) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let backend = match driver {
            Driver::Splice => Backend::Splice(Box::new(User::new()?), 4096),
            Driver::BpfSplice => Backend::Splice(Box::new(Bpf::new()?), 65536),
            Driver::Multishot => Backend::Multishot(Multishot::new(capacity)?),
        };
        Ok(Self {
            backend: Some(backend),
            streams: Streams::default(),
            slots: (0..capacity).map(|_| None).collect(),
            free: (0..capacity).rev().collect(),
            starts: VecDeque::new(),
            enters: 0,
            driver,
        })
    }

    pub fn udp(&mut self) -> io::Result<(std::os::fd::BorrowedFd<'_>, &mut Streams)> {
        let fd = match &self.backend {
            Some(Backend::Splice(driver, _)) => driver.fd(),
            Some(Backend::Multishot(driver)) => driver.fd(),
            None => return Err(io::Error::other("ring retired")),
        };
        Ok((fd, &mut self.streams))
    }

    pub fn retire(&mut self) {
        if let Ok((fd, streams)) = self.udp() {
            streams.quiesce(fd);
        }
        self.backend = None;
    }

    fn backend(&mut self) -> io::Result<&mut Backend> {
        // never re-enter a ring with an unknown submission state.
        self.backend.as_mut().ok_or_else(|| io::Error::other("ring retired"))
    }

    pub fn admit(
        &mut self,
        key: u64,
        client: TcpStream,
        upstream: TcpStream,
    ) -> io::Result<usize> {
        // do not change socket flags or touch a live buffer group on overflow.
        let id = *self.free.last().ok_or(io::ErrorKind::WouldBlock)?;
        let pipes = match self.backend()? {
            Backend::Multishot(driver) => {
                driver.schedule(id, &client, &upstream);
                None
            }
            Backend::Splice(driver, window) => {
                let (batch, pipes) = Batch::new(&client, &upstream, *window)?;
                driver.schedule(id, batch);
                Some(pipes)
            }
        };
        self.free.pop();
        self.starts.push_back(id as u32);
        self.slots[id] = Some(Pending {
            key,
            streams: [client, upstream],
            _pipes: pipes,
            before: self.enters,
        });
        Ok(id)
    }

    pub fn available(&self) -> usize {
        self.free.len()
    }

    pub fn progress(&mut self, id: usize) -> io::Result<RelayProgress> {
        Ok(match self.backend()? {
            Backend::Splice(driver, _) => driver.progress(id),
            Backend::Multishot(driver) => driver.progress(id),
        })
    }

    pub fn cancel(&self, slot: usize, key: u64) {
        // a completed relay can leave its slot free or already reused.
        let Some(pending) = &self.slots[slot] else { return };
        if pending.key != key {
            return;
        }
        // wake idle polls without freeing a descriptor still in the kernel.
        for stream in &pending.streams {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    pub fn has_backlog(&self, limit: usize) -> bool {
        self.starts.len() > limit
    }

    pub fn turn(
        &mut self,
        control: &mut Control,
        limit: usize,
    ) -> io::Result<Option<(u64, io::Result<RelayStats>)>> {
        let starts = self.starts.drain(..limit.min(self.starts.len()));
        let backend = self
            .backend
            .as_mut()
            .ok_or_else(|| io::Error::other("ring retired"))?;
        let (enters, completed) = match backend {
            Backend::Splice(driver, _) => driver.turn(control, starts)?,
            Backend::Multishot(driver) => driver.turn(control, starts)?,
        };
        self.enters += enters;
        // control wakes and budget exits do not release a relay.
        let Some(id) = completed else { return Ok(None) };
        let report = match backend {
            Backend::Splice(driver, _) => driver.report(id),
            Backend::Multishot(driver) => driver.report(id)?,
        };
        let pending = self.slots[id].take().unwrap();
        self.free.push(id);
        let enters = self.enters - pending.before;
        Ok(Some((pending.key, report.map(|r| RelayStats { enters, ..r }))))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.retire();
    }
}
