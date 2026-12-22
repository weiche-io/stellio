//! one issuer owns the ring and descriptors until the last completion.
use std::collections::VecDeque;
use std::io;
use std::net::{Shutdown, TcpStream};

use slab::Slab;

use super::runtime::datagram::Streams;
use super::{Control, RelayProgress, RelayStats, driver::Backend};

// never re-enter a ring with an unknown submission state.
fn retired() -> io::Error {
    io::Error::other("ring retired")
}

struct Pending {
    key: u64,
    streams: [TcpStream; 2],
    before: u64,
}

pub struct Pool {
    // retire the ring before releasing descriptors on early exit.
    backend: Option<Box<dyn Backend>>,
    pub streams: Streams,
    slots: Slab<Pending>,
    capacity: usize,
    starts: VecDeque<u32>,
    enters: u64,
}

impl Pool {
    pub fn new(capacity: usize, backend: Box<dyn Backend>) -> Self {
        Self {
            backend: Some(backend),
            streams: Streams::default(),
            slots: Slab::with_capacity(capacity),
            capacity,
            starts: VecDeque::new(),
            enters: 0,
        }
    }

    pub fn udp(&mut self) -> io::Result<(std::os::fd::BorrowedFd<'_>, &mut Streams)> {
        let fd = self.backend.as_ref().ok_or_else(retired)?.fd();
        Ok((fd, &mut self.streams))
    }

    pub fn retire(&mut self, deadline: std::time::Instant) -> io::Result<()> {
        if let Ok((fd, streams)) = self.udp() {
            streams.quiesce(fd, deadline);
        }
        match self.backend.take() {
            Some(mut backend) => backend.quiesce(deadline),
            None => Ok(()),
        }
    }

    pub fn admit(&mut self, key: u64, streams: [TcpStream; 2]) -> io::Result<usize> {
        let slot = self.slots.vacant_entry();
        let id = slot.key();
        // the slab can grow, but the ring's slot table is fixed at startup.
        if id >= self.capacity {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.backend.as_mut().ok_or_else(retired)?.admit(id, &streams)?;
        slot.insert(Pending { key, streams, before: self.enters });
        self.starts.push_back(id as u32);
        Ok(id)
    }

    pub fn running(&self) -> usize {
        self.slots.len()
    }

    pub fn progress(&mut self, id: usize) -> io::Result<RelayProgress> {
        Ok(self.backend.as_mut().ok_or_else(retired)?.progress(id))
    }

    pub fn cancel(&self, slot: usize, key: u64) {
        // a completed relay can leave its slot free or already reused.
        let Some(pending) = self.slots.get(slot) else { return };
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
        let backend = self.backend.as_mut().ok_or_else(retired)?;
        let starts = self.starts.drain(..limit.min(self.starts.len()));
        let (enters, completed) = backend.turn(control, starts)?;
        self.enters += enters;
        // control wakes and budget exits do not release a relay.
        let Some(id) = completed else { return Ok(None) };
        let report = backend.report(id)?;
        let pending = self.slots.remove(id);
        let enters = self.enters - pending.before;
        Ok(Some((pending.key, report.map(|r| RelayStats { enters, ..r }))))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let _ = self.retire(super::uring::retirement_deadline());
    }
}
