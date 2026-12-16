//! one issuer owns the ring and descriptors until the last completion.
use std::io;
use std::net::{Shutdown, TcpStream};

use super::runtime::datagram::Streams;
use super::{
    Control, MAX_RELAYS, Relay, RelayProgress, Scheduler, bpf::Bpf, multishot::Multishot,
    splice::Batch, user::User,
};

/// resident relay driver selected when a worker starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    Splice,
    BpfSplice,
    Multishot,
}

enum Driver {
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
    driver: Option<Driver>,
    pub streams: Streams,
    slots: Vec<Option<Pending>>,
    free: Vec<usize>,
    enters: u64,
    pub strategy: Strategy,
}

impl Pool {
    pub fn new(strategy: Strategy, capacity: usize) -> io::Result<Self> {
        // the shared tag and group tables have exactly MAX_RELAYS slots.
        if !(1..=MAX_RELAYS).contains(&capacity) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let driver = match strategy {
            Strategy::Splice => Driver::Splice(Box::new(User::new()?), 4096),
            Strategy::BpfSplice => Driver::Splice(Box::new(Bpf::new()?), 65536),
            Strategy::Multishot => Driver::Multishot(Multishot::new(capacity)?),
        };
        Ok(Self {
            driver: Some(driver),
            streams: Streams::default(),
            slots: (0..capacity).map(|_| None).collect(),
            free: (0..capacity).rev().collect(),
            enters: 0,
            strategy,
        })
    }

    pub fn udp(&mut self) -> io::Result<(std::os::fd::BorrowedFd<'_>, &mut Streams)> {
        let fd = match &self.driver {
            Some(Driver::Splice(driver, _)) => driver.fd(),
            Some(Driver::Multishot(driver)) => driver.fd(),
            None => return Err(io::Error::other("ring retired")),
        };
        Ok((fd, &mut self.streams))
    }

    fn retire(&mut self) {
        if let Ok((fd, streams)) = self.udp() {
            streams.quiesce(fd);
        }
        self.driver = None;
    }

    fn driver(&mut self) -> io::Result<&mut Driver> {
        // never re-enter a ring with an unknown submission state.
        self.driver.as_mut().ok_or_else(|| io::Error::other("ring retired"))
    }

    pub fn admit(
        &mut self,
        key: u64,
        client: TcpStream,
        upstream: TcpStream,
    ) -> io::Result<usize> {
        // do not change socket flags or touch a live buffer group on overflow.
        let id = *self.free.last().ok_or(io::ErrorKind::WouldBlock)?;
        let pipes = match self.driver()? {
            Driver::Multishot(driver) => {
                driver.schedule(id, &client, &upstream);
                None
            }
            Driver::Splice(driver, window) => {
                let (batch, pipes) = Batch::new(&client, &upstream, *window)?;
                driver.schedule(id, batch);
                Some(pipes)
            }
        };
        self.free.pop();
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
        Ok(match self.driver()? {
            Driver::Splice(driver, _) => driver.progress(id),
            Driver::Multishot(driver) => driver.progress(id),
        })
    }

    pub fn cancel(&self, key: u64) {
        // wake idle polls without freeing a descriptor still in the kernel.
        if let Some(slot) = self.slots.iter().flatten().find(|p| p.key == key) {
            for stream in &slot.streams {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    pub fn turn(
        &mut self,
        control: &mut Control,
    ) -> io::Result<Option<(u64, io::Result<Relay>)>> {
        let result = self.advance(control);
        // a failed submission or unknown buffer cursor prevents slot reuse.
        if result.is_err() {
            self.retire();
        }
        result
    }

    fn advance(
        &mut self,
        control: &mut Control,
    ) -> io::Result<Option<(u64, io::Result<Relay>)>> {
        let (enters, completed) = match self.driver()? {
            Driver::Splice(driver, _) => driver.turn(control)?,
            Driver::Multishot(driver) => driver.turn(control)?,
        };
        self.enters += enters;
        // control wakes and budget exits do not release a relay.
        if !completed {
            return Ok(None);
        }
        let (id, report) = match self.driver()? {
            Driver::Splice(driver, _) => {
                let (id, batch) = driver.pop();
                (id, batch.report())
            }
            Driver::Multishot(driver) => driver.pop()?,
        };
        let pending = self.slots[id].take().unwrap();
        self.free.push(id);
        let enters = self.enters - pending.before;
        Ok(Some((pending.key, report.map(|r| Relay { enters, ..r }))))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.retire();
    }
}
