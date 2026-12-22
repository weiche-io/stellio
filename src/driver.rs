//! choose and open the worker's ring once, before admitting any work.
use std::collections::vec_deque;
use std::io;
use std::net::TcpStream;
use std::os::fd::BorrowedFd;

use super::{
    Control, MAX_RELAYS, RelayProgress, RelayStats, bpf::Bpf, multishot::Multishot,
    splice::Splice, user::User,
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

// the issuer owns the sockets. a backend owns everything else needed to
// run the slot until both directions and any cancellation have drained.
pub trait Backend {
    fn fd(&self) -> BorrowedFd<'_>;
    fn admit(
        &mut self,
        id: usize,
        client: &TcpStream,
        upstream: &TcpStream,
    ) -> io::Result<()>;
    fn progress(&mut self, id: usize) -> RelayProgress;
    fn turn(
        &mut self,
        control: &mut Control,
        starts: Starts<'_>,
    ) -> io::Result<(u64, Option<usize>)>;

    // an outer error retires the ring. an inner error finishes just this
    // relay and returns the slot to the pool.
    fn report(&mut self, id: usize) -> io::Result<io::Result<RelayStats>>;
}

impl Driver {
    fn preferred(index: usize) -> Self {
        use Driver::*;
        // standalone runtimes use the first worker's preference.
        const CYCLE: [Driver; 4] = [Multishot, BpfSplice, Multishot, Splice];
        CYCLE[index % CYCLE.len()]
    }

    fn open(self, capacity: usize) -> io::Result<Box<dyn Backend>> {
        Ok(match self {
            Self::Splice => Box::new(Splice::<User>::new(capacity)?),
            Self::BpfSplice => Box::new(Splice::<Bpf>::new(capacity)?),
            Self::Multishot => Box::new(Multishot::new(capacity)?),
        })
    }
}

pub struct Selected {
    pub driver: Driver,
    pub backend: Box<dyn Backend>,
    pub setup_error: Option<io::Error>,
}

pub fn open(capacity: usize, index: usize) -> io::Result<Selected> {
    // the shared tag and group tables have exactly MAX_RELAYS slots.
    if !(1..=MAX_RELAYS).contains(&capacity) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let preferred = Driver::preferred(index);
    let (driver, backend, setup_error) = match preferred.open(capacity) {
        Ok(backend) => (preferred, backend, None),
        // only startup can fall back. a live ring owns outstanding requests.
        Err(error) if preferred != Driver::Splice => {
            (Driver::Splice, Driver::Splice.open(capacity)?, Some(error))
        }
        Err(error) => return Err(error),
    };
    Ok(Selected { driver, backend, setup_error })
}
