//! choose and open the worker's ring once, before admitting any work.
use std::io;

use super::{
    MAX_RELAYS, Scheduler, bpf::Bpf, multishot::Multishot, splice::Splice, user::User,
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

pub enum Backend {
    Splice(Box<dyn Scheduler>),
    Multishot(Multishot),
}

impl Driver {
    fn preferred(index: usize) -> Self {
        use Driver::*;
        // standalone runtimes use the first worker's preference.
        const CYCLE: [Driver; 4] = [Multishot, BpfSplice, Multishot, Splice];
        CYCLE[index % CYCLE.len()]
    }

    fn open(self, capacity: usize) -> io::Result<Backend> {
        Ok(match self {
            Self::Splice => Backend::Splice(Box::new(Splice::<User>::new(capacity)?)),
            Self::BpfSplice => Backend::Splice(Box::new(Splice::<Bpf>::new(capacity)?)),
            Self::Multishot => Backend::Multishot(Multishot::new(capacity)?),
        })
    }
}

pub struct Selected {
    pub driver: Driver,
    pub backend: Backend,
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
