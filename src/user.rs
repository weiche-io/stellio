//! one SQE per branch may be outstanding. user_data routes each CQE.

use std::io;

use io_uring::opcode::{AsyncCancel, Fsync, PollAdd, Shutdown, Splice};
use io_uring::{IoUring, squeue::Entry, types::Fd};

use super::plan::{Batch, Program};
use super::{MAX_RELAYS, Scheduler};

pub struct User {
    ring: IoUring,
    slots: Vec<Batch>,
    ready: Vec<usize>,
    done: Vec<usize>,
}

impl User {
    pub fn new() -> io::Result<Self> {
        // at most two live tags per slot, even during sibling cancellation.
        let ring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_no_sqarray()
            .build(2 * MAX_RELAYS as u32)?;
        Ok(Self {
            ring,
            slots: vec![Batch::default(); MAX_RELAYS],
            ready: Vec::new(),
            done: Vec::new(),
        })
    }

    fn queue(ring: &mut IoUring, entry: Entry, tag: u64) -> io::Result<()> {
        // all SQEs are pointer-free and single-shot. the issuer holds the
        // descriptors until both directions and the cancellation complete.
        unsafe { ring.submission().push(&entry.user_data(tag)) }
            .map_err(|_| io::Error::other("relay SQ is full"))
    }

    fn advance(&mut self, id: usize) -> io::Result<()> {
        let base = (id as u64) << 2;
        let batch = &mut self.slots[id];
        if batch.failed().is_none() {
            for (lane, branch) in batch.branches.iter_mut().enumerate() {
                if let Some(entry) = branch.next() {
                    Self::queue(&mut self.ring, entry, base | lane as u64)?;
                }
            }
        }
        let pending = batch.branches.iter().position(|p| p.pending != 0);
        if pending.is_none() && batch.cancel != 1 {
            self.done.push(id);
        } else if batch.failed().is_some()
            && batch.cancel == 0
            && let Some(lane) = pending
        {
            // a failed branch can leave its own peer waiting indefinitely.
            let entry = AsyncCancel::new(base | lane as u64).build();
            Self::queue(&mut self.ring, entry, base | CANCEL)?;
            batch.cancel = 1;
        }
        Ok(())
    }
}

impl Program {
    fn next(&mut self) -> Option<Entry> {
        while self.pc < self.len && self.pending == 0 {
            let op = &self.steps[self.pc as usize];
            let fd = Fd(op.fd);
            let entry = match op.code as u8 {
                PollAdd::CODE => PollAdd::new(fd, op.input as u32).build(),
                Fsync::CODE => Fsync::new(fd).build(),
                Shutdown::CODE => Shutdown::new(fd, libc::SHUT_WR).build(),
                Splice::CODE => {
                    if op.result == op.limit {
                        self.pc += 1;
                        continue;
                    }
                    if self.polling != 0 {
                        if self.buffered != 0 {
                            PollAdd::new(fd, libc::POLLOUT as u32).build()
                        } else {
                            PollAdd::new(Fd(op.input), libc::POLLIN as u32).build()
                        }
                    } else if self.buffered != 0 {
                        Splice::new(Fd(self.reader), -1, fd, -1, self.buffered).build()
                    } else {
                        let len = (op.limit - op.result).min(self.window.into()) as u32;
                        Splice::new(Fd(op.input), -1, Fd(self.writer), -1, len).build()
                    }
                }
                _ => unreachable!("unknown plan instruction"),
            };
            self.pending = 1;
            return Some(entry);
        }
        None
    }

    fn complete(&mut self, result: i32) {
        self.completions += 1;
        let op = &mut self.steps[self.pc as usize];
        // a nonblocking splice can stall on either socket. keep buffered
        // bytes and resume the same splice after a one-shot readiness wait.
        if result == -libc::EAGAIN && op.code == Splice::CODE as u32 && self.polling == 0
        {
            self.polling = 1;
            if self.buffered == 0 {
                self.read_waits += 1;
            } else {
                self.write_waits += 1;
            }
        } else if result < 0 {
            self.error = result;
        } else if self.polling != 0 {
            self.polling = 0;
        } else if op.code != Splice::CODE as u32 {
            op.result = result as u64;
            self.pc += 1;
        } else if self.buffered != 0 {
            // zero output with data pending would spin forever.
            if result == 0 {
                self.error = -libc::EIO;
                return;
            }
            self.buffered -= result as u32;
            op.result += result as u64;
        } else if result == 0 {
            op.eof = 1;
            self.pc += 1;
        } else {
            let n = result as u32;
            let demand = (op.limit - op.result).min(self.window.into()) as u32;
            if n == self.window && self.window < 65536 {
                self.window *= 2;
                self.grows += 1;
            } else if n < demand / 2 && self.window > 4096 {
                self.window /= 2;
                self.shrinks += 1;
            }
            self.buffered = n;
        }
    }
}

const CANCEL: u64 = 2;

impl Scheduler for User {
    fn schedule(&mut self, id: usize, batch: Batch) {
        self.slots[id] = batch;
        self.ready.push(id);
    }

    fn wait(&mut self, count: usize) -> io::Result<u64> {
        let mut enters = 0;
        while let Some(id) = self.ready.pop() {
            self.advance(id)?;
        }
        while self.done.len() < count {
            let next = self.ring.completion().next();
            if let Some(cqe) = next {
                let id = (cqe.user_data() >> 2) as usize;
                let lane = cqe.user_data() & 3;
                let batch = &mut self.slots[id];
                if lane == CANCEL {
                    batch.cancel = 2;
                } else {
                    // drain a cancelled peer without obscuring the first error.
                    let failed = batch.failed().is_some();
                    let branch = &mut batch.branches[lane as usize];
                    branch.pending = 0;
                    if !failed {
                        branch.complete(cqe.result());
                    }
                }
                self.advance(id)?;
                continue;
            }
            enters += 1;
            match self.ring.submit_and_wait(1) {
                Ok(_) => (),
                // the SQ head records which entries were actually consumed.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(e),
            }
        }
        Ok(enters)
    }

    fn pop(&mut self) -> (usize, Batch) {
        let id = self.done.pop().unwrap();
        (id, self.slots[id])
    }
}
