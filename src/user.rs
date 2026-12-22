//! one SQE per branch may be outstanding. user_data routes each CQE.

use std::io;

use io_uring::opcode::{AsyncCancel, PollAdd, RecvMsgMulti, Shutdown, Splice};
use io_uring::{IoUring, cqueue, squeue::Entry, types::Fd};

use super::splice::{Batch, Lane};
use super::{CONTROL_TAG, Control, Event, MAX_RELAYS, POLL_CANCEL, Scheduler, UDP_TAG};

pub struct User {
    ring: IoUring,
    slots: Vec<Batch>,
    ready: Vec<usize>,
    done: Vec<usize>,
    // the CQ iterator consumes on read. preserve the first non-batch CQE.
    deferred: Option<cqueue::Entry>,
}

impl User {
    pub fn new() -> io::Result<Self> {
        // allow two tags per relay plus the runtime wake and deadline polls.
        let ring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .setup_taskrun_flag()
            .setup_no_sqarray()
            .build(2 * MAX_RELAYS as u32 + 2)?;
        Ok(Self {
            ring,
            slots: vec![Batch::default(); MAX_RELAYS],
            ready: Vec::new(),
            done: Vec::new(),
            deferred: None,
        })
    }

    fn queue(ring: &mut IoUring, entry: Entry, tag: u64) -> io::Result<()> {
        // the issuer retains socket descriptors and recvmsg storage
        // through the terminal CQE, including a racing cancellation.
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

impl Lane {
    fn next(&mut self) -> Option<Entry> {
        // wait for the outstanding CQE and never repeat a completed FIN.
        if self.pending != 0 || self.done != 0 {
            return None;
        }
        self.pending = 1;
        let output = Fd(self.output);
        let input = Fd(self.input);
        Some(if self.eof != 0 {
            Shutdown::new(output, libc::SHUT_WR).build()
        } else if self.polling != 0 {
            if self.buffered != 0 {
                PollAdd::new(output, libc::POLLOUT as u32).build()
            } else {
                PollAdd::new(input, libc::POLLIN as u32).build()
            }
        } else if self.buffered != 0 {
            Splice::new(Fd(self.reader), -1, output, -1, self.buffered).build()
        } else {
            Splice::new(input, -1, Fd(self.writer), -1, self.window).build()
        })
    }

    fn complete(&mut self, result: i32) {
        self.completions += 1;
        // a nonblocking splice can stall on either socket. keep buffered
        // bytes and resume the same splice after a one-shot readiness wait.
        if result == -libc::EAGAIN && self.eof == 0 && self.polling == 0 {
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
        } else if self.eof != 0 {
            self.done = 1;
        } else if self.buffered != 0 {
            // zero output with data pending would spin forever.
            if result == 0 {
                self.error = -libc::EIO;
                return;
            }
            self.buffered -= result as u32;
            self.bytes += result as u64;
        } else if result == 0 {
            self.eof = 1;
        } else {
            let n = result as u32;
            if n == self.window && self.window < 65536 {
                self.window *= 2;
            } else if n < self.window / 2 && self.window > 4096 {
                self.window /= 2;
            }
            self.buffered = n;
        }
    }
}

const CANCEL: u64 = 2;

impl Scheduler for User {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::{AsRawFd, BorrowedFd};
        // the borrow cannot outlive this driver's IoUring.
        unsafe { BorrowedFd::borrow_raw(self.ring.as_raw_fd()) }
    }

    fn progress(&mut self, id: usize) -> super::RelayProgress {
        self.slots[id].progress()
    }

    fn schedule(&mut self, id: usize, batch: Batch) {
        self.slots[id] = batch;
        self.ready.push(id);
    }

    fn turn(&mut self, control: &mut Control) -> io::Result<(u64, bool)> {
        for (i, &fd) in control.fd.iter().enumerate() {
            // polls are one-shot. a live one still references this descriptor.
            if control.armed & (1 << i) == 0 {
                let poll = PollAdd::new(Fd(fd), libc::POLLIN as u32).build();
                Self::queue(&mut self.ring, poll, CONTROL_TAG + i as u64)?;
                control.armed |= 1 << i;
            }
        }
        while control.count != 0 {
            control.count -= 1;
            let wait = control.polls[control.count as usize];
            let (op, tag) = if wait.fd < 0 {
                (AsyncCancel::new(wait.tag).build(), POLL_CANCEL)
            } else if wait.tag & UDP_TAG != 0 {
                let recv = RecvMsgMulti::new(
                    Fd(wait.fd),
                    wait.msg as *const libc::msghdr,
                    wait.mask as u16,
                );
                (recv.build(), wait.tag)
            } else {
                (PollAdd::new(Fd(wait.fd), wait.mask).build(), wait.tag)
            };
            Self::queue(&mut self.ring, op, tag)?;
        }
        let enters = self.drive(control)?;
        control.probe.left =
            self.ring.completion().len() as u32 + u32::from(self.deferred.is_some());
        Ok((enters, !self.done.is_empty()))
    }

    fn pop(&mut self) -> (usize, Batch) {
        let id = self.done.pop().unwrap();
        (id, self.slots[id])
    }
}

impl User {
    fn drive(&mut self, control: &mut Control) -> io::Result<u64> {
        let mut enters = 0;
        while let Some(id) = self.ready.pop() {
            self.advance(id)?;
        }
        while self.done.is_empty() {
            // return to local tasks even under continuous completions.
            if control.budget != 0 {
                control.budget -= 1;
                if control.budget == 0 {
                    break;
                }
            }
            let next = self.deferred.take().or_else(|| self.ring.completion().next());
            if let Some(cqe) = next {
                if cqe.user_data() >= POLL_CANCEL {
                    control
                        .probe
                        .consume(cqe.user_data() & UDP_TAG != 0 && cqe.result() > 0);
                    control.events[control.received as usize] = Event {
                        tag: cqe.user_data(),
                        result: cqe.result(),
                        flags: cqe.flags(),
                    };
                    control.received += 1;
                    if control.received == control.limit {
                        break;
                    }
                    continue;
                }
                if control.received != 0 {
                    // return the batch before advancing a relay or consuming a timer.
                    self.deferred = Some(cqe);
                    break;
                }
                // a control event never owns a relay slot.
                if cqe.user_data() >= CONTROL_TAG {
                    control.probe.consume(false);
                    if cqe.result() < 0 {
                        return Err(io::Error::from_raw_os_error(-cqe.result()));
                    }
                    control.armed &= !(1 << (cqe.user_data() - CONTROL_TAG));
                    break;
                }
                let id = (cqe.user_data() >> 2) as usize;
                let lane = cqe.user_data() & 3;
                let batch = &mut self.slots[id];
                let mut payload = false;
                let before = control.budget != 0 && batch.blocked();
                if lane == CANCEL {
                    batch.cancel = 2;
                } else {
                    // drain a cancelled peer without obscuring the first error.
                    let failed = batch.failed().is_some();
                    let branch = &mut batch.branches[lane as usize];
                    payload = !failed
                        && cqe.result() > 0
                        && branch.polling == 0
                        && branch.eof == 0;
                    branch.pending = 0;
                    if !failed {
                        branch.complete(cqe.result());
                    }
                }
                if control.budget != 0 {
                    control.probe.consume(payload);
                    control.probe.stalled = control.probe.stalled
                        + u32::from(batch.blocked())
                        - u32::from(before);
                }
                self.advance(id)?;
                continue;
            }
            // never park with an undelivered socket event.
            if control.received != 0 {
                break;
            }
            if control.mode != 0 {
                // a deferred completion may need GETEVENTS even with an
                // empty SQ. submit_and_wait(0) honors TASKRUN and overflow.
                let sq = self.ring.submission();
                if sq.is_empty() && !sq.taskrun() && !sq.cq_overflow() {
                    break;
                }
            }
            enters += 1;
            match self.ring.submit_and_wait(usize::from(control.mode == 0)) {
                Ok(_) => (),
                // the SQ head records which entries were actually consumed.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(e),
            }
        }
        Ok(enters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn return_polls_before_the_following_interrupt() -> io::Result<()> {
        let mut user = User::new()?;
        let socket = std::net::UdpSocket::bind("[::1]:0")?;
        // preload a deterministic CQ prefix. a writable socket completes
        // immediately, including the stand-in for the timer poll.
        for tag in [POLL_CANCEL + 1, POLL_CANCEL + 2, CONTROL_TAG + 1] {
            let poll = PollAdd::new(Fd(socket.as_raw_fd()), libc::POLLOUT as u32);
            User::queue(&mut user.ring, poll.build(), tag)?;
        }
        user.ring.submit_and_wait(3)?;
        let mut control = Control {
            armed: 3,
            budget: 24,
            limit: 8,
            mode: 1,
            ..Control::default()
        };
        user.turn(&mut control)?;
        // the interrupt belongs to the next turn even though the CQ
        // iterator had to read it. readiness bits never count as payload.
        assert_eq!(control.events().len(), 2);
        assert_eq!(control.events[0].tag, POLL_CANCEL + 1);
        assert_eq!(control.events[1].tag, POLL_CANCEL + 2);
        assert_eq!((control.armed, control.probe.left), (3, 1));
        assert_eq!((control.probe.taken, control.probe.data), (2, 0));

        control.received = 0;
        control.probe.roll();
        user.turn(&mut control)?;
        // no additional submission or wake is needed to disarm the timer.
        assert_eq!((control.armed, control.probe.left), (1, 0));
        assert_eq!((control.probe.taken, control.probe.data), (1, 0));
        Ok(())
    }
}
