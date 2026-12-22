//! multishot registrations persist across receive futures. the listener
//! and its provided ring retire together after the last kernel completion.
mod buffers;
pub use self::buffers::Selected;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use io_uring::cqueue;

use self::buffers::Buffers;
use super::super::{Control, Event, Interest, UDP_TAG, uring};
use super::{Local, Worker, current};

#[derive(PartialEq)]
enum State {
    Idle,
    Queued,
    Armed,
    Closing,
}

struct Entry {
    socket: Rc<dyn AsRawFd>,
    buffers: Rc<Buffers>,
    state: State,
    ready: VecDeque<io::Result<Selected>>,
    waker: Option<Waker>,
}

#[derive(Default)]
pub struct Streams {
    pending: VecDeque<u64>,
    live: HashMap<u64, Entry>,
    free: Vec<u16>,
    groups: u16,
    armed: usize,
}

impl Streams {
    pub fn prepare(&mut self, control: &mut Control) -> (bool, bool) {
        // leave half the command batch for polls and poll cancellations.
        while control.count < (control.polls.len() / 2) as u32 {
            let Some(tag) = self.pending.pop_front() else { break };
            // a final CQE or an early drop can retire a queued command.
            let Some(entry) = self.live.get_mut(&tag) else { continue };
            let fd = match entry.state {
                State::Closing => -1,
                State::Queued => {
                    entry.state = State::Armed;
                    self.armed += 1;
                    entry.socket.as_raw_fd()
                }
                // the terminal CQE can overtake a shutdown cancellation.
                _ => continue,
            };
            control.polls[control.count as usize] = Interest {
                tag,
                fd,
                mask: entry.buffers.group.into(),
                msg: (&raw const entry.buffers.msg) as u64,
            };
            control.count += 1;
        }
        (self.armed != 0, !self.pending.is_empty())
    }

    fn completion(&mut self, cqe: Event) -> io::Result<(&mut Entry, bool)> {
        // only the original recvmsg's terminal CQE retires an armed request.
        let entry = self
            .live
            .get_mut(&cqe.tag)
            .ok_or_else(|| io::Error::other("unknown recvmsg completion"))?;
        let closing = entry.state == State::Closing;
        if !cqueue::more(cqe.flags) {
            self.armed -= 1;
            entry.state = State::Idle;
        }
        Ok((entry, closing))
    }

    fn finish(
        &mut self,
        fd: BorrowedFd<'_>,
        cqe: Event,
    ) -> io::Result<(Option<Waker>, Option<Entry>)> {
        let (entry, closing) = self.completion(cqe)?;
        if closing {
            // ignore racing packets. the entire group is about to retire.
            let retired = (!cqueue::more(cqe.flags)).then(|| self.remove(fd, cqe.tag));
            return Ok((None, retired));
        }
        let selected = cqueue::buffer_select(cqe.flags)
            .map(|bid| entry.buffers.select(bid, cqe.result.max(0) as usize))
            .transpose()?;
        if cqe.result >= 0 {
            // even an empty UDP payload carries a recvmsg header and a bid.
            let data =
                selected.ok_or_else(|| io::Error::other("missing recvmsg buffer"))?;
            entry.ready.push_back(Ok(data));
        } else if cqe.result != -libc::ENOBUFS {
            entry.ready.push_back(Err(io::Error::from_raw_os_error(-cqe.result)));
        }
        Ok((entry.waker.take(), None))
    }

    fn remove(&mut self, fd: BorrowedFd<'_>, tag: u64) -> Entry {
        let entry = self.live.remove(&tag).unwrap();
        // a failed detach must not recycle a still registered group id.
        if entry.buffers.detach(fd).is_ok() {
            self.free.push(entry.buffers.group);
        }
        entry
    }

    fn stop(&mut self) {
        // discard unsubmitted receives, preserving cancellations already queued.
        self.pending
            .retain(|tag| self.live.get(tag).is_some_and(|e| e.state == State::Closing));
        for (&tag, entry) in &mut self.live {
            if entry.state == State::Armed {
                entry.state = State::Closing;
                self.pending.push_back(tag);
            }
        }
    }

    pub fn quiesce(&self, fd: BorrowedFd<'_>) {
        for (&tag, entry) in &self.live {
            if matches!(entry.state, State::Armed | State::Closing)
                && uring::cancel(&fd, tag).is_err()
            {
                // on a failed synchronous cancel the kernel may still write.
                std::mem::forget(entry.buffers.clone());
            }
        }
    }
}

impl Worker {
    pub(super) fn drain(&mut self) -> io::Result<()> {
        let mut pool = self.local.pool.borrow_mut();
        let mut waits = self.local.waits.borrow_mut();
        if pool.streams.armed == 0 && !waits.active() {
            return Ok(());
        }
        pool.streams.stop();
        waits.stop();
        // DEFER_TASKRUN can leave the socket reference on the issuer's work
        // list after sync cancel. drive the ring without polling user futures.
        // a missing completion on a failed ring must not hang the destructor.
        let deadline = Instant::now() + Duration::from_secs(1);
        while pool.streams.armed != 0 || waits.active() {
            // report a forced retirement to explicit shutdown callers.
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let (_, more) =
                self.clock.control.prepare(&mut pool.streams, Some(&mut waits));
            let budget = super::Budget::for_deadline(Some(deadline));
            self.clock.arm(Some(deadline), more, budget)?;
            let control = &mut self.clock.control;
            // shutdown must not start a relay still waiting in the admission FIFO.
            pool.turn(control, 0)?;
            // collect accepted descriptors without waking tasks during drain.
            for &event in control.events() {
                if event.tag & UDP_TAG != 0 {
                    pool.streams.completion(event)?;
                } else {
                    waits.finish(event)?;
                }
            }
            self.clock.consume()?;
        }
        Ok(())
    }
}

impl Local {
    pub fn receive(&self, packet: Event) -> io::Result<()> {
        let (wake, retired) = {
            let mut pool = self.pool.borrow_mut();
            let (fd, streams) = pool.udp()?;
            streams.finish(fd, packet)?
        };
        // a protocol socket's guard can start or drop other registrations.
        drop(retired);
        if let Some(waker) = wake {
            waker.wake();
        }
        Ok(())
    }
}

pub struct Receiver {
    local: Weak<Local>,
    tag: u64,
}

impl Receiver {
    pub fn new(socket: Rc<dyn AsRawFd>, count: u16, payload: usize) -> io::Result<Self> {
        let local = current();
        let tag = local.id() | UDP_TAG;
        let mut pool = local.pool.borrow_mut();
        let (fd, streams) = pool.udp()?;
        // use the upper half of group ids, disjoint from the TCP leases.
        let group = match streams.free.pop() {
            Some(group) => group,
            None if streams.groups < 32768 => {
                streams.groups += 1;
                u16::MAX - (streams.groups - 1)
            }
            None => return Err(io::ErrorKind::WouldBlock.into()),
        };
        let buffers = Buffers::new(fd, group, count, payload).inspect_err(|_| {
            streams.free.push(group);
        })?;
        streams.live.insert(
            tag,
            Entry {
                socket,
                buffers,
                state: State::Idle,
                ready: VecDeque::with_capacity(count.into()),
                waker: None,
            },
        );
        Ok(Self { local: Rc::downgrade(&local), tag })
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Selected>> {
        let local = self.local.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        // a foreign issuer cannot drive this registration or its waker.
        if !Rc::ptr_eq(&local, &current()) {
            return Poll::Ready(Err(io::Error::other(
                "recvmsg belongs to another worker",
            )));
        }
        let mut pool = local.pool.borrow_mut();
        let (_, streams) = pool.udp()?;
        let entry = streams.live.get_mut(&self.tag).unwrap();
        if let Some(packet) = entry.ready.pop_front() {
            return Poll::Ready(packet);
        }
        if entry.state == State::Idle && !entry.buffers.exhausted(cx.waker()) {
            streams.pending.push_back(self.tag);
            entry.state = State::Queued;
        }
        entry.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        let Some(local) = self.local.upgrade() else { return };
        let mut pool = local.pool.borrow_mut();
        let Ok((fd, streams)) = pool.udp() else { return };
        let entry = streams.live.get_mut(&self.tag).unwrap();
        if entry.state == State::Armed {
            entry.state = State::Closing;
            streams.pending.push_back(self.tag);
        } else {
            // release the issuer borrow before the application guard.
            let retired = streams.remove(fd, self.tag);
            drop(pool);
            drop(retired);
        }
    }
}
