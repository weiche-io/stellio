//! one-shot socket commands share the worker ring and cancellation protocol.
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};

use super::super::{Control, Event, Interest, POLL_CANCEL, uring};
use super::socket::{Source, Stream, check_owner};
use super::{Local, RelayPermit, current, request::Request};

pub struct Entry {
    socket: Source,
    permit: Option<RelayPermit>,
    request: Request,
    submitted: bool,
    waker: Option<Waker>,
    result: Option<i32>,
}

impl Entry {
    fn complete(&mut self, result: i32) {
        if let Request::Accept(fd) = &mut self.request
            && result >= 0
        {
            // the kernel installed a new descriptor even if cancellation lost.
            *fd = Some(unsafe { OwnedFd::from_raw_fd(result) });
        }
        self.result = Some(result);
    }
}

#[derive(Default)]
pub struct Waits {
    pending: VecDeque<u64>,
    live: HashMap<u64, Entry>,
    armed: usize,
    draining: bool,
}

impl Waits {
    pub fn active(&self) -> bool {
        self.armed != 0
    }

    pub fn prepare(&mut self, control: &mut Control) -> bool {
        let mut n = control.count as usize;
        while n < control.polls.len() {
            let Some(tag) = self.pending.pop_front() else { break };
            // a cancelled command or a racing CQE can retire this tag.
            let Some(entry) = self.live.get_mut(&tag) else { continue };
            if entry.result.is_some() {
                continue;
            }
            control.polls[n] = if entry.submitted {
                Interest { tag, fd: -1, ..Interest::default() }
            } else {
                let (mask, msg) = entry.request.args();
                entry.submitted = true;
                self.armed += 1;
                Interest { tag, fd: entry.socket.as_raw_fd(), mask, msg }
            };
            n += 1;
        }
        control.count = n as u32;
        !self.pending.is_empty()
    }

    pub fn stop(&mut self) {
        self.draining = true;
        self.pending.clear();
        for (&tag, entry) in &self.live {
            if entry.submitted && entry.result.is_none() {
                self.pending.push_back(tag);
            }
        }
    }

    pub fn quiesce(&mut self, fd: BorrowedFd<'_>, events: &[Event]) {
        // a fatal error or a panicking waker may have interrupted delivery of
        // the last batch. only entries still waiting for their CQE own an fd.
        for event in events {
            if let Some(entry) = self.live.get_mut(&event.tag)
                && entry.result.is_none()
                && matches!(entry.request, Request::Accept(_))
            {
                entry.complete(event.result);
            }
        }
        for (&tag, entry) in &mut self.live {
            if entry.submitted
                && entry.result.is_none()
                && entry.request.opcode() != 0
                && uring::cancel(&fd, tag).is_err()
            {
                // a failed issuer cannot prove the kernel released the payload.
                std::mem::forget(std::mem::replace(&mut entry.request, Request::Poll(0)));
            }
        }
    }

    pub fn finish(&mut self, event: Event) -> io::Result<(Option<Waker>, Option<Entry>)> {
        let tag = event.tag;
        if tag == POLL_CANCEL {
            // cancellation can race a completed operation. any other failure
            // risks leaving an abandoned listener open indefinitely.
            match -event.result {
                0 | libc::ENOENT | libc::EALREADY => return Ok((None, None)),
                e => return Err(io::Error::from_raw_os_error(e)),
            }
        }
        let entry = self
            .live
            .get_mut(&tag)
            .ok_or_else(|| io::Error::other("unknown socket completion"))?;
        entry.complete(event.result);
        self.armed -= 1;
        if self.draining {
            return Ok((None, None));
        }
        let wake = entry.waker.take();
        // release arbitrary socket and buffer guards outside the table borrow.
        let retired = if wake.is_none() { self.live.remove(&tag) } else { None };
        Ok((wake, retired))
    }
}

pub struct Registration {
    owner: Weak<Local>,
    tag: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Some(local) = self.owner.upgrade() else { return };
        let mut waits = local.waits.borrow_mut();
        let Some(entry) = waits.live.get_mut(&self.tag) else { return };
        // keep every address alive even while its SQE remains in the user SQ.
        if entry.submitted && entry.result.is_none() {
            entry.socket.cancel();
            entry.waker = None;
            waits.pending.push_back(self.tag);
        } else {
            let retired = waits.live.remove(&self.tag);
            drop(waits);
            drop(retired);
        }
    }
}

pub fn wait(socket: Rc<impl AsRawFd + 'static>, events: i16) -> Registration {
    register(Source::Shared(socket), Request::Poll(events as u32), None)
}

fn register(
    socket: Source,
    request: Request,
    permit: Option<RelayPermit>,
) -> Registration {
    let local = current();
    // reserve the high byte for the opcode and low tags for control events.
    let id = local
        .id()
        .checked_add(POLL_CANCEL + 1)
        .filter(|id| *id < 1 << 56)
        .expect("socket tag space exhausted");
    let tag = id | (request.opcode() as u64) << 56;
    let mut waits = local.waits.borrow_mut();
    waits.pending.push_back(tag);
    waits.live.insert(
        tag,
        Entry {
            socket,
            permit,
            request,
            submitted: false,
            waker: None,
            result: None,
        },
    );
    Registration { owner: Rc::downgrade(&local), tag }
}

// keep unpolled buffers outside the worker so constructing a future never
// submits work and moving it before the first poll does not bind an issuer.
pub enum Submission {
    New(Source, Request, Option<RelayPermit>),
    Pending(Registration),
}

pub fn submit(
    socket: Rc<Stream>,
    request: Request,
    permit: Option<RelayPermit>,
) -> Submission {
    Submission::New(Source::Tcp(socket, 0), request, permit)
}

pub fn shared(
    socket: Rc<dyn AsRawFd>,
    request: Request,
    permit: Option<RelayPermit>,
) -> Submission {
    Submission::New(Source::Shared(socket), request, permit)
}

impl Future for Submission {
    type Output = io::Result<(Request, usize, Option<RelayPermit>)>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let state = self.get_mut();
        if let Self::New(socket, request, permit) = state {
            let lease = std::task::ready!(socket.acquire(request, cx))?;
            let request = std::mem::replace(request, Request::Poll(0));
            // no receive window or payload means no kernel operation, even
            // for a peek that would otherwise wait for the low watermark.
            if matches!(&request, Request::Recv(buf, _) if buf.len() == buf.capacity())
                || matches!(&request, Request::Send(buf) if buf.is_empty())
                || matches!(&request, Request::Gather(msg) if msg.parts.is_empty())
            {
                return Poll::Ready(Ok((request, 0, permit.take())));
            }
            *state = Self::Pending(register(lease, request, permit.take()));
        }
        let Self::Pending(registration) = state else { unreachable!() };
        registration.complete(cx)
    }
}

impl Registration {
    fn complete(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<(Request, usize, Option<RelayPermit>)>> {
        // a borrowed socket can survive shutdown of the issuing worker.
        check_owner(&self.owner)?;
        let local = self.owner.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut waits = local.waits.borrow_mut();
        let entry = waits.live.get_mut(&self.tag).unwrap();
        let Some(n) = entry.result else {
            entry.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let entry = waits.live.remove(&self.tag).unwrap();
        self.owner = Weak::new();
        // a payload guard can register more work when dropped.
        drop(waits);
        if n < 0 {
            return Poll::Ready(Err(io::Error::from_raw_os_error(-n)));
        }
        Poll::Ready(Ok((entry.request, n as usize, entry.permit)))
    }
}

impl Future for Registration {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.complete(cx).map_ok(drop)
    }
}
