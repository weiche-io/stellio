//! one-shot socket commands share the worker ring and cancellation protocol.
use super::slots::Slots;
use compio_buf::BufResult;
use std::cell::RefCell;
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
    abandoned: bool,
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
    live: Slots<Entry>,
    armed: usize,
    draining: bool,
    returned: Returned,
}

// only used at worker teardown. a borrowed future may outlive the issuer,
// but must not keep its ring, task graph, descriptors or permits alive.
type Returned = Rc<RefCell<HashMap<u64, BufResult<usize, Request>>>>;

/// translate a terminal CQE without conflating EOF and a failed transfer.
fn status(n: i32) -> io::Result<usize> {
    if n < 0 { Err(io::Error::from_raw_os_error(-n)) } else { Ok(n as usize) }
}

impl Drop for Waits {
    fn drop(&mut self) {
        let mut returned = self.returned.borrow_mut();
        for (tag, entry) in self.live.iter_mut() {
            // a reserved prefix belongs to a relay session that expired
            // with the worker. never report success without its permit.
            if !entry.abandoned
                && entry.permit.is_none()
                && matches!(
                    entry.request,
                    Request::Recv(..) | Request::Send(_) | Request::Gather(_)
                )
            {
                // a successful CQE may already have consumed bytes before
                // the owner was polled. only shutdown cancellation loses progress.
                let result = match entry.result {
                    Some(n) if n != -libc::ECANCELED => status(n),
                    _ => Err(io::ErrorKind::BrokenPipe.into()),
                };
                let request = std::mem::replace(&mut entry.request, Request::Poll(0));
                returned.insert(tag, BufResult(result, request));
            }
        }
    }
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
            let Some(entry) = self.live.get_mut(tag) else { continue };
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
        for (tag, entry) in self.live.iter() {
            if entry.submitted && entry.result.is_none() {
                self.pending.push_back(tag);
            }
        }
    }

    pub fn quiesce(
        &mut self,
        fd: BorrowedFd<'_>,
        events: &[Event],
        deadline: std::time::Instant,
    ) {
        // a fatal error or a panicking waker may have interrupted delivery of
        // the last batch. only entries still waiting for their CQE own an fd.
        for event in events {
            if let Some(entry) = self.live.get_mut(event.tag)
                && entry.result.is_none()
                && matches!(entry.request, Request::Accept(_))
            {
                entry.complete(event.result);
            }
        }
        for (tag, entry) in self.live.iter_mut() {
            if entry.submitted
                && entry.result.is_none()
                && entry.request.opcode() != 0
                && uring::cancel(&fd, tag, deadline).is_err()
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
            .get_mut(tag)
            .ok_or_else(|| io::Error::other("unknown socket completion"))?;
        entry.complete(event.result);
        self.armed -= 1;
        if self.draining {
            return Ok((None, None));
        }
        let wake = entry.waker.take();
        // release arbitrary socket and buffer guards outside the table borrow.
        let retired = if wake.is_none() { self.live.remove(tag) } else { None };
        Ok((wake, retired))
    }
}

pub struct Registration {
    owner: Weak<Local>,
    returned: Returned,
    tag: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if self.tag == 0 {
            return;
        }
        let Some(local) = self.owner.upgrade() else {
            let retired = self.returned.borrow_mut().remove(&self.tag);
            drop(retired);
            return;
        };
        let mut waits = local.waits.borrow_mut();
        let Some(entry) = waits.live.get_mut(self.tag) else { return };
        // keep every address alive even while its SQE remains in the user SQ.
        if entry.submitted && entry.result.is_none() {
            entry.socket.cancel();
            entry.abandoned = true;
            entry.waker = None;
            waits.pending.push_back(self.tag);
        } else {
            let retired = waits.live.remove(self.tag);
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
    let mut waits = local.waits.borrow_mut();
    let tag = waits.live.insert(
        (request.opcode() as u64) << 56,
        Entry {
            socket,
            permit,
            request,
            submitted: false,
            abandoned: false,
            waker: None,
            result: None,
        },
    );
    waits.pending.push_back(tag);
    Registration {
        owner: Rc::downgrade(&local),
        returned: waits.returned.clone(),
        tag,
    }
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

type Completion = BufResult<usize, (Option<Request>, Option<RelayPermit>)>;

impl Submission {
    /// reclaim a completed transfer, including socket errors. a rejected
    /// foreign poll or an unconfirmed kernel cancellation has no safe payload.
    pub fn poll_transfer<B: Default>(
        &mut self,
        cx: &mut Context<'_>,
        take: impl FnOnce(Request) -> B,
    ) -> Poll<BufResult<usize, B>> {
        self.poll_owned(cx).map(|completion| {
            completion.map_buffer(|(request, _)| request.map(take).unwrap_or_default())
        })
    }

    fn poll_owned(&mut self, cx: &mut Context<'_>) -> Poll<Completion> {
        if let Self::New(socket, request, permit) = self {
            let lease = std::task::ready!(socket.acquire(request, cx));
            let request = std::mem::replace(request, Request::Poll(0));
            let permit = permit.take();
            let lease = match lease {
                Ok(lease) => lease,
                Err(e) => return Poll::Ready(BufResult(Err(e), (Some(request), permit))),
            };
            // no receive window or payload means no kernel operation, even
            // for a peek that would otherwise wait for the low watermark.
            if matches!(&request, Request::Recv(buf, _, limit) if *limit == 0 || buf.len() == buf.capacity())
                || matches!(&request, Request::Send(buf) if buf.is_empty())
                || matches!(&request, Request::Gather(msg) if msg.is_empty())
            {
                return Poll::Ready(BufResult(Ok(0), (Some(request), permit)));
            }
            *self = Self::Pending(register(lease, request, permit));
        }
        let Self::Pending(registration) = self else { unreachable!() };
        registration.complete(cx)
    }
}

impl Future for Submission {
    type Output = io::Result<(Request, usize, Option<RelayPermit>)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let BufResult(result, (request, permit)) = std::task::ready!(self.poll_owned(cx));
        Poll::Ready(result.map(|n| (request.unwrap(), n, permit)))
    }
}

impl Registration {
    fn complete(&mut self, cx: &mut Context<'_>) -> Poll<Completion> {
        // a foreign issuer cannot reclaim a buffer still referenced by the ring.
        if let Err(error) = check_owner(&self.owner) {
            if let Some(completion) = self.returned.borrow_mut().remove(&self.tag) {
                self.tag = 0;
                return Poll::Ready(
                    completion.map_buffer(|request| (Some(request), None)),
                );
            }
            return Poll::Ready(BufResult(Err(error), (None, None)));
        }
        let local = self.owner.upgrade().expect("active worker");
        let mut waits = local.waits.borrow_mut();
        let entry = waits.live.get_mut(self.tag).unwrap();
        let Some(n) = entry.result else {
            entry.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let entry = waits.live.remove(self.tag).unwrap();
        self.tag = 0;
        // a payload guard can register more work when dropped.
        drop(waits);
        Poll::Ready(BufResult(status(n), (Some(entry.request), entry.permit)))
    }
}

impl Future for Registration {
    type Output = io::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.complete(cx).map(|completion| completion.0.map(drop))
    }
}
