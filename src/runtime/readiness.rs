//! one-shot readiness for nonblocking sockets. the ring sees no borrowed buffers.
use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};

use super::super::{Control, Event, Interest, POLL_CANCEL};
use super::{Local, RelayPermit, current};

struct Entry {
    socket: Rc<dyn AsRawFd>,
    permit: Option<RelayPermit>,
    mask: u32,
    submitted: bool,
    waker: Option<Waker>,
    result: Option<i32>,
}

#[derive(Default)]
pub struct Waits {
    pending: VecDeque<u64>,
    live: HashMap<u64, Entry>,
}

impl Waits {
    /// a socket can still have a live kernel poll after its submission turn.
    pub fn active(&self) -> bool {
        !self.live.is_empty()
    }

    pub fn prepare(&mut self, control: &mut Control) -> bool {
        let mut n = control.count as usize;
        while n < control.polls.len() {
            let Some(tag) = self.pending.pop_front() else { break };
            // a cancelled wait or a racing readiness CQE can retire this tag.
            let Some(entry) = self.live.get_mut(&tag) else { continue };
            let fd = if entry.waker.is_some() { entry.socket.as_raw_fd() } else { -1 };
            control.polls[n] = Interest { tag, fd, mask: entry.mask, msg: 0 };
            entry.submitted = true;
            n += 1;
        }
        control.count = n as u32;
        !self.pending.is_empty()
    }

    pub fn finish(
        &mut self,
        event: Event,
    ) -> io::Result<(Option<Waker>, Option<RelayPermit>)> {
        let tag = event.tag;
        if tag == POLL_CANCEL {
            // cancellation can race an already completed poll. any other
            // failure risks leaving an abandoned listener open indefinitely.
            match -event.result {
                0 | libc::ENOENT | libc::EALREADY => return Ok((None, None)),
                e => return Err(io::Error::from_raw_os_error(e)),
            }
        }
        // a registration must survive through the original poll CQE.
        let entry = self
            .live
            .get_mut(&tag)
            .ok_or_else(|| io::Error::other("unknown socket poll"))?;
        entry.result = Some(event.result);
        let waker = entry.waker.take();
        // retire the socket first and release application guards after
        // the caller has dropped its mutable borrow of the wait table.
        let permit =
            if waker.is_none() { self.live.remove(&tag).unwrap().permit } else { None };
        Ok((waker, permit))
    }
}

pub struct Registration {
    owner: Weak<Local>,
    tag: u64,
}

impl Registration {
    /// lend the reservation to this poll until the socket can safely move on.
    pub(crate) async fn holding(
        mut self,
        permit: Option<RelayPermit>,
    ) -> io::Result<Option<RelayPermit>> {
        if permit.is_none() {
            self.await?;
            return Ok(None);
        }
        // a suspended registration can outlive its issuer. never use a
        // coincidentally equal tag on the runtime that resumes the caller.
        let owner = || self.owner.upgrade().ok_or(io::ErrorKind::BrokenPipe);
        owner()?.waits.borrow_mut().live.get_mut(&self.tag).unwrap().permit = permit;
        (&mut self).await?;
        let local = self.owner.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(local
            .waits
            .borrow_mut()
            .live
            .get_mut(&self.tag)
            .unwrap()
            .permit
            .take())
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Some(local) = self.owner.upgrade() else { return };
        let mut waits = local.waits.borrow_mut();
        let entry = waits.live.get_mut(&self.tag).unwrap();
        // keep the socket alive even if its SQE has not yet left the user SQ.
        if entry.submitted && entry.result.is_none() {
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
    let local = current();
    // tags cannot overlap the fixed eventfd, timerfd or cancellation tags.
    let tag = local
        .id()
        .checked_add(POLL_CANCEL + 1)
        .filter(|tag| *tag < super::super::UDP_TAG)
        .expect("poll tag space exhausted");
    let mut waits = local.waits.borrow_mut();
    waits.pending.push_back(tag);
    waits.live.insert(
        tag,
        Entry {
            socket,
            permit: None,
            mask: events as u32,
            submitted: false,
            waker: None,
            result: None,
        },
    );
    Registration { owner: Rc::downgrade(&local), tag }
}

impl Future for Registration {
    type Output = io::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // a borrowed socket can survive shutdown of the issuing worker.
        let local = self.owner.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut waits = local.waits.borrow_mut();
        let entry = waits.live.get_mut(&self.tag).unwrap();
        match entry.result {
            // readiness includes HUP and ERR. the following socket operation
            // determines whether this means EOF or a transport error.
            Some(n) if n < 0 => Poll::Ready(Err(io::Error::from_raw_os_error(-n))),
            Some(_) => Poll::Ready(Ok(())),
            None => {
                entry.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}
