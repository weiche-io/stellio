//! one-shot readiness for nonblocking sockets. the ring sees no borrowed buffers.
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::os::fd::AsRawFd;
use std::rc::{Rc, Weak};
use std::task::{Poll, Waker};

use super::super::{Control, Interest, POLL_CANCEL};
use super::{Local, current};

struct Entry {
    socket: Rc<dyn AsRawFd>,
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
    /// fill the command stack in reverse so the driver submits in FIFO order.
    pub fn prepare(&mut self, control: &mut Control) -> bool {
        control.completed = 0;
        let mut n = 0;
        while n < control.polls.len() {
            let Some(tag) = self.pending.pop_front() else { break };
            // a cancelled wait or a racing readiness CQE can retire this tag.
            let Some(entry) = self.live.get_mut(&tag) else { continue };
            let fd = if entry.waker.is_some() { entry.socket.as_raw_fd() } else { -1 };
            control.polls[n] = Interest { tag, fd, mask: entry.mask };
            entry.submitted = true;
            n += 1;
        }
        control.polls[..n].reverse();
        control.count = n as u32;
        !self.pending.is_empty()
    }

    pub fn finish(&mut self, control: &Control) -> io::Result<Option<Waker>> {
        let tag = control.completed;
        if tag == 0 {
            return Ok(None);
        }
        if tag == POLL_CANCEL {
            // cancellation can race an already completed poll. any other
            // failure risks leaving an abandoned listener open indefinitely.
            match -control.result {
                0 | libc::ENOENT | libc::EALREADY => return Ok(None),
                e => return Err(io::Error::from_raw_os_error(e)),
            }
        }
        // a registration must survive through the original poll CQE.
        let entry = self
            .live
            .get_mut(&tag)
            .ok_or_else(|| io::Error::other("unknown socket poll"))?;
        entry.result = Some(control.result);
        let waker = entry.waker.take();
        if waker.is_none() {
            self.live.remove(&tag);
        }
        Ok(waker)
    }
}

struct Registration {
    owner: Weak<Local>,
    tag: u64,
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
            waits.live.remove(&self.tag);
        }
    }
}

pub async fn wait(socket: Rc<impl AsRawFd + 'static>, events: i16) -> io::Result<()> {
    let registration = {
        let local = current();
        // tags cannot overlap the fixed eventfd, timerfd or cancellation tags.
        let tag = local
            .id()
            .checked_add(POLL_CANCEL + 1)
            .expect("poll tag space exhausted");
        let mut waits = local.waits.borrow_mut();
        waits.pending.push_back(tag);
        waits.live.insert(
            tag,
            Entry {
                socket,
                mask: events as u32,
                submitted: false,
                waker: None,
                result: None,
            },
        );
        Registration { owner: Rc::downgrade(&local), tag }
    };
    poll_fn(|cx| {
        let local = registration.owner.upgrade().expect("poll outlived its worker");
        let mut waits = local.waits.borrow_mut();
        let entry = waits.live.get_mut(&registration.tag).unwrap();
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
    })
    .await
}
