//! a slot belongs to the ring until the last CQE, even after timeout.
use std::future::poll_fn;
use std::net::TcpStream;
use std::rc::{Rc, Weak};
use std::task::{Poll, Waker};

use super::super::{Relay, Result, pool};
use super::{Local, current};

pub struct Completion {
    pub result: Option<Result<Relay>>,
    pub waker: Waker,
}

struct Request {
    owner: Weak<Local>,
    id: u64,
}

impl Local {
    pub fn admit_next(&self) {
        // a vacant slot must not strand another queued pair on cancellation.
        if self.pool.borrow().available() > 0 {
            let next = self.admissions.borrow().first_key_value().map(|(_, w)| w.clone());
            if let Some(waker) = next {
                waker.wake();
            }
        }
    }

    pub fn complete(&self, id: u64, report: Result<Relay>) {
        // a dropped future has already removed its waiter. the ring has
        // now reaped the pair, so the slot can serve another request.
        let wake = self.relays.borrow_mut().get_mut(&id).map(|entry| {
            entry.result = Some(report);
            entry.waker.clone()
        });
        if let Some(waker) = wake {
            waker.wake();
        }
        self.admit_next();
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            if owner.admissions.borrow_mut().remove(&self.id).is_some() {
                owner.admit_next();
            }
            if let Some(entry) = owner.relays.borrow_mut().remove(&self.id)
                && entry.result.is_none()
            {
                pool::cancel(&owner.pool.borrow(), self.id);
            }
        }
    }
}

/// own both TCP streams through their half-closes. wait in FIFO order if
/// the ring is full. dropping this future shuts down both connected sockets.
/// do not issue concurrent I/O through other handles to these sockets.
pub async fn relay(client: TcpStream, upstream: TcpStream) -> Result<Relay> {
    let request = {
        let local = current();
        Request { id: local.id(), owner: Rc::downgrade(&local) }
    };
    let id = request.id;
    let mut sockets = Some((client, upstream));
    poll_fn(|cx| {
        let local = request.owner.upgrade().expect("relay outlived its worker");
        if sockets.is_some() {
            let mut waiting = local.admissions.borrow_mut();
            // preserve arrival order when an older waiter has just been woken.
            if local.pool.borrow().available() == 0
                || waiting.first_key_value().is_some_and(|(&oldest, _)| oldest < id)
            {
                waiting.insert(id, cx.waker().clone());
                return Poll::Pending;
            }
            waiting.remove(&id);
            drop(waiting);
            let (client, upstream) = sockets.take().unwrap();
            let admitted = local.pool.borrow_mut().relay(id, client, upstream);
            local.admit_next();
            admitted?;
            local
                .relays
                .borrow_mut()
                .insert(id, Completion { result: None, waker: cx.waker().clone() });
        }
        let mut relays = local.relays.borrow_mut();
        let entry = relays.get_mut(&id).unwrap();
        if let Some(report) = entry.result.take() {
            relays.remove(&id);
            return Poll::Ready(report);
        }
        entry.waker.clone_from(cx.waker());
        Poll::Pending
    })
    .await
}
