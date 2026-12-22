//! a slot belongs to the ring until the last CQE, even after timeout.
use std::io::Result;
use std::net::TcpStream;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};

use super::super::{Driver, RelayProgress, RelayStats};
use super::{CURRENT, Handle, Local, RelayPermit};

/// backend driver and active relay count recorded when a relay is admitted.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// backend driver running on this worker.
    pub driver: Driver,
    /// number of active relays on the ring after admitting this one.
    pub concurrency: usize,
}

pub struct Completion {
    result: Option<Result<RelayStats>>,
    waker: Option<Waker>,
    permit: Option<RelayPermit>,
    abandoned: bool,
}

/// an admitted, worker-local transfer. the ring can make progress before
/// the first poll. dropping this future cancels both halves, retaining the
/// reservation until the last kernel completion.
#[must_use = "dropping an admitted relay cancels it"]
pub struct Relay {
    admission: Admission,
    owner: Weak<Local>,
    id: u64,
    slot: usize,
}

impl Relay {
    /// driver and concurrency recorded when the slot was assigned.
    pub fn admission(&self) -> Admission {
        self.admission
    }

    /// read cumulative progress without installing a timer. after a successful
    /// drain the final sample remains available until the result is consumed.
    /// returns none after failure, worker teardown or consumption.
    pub fn progress(&self) -> Option<RelayProgress> {
        let local = self.owner.upgrade()?;
        let relays = local.relays.borrow();
        // the physical slot may already belong to a different transfer.
        if let Some(result) = &relays.get(self.id)?.result {
            return result.as_ref().ok().map(|stats| stats.progress);
        }
        local.pool.borrow_mut().progress(self.slot).ok()
    }

    fn worker(&self) -> Result<Rc<Local>> {
        // a borrowed relay can be polled after the original ring was retired.
        self.owner
            .upgrade()
            .ok_or_else(|| std::io::ErrorKind::BrokenPipe.into())
    }
}

impl Local {
    pub fn complete(&self, id: u64, report: Result<RelayStats>) {
        // the ring has drained both directions and returned the physical slot.
        let mut relays = self.relays.borrow_mut();
        let entry = relays.get_mut(id).expect("completion without a slot");
        let permit = entry.permit.take();
        let wake = entry.waker.take();
        self.handle.finish();
        // an admitted relay may finish before anyone registers a waker.
        if entry.abandoned {
            relays.remove(id);
        } else {
            entry.result = Some(report);
        }
        drop(relays);
        drop(permit);
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

impl Future for Relay {
    type Output = Result<RelayStats>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let local = self.worker()?;
        super::socket::check_owner(&self.owner)?;
        let mut relays = local.relays.borrow_mut();
        let entry = relays.get_mut(self.id).unwrap();
        if let Some(report) = entry.result.take() {
            relays.remove(self.id);
            return Poll::Ready(report);
        }
        // repeated progress checks usually have the same waiter.
        if entry.waker.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) {
            let old = entry.waker.replace(cx.waker().clone());
            drop(relays);
            drop(old);
        }
        Poll::Pending
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let Some(owner) = self.owner.upgrade() else { return };
        let mut relays = owner.relays.borrow_mut();
        // a consumed result has already left the table.
        let Some(entry) = relays.get_mut(self.id) else { return };
        if entry.result.is_some() {
            relays.remove(self.id);
        } else {
            // cancel I/O, retaining ownership until the final CQE.
            entry.abandoned = true;
            let waker = entry.waker.take();
            owner.pool.borrow().cancel(self.slot, self.id);
            drop(relays);
            drop(waker);
        }
    }
}

/// relay both directions of two TCP streams until both halves reach EOF.
/// waits in FIFO order if the ring is at capacity. cancelling an active relay
/// shuts down both sockets. do not perform concurrent I/O on these streams.
pub async fn relay(client: TcpStream, upstream: TcpStream) -> Result<RelayStats> {
    let permit = Handle::current().reserve().await?;
    permit.admit([client, upstream])?.await
}

impl RelayPermit {
    fn issuer(&self) -> Result<Rc<Local>> {
        let local = CURRENT
            .with_borrow(Weak::upgrade)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        // handle identity protects the destination's physical slot budget.
        if !self.belongs_to(&local.handle) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        Ok(local)
    }

    pub(crate) fn check_owner(&self) -> Result<()> {
        self.issuer().map(drop)
    }

    fn admit(self, streams: [TcpStream; 2]) -> Result<Relay> {
        let local = self.issuer()?;
        let id = local.relays.borrow_mut().insert(
            0,
            Completion {
                result: None,
                waker: None,
                permit: Some(self),
                abandoned: false,
            },
        );
        let mut ring = local.pool.borrow_mut();
        let slot = match ring.admit(id, streams) {
            Ok(slot) => slot,
            Err(error) => {
                // a failed admission has no future or terminal CQE to retire it.
                drop(ring);
                let retired = local.relays.borrow_mut().remove(id);
                drop(retired);
                return Err(error);
            }
        };
        let admission = Admission {
            driver: local.handle.driver(),
            concurrency: ring.running(),
        };
        local.handle.start();
        Ok(Relay { owner: Rc::downgrade(&local), id, slot, admission })
    }

    /// admit both connected streams immediately. call inside the issuing worker.
    /// returns [std::io::ErrorKind::InvalidInput] on a foreign worker.
    pub fn relay(
        self,
        client: super::super::net::TcpStream,
        upstream: super::super::net::TcpStream,
    ) -> Result<Relay> {
        self.admit([client.into_std()?, upstream.into_std()?])
    }
}
