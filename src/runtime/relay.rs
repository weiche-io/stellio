//! a slot belongs to the ring until the last CQE, even after timeout.
use std::io::Result;
use std::net::TcpStream;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::super::{Driver, RelayProgress, RelayStats};
use super::{Handle, Local, RelayPermit, current};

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
}

struct Request {
    owner: Weak<Local>,
    id: u64,
    slot: usize,
}

impl Request {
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
        let entry = relays.get_mut(&id).expect("completion without a slot");
        let permit = entry.permit.take();
        let wake = entry.waker.take();
        self.handle.finish();
        if wake.is_some() {
            entry.result = Some(report);
        } else {
            relays.remove(&id);
        }
        drop(relays);
        drop(permit);
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

impl Future for Request {
    type Output = Result<RelayStats>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let local = self.worker()?;
        let mut relays = local.relays.borrow_mut();
        let entry = relays.get_mut(&self.id).unwrap();
        if let Some(report) = entry.result.take() {
            relays.remove(&self.id);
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

impl Drop for Request {
    fn drop(&mut self) {
        let Some(owner) = self.owner.upgrade() else { return };
        let mut relays = owner.relays.borrow_mut();
        // a consumed result has already left the table.
        let Some(entry) = relays.get_mut(&self.id) else { return };
        if entry.result.is_some() {
            relays.remove(&self.id);
        } else {
            // cancel I/O, retaining ownership until the final CQE.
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
    let (request, _) = permit.admit(client, upstream)?;
    request.await
}

impl RelayPermit {
    fn admit(
        self,
        client: TcpStream,
        upstream: TcpStream,
    ) -> Result<(Request, Admission)> {
        let local = current();
        // handle identity protects the destination's physical slot budget.
        if !self.belongs_to(&local.handle) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let id = local.id();
        let mut ring = local.pool.borrow_mut();
        let slot = ring.admit(id, client, upstream)?;
        let admission = Admission {
            driver: local.handle.driver(),
            concurrency: local.handle.capacity() - ring.available(),
        };
        local.handle.start();
        // the issuer polls the request before it can drive the ring again.
        local
            .relays
            .borrow_mut()
            .insert(id, Completion { result: None, waker: None, permit: Some(self) });
        Ok((Request { owner: Rc::downgrade(&local), id, slot }, admission))
    }

    /// consume this permit to relay `client` and `upstream` on the owning worker
    /// without waiting in the admission queue. using a different worker returns
    /// [`InvalidInput`](std::io::ErrorKind::InvalidInput).
    pub async fn relay(
        self,
        client: super::super::net::TcpStream,
        upstream: super::super::net::TcpStream,
    ) -> Result<RelayStats> {
        let (request, _) = self.admit(client.into_std()?, upstream.into_std()?)?;
        request.await
    }

    /// consume this permit to relay `client` and `upstream` while periodically
    /// reporting progress. `on_admit` runs once when the relay acquires a slot.
    /// `on_progress` runs after each `period` while the relay is pending.
    /// returning `false` stops observations and lets the relay run to completion.
    /// a zero period returns [`InvalidInput`](std::io::ErrorKind::InvalidInput).
    pub async fn relay_observed(
        self,
        client: super::super::net::TcpStream,
        upstream: super::super::net::TcpStream,
        period: Duration,
        on_admit: impl FnOnce(Admission),
        mut on_progress: impl FnMut(RelayProgress) -> bool,
    ) -> Result<RelayStats> {
        // a zero duration would keep polling without giving the ring a turn.
        if period.is_zero() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let (mut request, admission) =
            self.admit(client.into_std()?, upstream.into_std()?)?;
        on_admit(admission);
        loop {
            // poll the result first. a completed slot may already be in use again.
            if let Ok(result) = super::time::timeout(period, &mut request).await {
                return result;
            }
            let progress = request.worker()?.pool.borrow_mut().progress(request.slot)?;
            // a revoked observation must not keep waking an idle relay.
            if !on_progress(progress) {
                return request.await;
            }
        }
    }
}
