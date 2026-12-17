//! a slot belongs to the ring until the last CQE, even after timeout.
use std::net::TcpStream;
use std::rc::{Rc, Weak};
use std::task::{Poll, Waker};
use std::{cell::Cell, future::poll_fn, pin::pin, time::Duration};

use super::super::{Driver, RelayProgress, RelayStats};
use super::{Local, RelayPermit, current};
use std::io::Result;

/// backend driver and active relay count recorded when a relay is admitted.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// backend driver running on this worker.
    pub driver: Driver,
    /// number of active relays on the ring after admitting this one.
    pub concurrency: usize,
}

pub struct Completion {
    pub result: Option<Result<RelayStats>>,
    waker: Option<Waker>,
    permit: Option<RelayPermit>,
}

struct Request {
    owner: Weak<Local>,
    id: u64,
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

impl Drop for Request {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut relays = owner.relays.borrow_mut();
            match relays.get_mut(&self.id) {
                Some(entry) if entry.result.is_none() => {
                    // cancel I/O, retaining ownership until the final CQE.
                    entry.waker = None;
                    owner.pool.borrow().cancel(self.id);
                }
                Some(_) => {
                    relays.remove(&self.id);
                }
                None => owner.handle.cancel(self.id),
            }
        }
    }
}

/// relay both directions of two TCP streams until both halves reach EOF.
/// waits in FIFO order if the ring is at capacity. cancelling an active relay
/// shuts down both sockets. do not perform concurrent I/O on these streams.
pub async fn relay(client: TcpStream, upstream: TcpStream) -> Result<RelayStats> {
    run(client, upstream, None, &Cell::new(None), |_| {}).await
}

/// poll the same owned relay before every observation. a completed relay may
/// already have given its slot to another future, so never inspect it on ready.
async fn observe(
    permit: Option<RelayPermit>,
    client: TcpStream,
    upstream: TcpStream,
    period: Duration,
    on_admit: impl FnOnce(Admission),
    mut on_progress: impl FnMut(RelayProgress) -> bool,
) -> Result<RelayStats> {
    // a zero duration would keep polling without giving the ring a turn.
    if period.is_zero() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    let slot = Cell::new(None);
    let mut relay = pin!(run(client, upstream, permit, &slot, on_admit));
    loop {
        if let Ok(result) = super::time::timeout(period, relay.as_mut()).await {
            return result;
        }
        // an admission waiter has no slot or kernel state yet.
        if let Some(id) = slot.get() {
            let progress = current().pool.borrow_mut().progress(id)?;
            // a revoked observation must not keep waking an idle relay.
            if !on_progress(progress) {
                return relay.await;
            }
        }
    }
}

impl RelayPermit {
    /// consume this permit to relay `client` and `upstream` on the owning worker
    /// without waiting in the admission queue. using a different worker returns
    /// [`InvalidInput`](std::io::ErrorKind::InvalidInput).
    pub async fn relay(
        self,
        client: super::super::net::TcpStream,
        upstream: super::super::net::TcpStream,
    ) -> Result<RelayStats> {
        run(
            client.into_std()?,
            upstream.into_std()?,
            Some(self),
            &Cell::new(None),
            |_| {},
        )
        .await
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
        on_progress: impl FnMut(RelayProgress) -> bool,
    ) -> Result<RelayStats> {
        observe(
            Some(self),
            client.into_std()?,
            upstream.into_std()?,
            period,
            on_admit,
            on_progress,
        )
        .await
    }
}

async fn run(
    client: TcpStream,
    upstream: TcpStream,
    mut reserved: Option<RelayPermit>,
    slot: &Cell<Option<usize>>,
    on_admit: impl FnOnce(Admission),
) -> Result<RelayStats> {
    let request = {
        let local = current();
        Request { id: local.id(), owner: Rc::downgrade(&local) }
    };
    let id = request.id;
    let mut sockets = Some((client, upstream, on_admit));
    poll_fn(|cx| {
        let local = request.owner.upgrade().expect("relay outlived its worker");
        if sockets.is_some() {
            let permit = if let Some(permit) = reserved.take() {
                // handle identity protects the destination's physical slot budget.
                if !permit.belongs_to(&local.handle) {
                    return Poll::Ready(Err(std::io::Error::from(
                        std::io::ErrorKind::InvalidInput,
                    )));
                }
                permit
            } else if let Some(permit) = local.handle.poll(id, cx.waker()) {
                permit
            } else {
                return Poll::Pending;
            };
            let (client, upstream, on_admit) = sockets.take().unwrap();
            let mut ring = local.pool.borrow_mut();
            let driver = ring.driver;
            slot.set(Some(ring.admit(id, client, upstream)?));
            let choice = Admission {
                driver,
                concurrency: local.handle.capacity() - ring.available(),
            };
            drop(ring);
            local.handle.start();
            local.relays.borrow_mut().insert(
                id,
                Completion {
                    result: None,
                    waker: Some(cx.waker().clone()),
                    permit: Some(permit),
                },
            );
            on_admit(choice);
        }
        let mut relays = local.relays.borrow_mut();
        let entry = relays.get_mut(&id).unwrap();
        if let Some(report) = entry.result.take() {
            relays.remove(&id);
            return Poll::Ready(report);
        }
        entry.waker.as_mut().unwrap().clone_from(cx.waker());
        Poll::Pending
    })
    .await
}
