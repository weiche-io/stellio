//! the single-root plan API. each dispatch runs to completion before
//! the next root poll. independent connection tasks use Runtime instead.
use std::cell::RefCell;
use std::future::poll_fn;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::{io, thread};

use super::{Backend, Batch, Op, Pool, Relay, Report, Result, Scheduler, relay_ops, tcp};

impl Backend {
    /// run a local async root. BPF attachment errors propagate to the caller.
    pub fn run<T>(self, root: impl AsyncFnOnce(&mut Io<'_>) -> Result<T>) -> Result<T> {
        run(self, root)
    }
}

fn run<T>(
    backend: Backend,
    root: impl AsyncFnOnce(&mut Io<'_>) -> Result<T>,
) -> Result<T> {
    // open only the rings the root uses. the multishot loop has its own ABI.
    let mut plans: Option<Box<dyn Scheduler>> = None;
    let mut transfers: Option<Pool<()>> = None;
    let mut setup = tcp::Setup::default();
    let slot = RefCell::new(Slot::default());
    let mut io = Io { slot: &slot, backend };
    let mut task = pin!(root(&mut io));
    let waker = Waker::from(Arc::new(Issuer(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = task.as_mut().poll(&mut cx) {
            return output;
        }
        let waiter = slot.borrow_mut().queued.take();
        if let Some(waiter) = waiter {
            let mut request = slot.borrow_mut();
            request.done = Some(if let Some(open) = request.open.take() {
                request.socket = Some(setup.open(open));
                0
            } else if let Some([client, upstream]) = request.pair.take() {
                let pool = match &mut transfers {
                    Some(pool) => pool,
                    None => transfers.insert(backend.pool_with_capacity(1)?),
                };
                pool.relay((), client, upstream)?;
                request.report = Some(pool.wait_one()?.unwrap().1);
                0
            } else {
                let driver = match &mut plans {
                    Some(driver) => driver,
                    None => plans.insert(backend.scheduler()?),
                };
                driver.drive(&mut request.batch)?
            });
            drop(request);
            waiter.wake();
        } else {
            // an unrelated future may need a wake before it polls us again.
            thread::park();
        }
    }
}

struct Issuer(thread::Thread);

impl Wake for Issuer {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

#[derive(Default)]
struct Slot {
    batch: Batch,
    open: Option<tcp::Open>,
    socket: Option<io::Result<TcpStream>>,
    pair: Option<[TcpStream; 2]>,
    report: Option<Result<Relay>>,
    queued: Option<Waker>,
    done: Option<u64>,
}

struct Request<'a>(&'a RefCell<Slot>);

impl Drop for Request<'_> {
    fn drop(&mut self) {
        // cancel a queued submission before its descriptors can be reused.
        let mut slot = self.0.borrow_mut();
        slot.queued = None;
        slot.open = None;
        slot.socket = None;
        slot.pair = None;
        slot.report = None;
    }
}

/// a single mutable issuer makes overlapping submissions impossible.
pub struct Io<'a> {
    backend: Backend,
    slot: &'a RefCell<Slot>,
}

impl Io<'_> {
    /// accept a nonblocking TCP stream on the setup ring.
    pub async fn accept(&mut self, listener: &TcpListener) -> Result<TcpStream> {
        self.open(tcp::Open::Accept(listener.try_clone()?)).await
    }

    /// connect to a numeric socket address and return a nonblocking stream.
    pub async fn connect(&mut self, remote: SocketAddr) -> Result<TcpStream> {
        self.open(tcp::Open::Connect(remote)).await
    }

    async fn open(&mut self, open: tcp::Open) -> Result<TcpStream> {
        let _request = Request(self.slot);
        self.slot.borrow_mut().open = Some(open);
        self.dispatch().await;
        let result = self.slot.borrow_mut().socket.take().unwrap();
        Ok(result?)
    }

    /// forward both ways until both streams end. each EOF shuts down the
    /// opposite write half after all buffered bytes in that direction drain.
    /// the BPF backend uses multishot recv, two provided buffer rings and
    /// ordered sends. the user backend uses splice.
    pub async fn relay(
        &mut self,
        client: &TcpStream,
        upstream: &TcpStream,
    ) -> Result<Relay> {
        if matches!(self.backend, Backend::Bpf) {
            let _request = Request(self.slot);
            self.slot.borrow_mut().pair =
                Some([client.try_clone()?, upstream.try_clone()?]);
            self.dispatch().await;
            let report = self.slot.borrow_mut().report.take().unwrap();
            return report;
        }
        let [up, down] = relay_ops(client, upstream);
        let (up, down) = self.join(up, down).await?;
        Ok(Relay::from_reports(up, down))
    }

    /// execute up to [super::CAPACITY] operations in order.
    pub async fn submit<const N: usize>(
        &mut self,
        ops: [Op<'_>; N],
    ) -> Result<Report<N>> {
        Ok(self.join(ops, []).await?.0)
    }

    /// run two ordered branches concurrently. a failure stops both and
    /// reports the failing branch (0 or 1) and instruction. completed I/O
    /// is not rolled back. both reports share the same enter count.
    pub async fn join<const A: usize, const B: usize>(
        &mut self,
        first: [Op<'_>; A],
        second: [Op<'_>; B],
    ) -> Result<(Report<A>, Report<B>)> {
        let mut batch = Batch::compile(&first, &second);
        let _pipes = batch.pipes()?;
        // declare the cancellation guard last so it runs before pipe close.
        let _request = Request(self.slot);
        self.slot.borrow_mut().batch = batch;
        let enters = self.dispatch().await;
        let slot = self.slot.borrow();
        slot.batch.check()?;
        let [first, second] = &slot.batch.branches;
        Ok((first.report(enters), second.report(enters)))
    }

    async fn dispatch(&mut self) -> u64 {
        self.slot.borrow_mut().done = None;
        poll_fn(|cx| {
            let mut slot = self.slot.borrow_mut();
            if let Some(enters) = slot.done {
                return Poll::Ready(enters);
            }
            slot.queued = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}
