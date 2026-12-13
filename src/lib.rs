//! submit a sequence of borrowed I/O operations to either io_uring driver.
//!
//! ```no_run
//! use stellio::{Backend, Op};
//! # use std::fs::File;
//! # fn split(src: File, header: File, body: File) -> stellio::Result<stellio::Report<4>> {
//! Backend::Bpf.run(async |io| {
//!     io.submit([
//!         Op::readable(&src),
//!         Op::copy_n(&src, &header, 16),
//!         Op::copy(&src, &body),
//!         Op::fsync(&body),
//!     ]).await
//! })
//! # }
//! ```
//!
//! operations in a branch run in order. [Io::join] runs two branches
//! on one ring, with one pending SQE per branch. a copy
//! drains short writes before refilling its pipe. EOF advances to the next
//! operation. an error stops the plan with no rollback. the input cursor
//! can be ahead of the delivered bytes on output failure.
//!
//! use splice-capable descriptors with independent cursors. for duplex
//! TCP use the nonblocking streams returned by [Io::accept] and [Io::connect].
//! use separate awaits for decisions that require Rust code. one plan
//! occupies the async root until it finishes. use [Backend::pool] to keep
//! independent relays active on one ring and reap one or all of them.
//!
//! the BPF driver targets linux 7.3 with BTF and CONFIG_IO_URING_BPF_OPS.
//! both drivers build with clang's BPF target, linux headers, libbpf,
//! libelf and zlib. on NixOS use `nix-shell --run 'cargo test'`.

#[cfg(not(target_os = "linux"))]
compile_error!("stellio requires linux io_uring");

mod bpf;
mod plan;
mod pool;
pub mod tcp;
mod user;

use std::cell::RefCell;
use std::future::poll_fn;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::{fmt, io, thread};

use self::plan::{Batch, Program};
pub use self::plan::{CAPACITY, Op, Outcome, Report};

pub use self::pool::{Gateway, Pool};

pub type Result<T> = std::result::Result<T, Error>;

/// the zero-based failing instruction, or None for a driver or setup error.
#[derive(Debug)]
pub struct Error {
    pub branch: Option<usize>,
    pub operation: Option<usize>,
    pub source: io::Error,
}

impl From<io::Error> for Error {
    fn from(source: io::Error) -> Self {
        Self { branch: None, operation: None, source }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(branch) = self.branch {
            write!(f, "branch {branch} ")?;
        }
        if let Some(index) = self.operation {
            write!(f, "operation {index} failed: ")?;
        }
        self.source.fmt(f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// where to consume completions and submit successors. both use io_uring.
#[derive(Clone, Copy, Debug)]
pub enum Backend {
    User,
    Bpf,
}

/// maximum number of simultaneous duplex plans on one ring.
pub const MAX_RELAYS: usize = 1024;

// only the issuer allocates slots. a slot can be reused after pop, when
// both its branches and any outstanding cancellation have been reaped.
trait Scheduler {
    fn schedule(&mut self, id: usize, batch: Batch);
    fn wait(&mut self, count: usize) -> io::Result<u64>;
    fn pop(&mut self) -> (usize, Batch);

    fn drive(&mut self, batch: &mut Batch) -> io::Result<u64> {
        self.schedule(0, *batch);
        let enters = self.wait(1)?;
        *batch = self.pop().1;
        Ok(enters)
    }
}

impl Backend {
    /// run a local async root. BPF attachment errors propagate to the caller.
    pub fn run<T>(self, root: impl AsyncFnOnce(&mut Io<'_>) -> Result<T>) -> Result<T> {
        match self {
            Self::User => run(user::User::new()?, root),
            Self::Bpf => run(bpf::Bpf::new()?, root),
        }
    }
}

fn run<T>(
    mut driver: impl Scheduler,
    root: impl AsyncFnOnce(&mut Io<'_>) -> Result<T>,
) -> Result<T> {
    let mut setup = tcp::Setup::default();
    let slot = RefCell::new(Slot::default());
    let mut io = Io { slot: &slot };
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
            } else {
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
    }
}

/// a single mutable issuer makes overlapping submissions impossible.
pub struct Io<'a> {
    slot: &'a RefCell<Slot>,
}

/// counts for the transfer phase of one full-duplex TCP connection.
#[derive(Debug)]
pub struct Relay {
    pub upload: u64,
    pub download: u64,
    /// ring enters while active. concurrent relays share these calls.
    pub enters: u64,
    pub completions: u64,
    pub read_waits: u32,
    pub write_waits: u32,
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
    pub async fn relay(
        &mut self,
        client: &TcpStream,
        upstream: &TcpStream,
    ) -> Result<Relay> {
        let [up, down] = relay_ops(client, upstream);
        let (up, down) = self.join(up, down).await?;
        Ok(Relay::from_reports(up, down))
    }

    /// execute up to [CAPACITY] operations in order.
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

fn relay_ops<'a>(client: &'a TcpStream, upstream: &'a TcpStream) -> [[Op<'a>; 2]; 2] {
    [
        [Op::copy(client, upstream), Op::shutdown_write(upstream)],
        [Op::copy(upstream, client), Op::shutdown_write(client)],
    ]
}

impl Relay {
    fn from_reports(up: Report<2>, down: Report<2>) -> Self {
        let [Outcome::Copied { bytes: upload, .. }, _] = up.results else {
            unreachable!()
        };
        let [Outcome::Copied { bytes: download, .. }, _] = down.results else {
            unreachable!()
        };
        Self {
            upload,
            download,
            enters: up.enters,
            completions: up.completions + down.completions,
            read_waits: up.read_waits + down.read_waits,
            write_waits: up.write_waits + down.write_waits,
        }
    }
}

type Pipes = [Option<(io::PipeReader, io::PipeWriter)>; 2];

impl Batch {
    fn compile<const A: usize, const B: usize>(
        first: &[Op<'_>; A],
        second: &[Op<'_>; B],
    ) -> Self {
        Self {
            branches: [Program::compile(first), Program::compile(second)],
            ..Self::default()
        }
    }

    fn pipes(&mut self) -> io::Result<Pipes> {
        let mut pipes = [None, None];
        for (program, pipe) in self.branches.iter_mut().zip(&mut pipes) {
            if program.needs_pipe() {
                let (reader, writer) = io::pipe()?;
                program.reader = reader.as_raw_fd();
                program.writer = writer.as_raw_fd();
                *pipe = Some((reader, writer));
            }
        }
        Ok(pipes)
    }

    fn check(&self) -> Result<()> {
        // preserve the original CQE failure even if a sibling was cancelled.
        if let Some((branch, job)) = self.failed() {
            return Err(Error {
                branch: Some(branch),
                operation: Some(job.pc as usize),
                source: io::Error::from_raw_os_error(-job.error),
            });
        }
        Ok(())
    }
}
