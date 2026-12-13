//! run local Rust futures and full-duplex TCP relays on a Linux io_uring worker.
//!
//! [Runtime] owns one ring. [spawn] schedules local tasks, [time] supplies
//! deadlines, and [net] provides nonblocking sockets. after protocol setup,
//! [net::TcpStream::relay] hands both directions to the selected driver.
//!
//! ```no_run
//! use stellio::{Runtime, net::{TcpListener, TcpStream}, time::timeout};
//! use std::time::Duration;
//! # fn serve_once() -> stellio::Result<()> {
//! let listener = TcpListener::bind("[::]:8080".parse().unwrap())?;
//! let upstream = "[::1]:9000".parse().unwrap();
//! Runtime::new()?.block_on(async {
//!     let (client, _) = listener.accept().await?;
//!     let server = timeout(Duration::from_secs(2), TcpStream::connect(upstream)).await??;
//!     client.relay(server).await
//! })??;
//! # Ok(()) }
//! ```
//!
//! [Runtime::new] uses unprivileged splice. [Runtime::with_strategy] can
//! select BPF splice or multishot receive with provided buffers. use [Pool]
//! for explicit admission and synchronous reaping, or [adaptive::AdaptivePool]
//! to compare strategies and learn from whole batches.
//!
//! ## ordered plans
//!
//! [Backend::run] drives one root with borrowed descriptors. each plan
//! occupies its issuer through completion. use [Runtime] for concurrent tasks.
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

pub mod adaptive;
mod bpf;
mod multishot;
pub mod net;
mod plan;
mod pool;
mod runtime;
mod submit;
pub mod tcp;
mod user;

use std::net::TcpStream;
use std::{fmt, io};

pub use self::multishot::BufferStats;
use self::plan::{Batch, Pipes};
pub use self::plan::{CAPACITY, Op, Outcome, Report};
pub use self::pool::{Gateway, Pool, Rearm, Strategy, Window};
pub use self::runtime::{Runtime, Task, relay, spawn, time, yield_now};
pub use self::submit::Io;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    User,
    Bpf,
}

/// maximum number of simultaneous duplex plans on one ring.
pub const MAX_RELAYS: usize = 1024;

// shared with loop.h. poll tags must be distinct from every relay tag.
const CONTROL_TAG: u64 = 65536;
const POLL_CANCEL: u64 = CONTROL_TAG + 2;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Interest {
    tag: u64,
    fd: i32,
    mask: u32,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Control {
    fd: [i32; 2],
    armed: u32,
    budget: u32,
    polls: [Interest; 16],
    count: u32,
    result: i32,
    completed: u64,
}

// only the issuer allocates slots. a slot can be reused after pop, when
// both its branches and any outstanding cancellation have been reaped.
trait Scheduler {
    fn turn(&mut self, control: &mut Control) -> io::Result<(u64, bool)>;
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
    fn scheduler(self) -> io::Result<Box<dyn Scheduler>> {
        Ok(match self {
            Self::User => Box::new(user::User::new()?),
            Self::Bpf => Box::new(bpf::Bpf::new()?),
        })
    }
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
    /// upload and download stats for the BPF multishot path.
    pub multishot: Option<[BufferStats; 2]>,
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
            multishot: None,
        }
    }
}
