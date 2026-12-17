//! run local Rust futures and full-duplex TCP relays on a Linux io_uring worker.
//!
//! [Runtime] owns one ring. [spawn] schedules local tasks, [time] supplies
//! deadlines, and [net] provides nonblocking sockets. after protocol setup,
//! [Ticket::relay] hands both directions to the selected driver.
//!
//! ```no_run
//! use stellio::{Runtime, issuer, net::{TcpListener, TcpStream}, time::timeout};
//! use std::time::Duration;
//! # fn serve_once() -> std::io::Result<()> {
//! let listener = TcpListener::bind("[::]:8080".parse().unwrap())?;
//! let upstream = "[::1]:9000".parse().unwrap();
//! Runtime::new()?.block_on(async {
//!     let (client, _) = listener.accept().await?;
//!     // reject excess load before creating an upstream socket.
//!     let ticket = issuer().try_reserve()
//!         .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::WouldBlock))?;
//!     let server = timeout(Duration::from_secs(2), TcpStream::connect(upstream)).await??;
//!     ticket.relay(client, server).await
//! })??;
//! # Ok(()) }
//! ```
//!
//! [Runtime::new] tries BPF multishot and falls back to user-driven splice.
//! [Runtime::with_capacity] sets the slot budget. [Runtime::for_worker] spreads
//! resident drivers across a group of workers at startup. inspect the actual
//! driver and any setup failure through [issuer].
//!
//! each TCP multishot direction starts with a private 4 KiB receive. once
//! a full read has been sent, it can borrow one of two burst windows per
//! eight relay slots (rounded up). each window has eight 16 KiB buffers
//! and a 4 KiB descriptor page. the window stays exclusive through relay
//! retirement. when all windows are in use, direct reads keep progressing.
//!
//! for UDP listeners, [net::UdpSocket::into_multishot] opts into batched
//! recvmsg on the same ring. [net::PollSocket::udp_receiver] lets a
//! protocol adapter keep its existing socket configuration and sender.
//!
//! the BPF driver targets linux 7.3 with BTF and CONFIG_IO_URING_BPF_OPS.
//! both drivers build with clang's BPF target, linux headers, libbpf,
//! libelf and zlib. from the repository root, run `nix develop` to load
//! the pinned toolchain or `nix develop -c cargo test` to run the tests.

#[cfg(not(target_os = "linux"))]
compile_error!("stellio requires linux io_uring");

mod bpf;
pub mod host;
mod multishot;
pub mod net;
mod pool;
mod runtime;
mod splice;
mod uring;
mod user;

use self::splice::Batch;
use std::io;

pub use self::multishot::BufferStats;
pub use self::pool::Driver;
pub use self::runtime::{
    Admission, Issuer, JoinError, Pressure, Runtime, Task, Ticket, issuer, relay, spawn,
    time, yield_now,
};
/// expected loss of an established TCP peer during I/O or shutdown.
/// preserve the original error for callers. do not apply this classification
/// to unrelated file operations, ring setup, timeouts or connection refusal.
pub fn peer_closed(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::ECONNRESET | libc::ECONNABORTED | libc::EPIPE | libc::ENOTCONN)
    )
}

/// maximum number of simultaneous duplex relays on one ring.
pub const MAX_RELAYS: usize = 1024;

// shared with loop.h. poll tags must be distinct from every relay tag.
const CONTROL_TAG: u64 = 65536;
const POLL_CANCEL: u64 = CONTROL_TAG + 2;
const UDP_TAG: u64 = 1 << 63;

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Interest {
    tag: u64,
    fd: i32,
    mask: u32,
    msg: u64,
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Packet {
    tag: u64,
    result: i32,
    flags: u32,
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
    probe: Probe,
    packets: [Packet; 16],
    received: u32,
}

// keep the layout in sync with struct probe in loop.h.
#[derive(Clone, Copy, Default)]
#[repr(C)]
struct Probe {
    prev: u32,
    older: u32,
    taken: u32,
    data: u32,
    carried: u32,
    twice: u32,
    left: u32,
    stalled: u32,
}

impl Probe {
    fn consume(&mut self, payload: bool) {
        let i = self.taken;
        self.taken += 1;
        if payload {
            self.data += 1;
            self.carried += u32::from(i < self.prev);
            self.twice += u32::from(i < self.older);
        }
    }

    fn roll(&mut self) {
        // only the unconsumed part of the previous prefix can be two turns old.
        *self = Self {
            prev: self.left,
            older: self.prev.saturating_sub(self.taken).min(self.left),
            stalled: self.stalled,
            ..Self::default()
        };
    }
}

// only the issuer allocates slots. a slot can be reused after pop, when
// both its branches and any outstanding cancellation have been reaped.
trait Scheduler {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_>;
    fn turn(&mut self, control: &mut Control) -> io::Result<(u64, bool)>;
    fn schedule(&mut self, id: usize, batch: Batch);
    fn progress(&mut self, id: usize) -> RelayProgress;
    fn pop(&mut self) -> (usize, Batch);
}

/// cumulative downstream counters at an issuer observation, not packet timestamps.
/// upload includes data still in the pipe or receive buffers. download counts
/// completed sends. the two EOF flags track the downstream read and write halves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayProgress {
    pub upload: u64,
    pub download: u64,
    pub up_eof: bool,
    pub down_eof: bool,
    pub completions: u64,
    pub read_waits: u32,
    pub write_waits: u32,
    pub starved: u64,
    pub short_sends: u64,
    /// one direction cannot read until its pending writes drain.
    pub backpressured: bool,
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
