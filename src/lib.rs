//! a single-threaded async runtime for TCP and UDP gateways on Linux `io_uring`.
//!
//! create a [Runtime] on each worker thread. [Runtime::block_on] drives the
//! root future, local [tasks](spawn), [timers](time) and [sockets](net) on
//! one ring. tasks may hold values that do not implement `Send`.
//!
//! # relay one TCP connection
//!
//! reserve a slot before connecting upstream to reject excess traffic early.
//! [RelayPermit::connect] returns the permit with the new stream.
//! [RelayPermit::relay] takes both streams and forwards each direction until
//! EOF, so a client can close its write half and still receive the response.
//!
//! ```no_run
//! use std::io;
//! use std::time::Duration;
//! use stellio::{Handle, Runtime, net::TcpListener, time::timeout};
//!
//! # fn main() -> io::Result<()> {
//! let listener = TcpListener::bind("[::]:8080".parse().unwrap())?;
//! let upstream = "[::1]:9000".parse().unwrap();
//! Runtime::new()?.block_on(async {
//!     let (client, _) = listener.accept().await?;
//!     let permit = Handle::current()
//!         .try_reserve()
//!         .ok_or(io::ErrorKind::WouldBlock)?;
//!     let (server, permit) =
//!         timeout(Duration::from_secs(2), permit.connect(upstream)).await??;
//!     let stats = permit.relay(client, server).await?;
//!     println!("sent {} bytes, received {} bytes", stats.upload, stats.download);
//!     Ok::<_, io::Error>(())
//! })??;
//! # Ok(())
//! # }
//! ```
//!
//! if both streams are already connected, [`TcpStream::relay`](net::TcpStream::relay)
//! waits for capacity. [relay] does the same for [`std::net::TcpStream`].
//! for long connections, [RelayPermit::relay_observed] reports [Admission]
//! and periodic [RelayProgress] before returning [RelayStats].
//!
//! # receive UDP batches
//!
//! use [net::UdpSocket] for individual datagrams. [net::UdpSocket::into_multishot]
//! shows how to receive a batch, send replies and recycle the buffers.
//! [net::PollSocket::udp_receiver] lets a protocol adapter keep its own sender.
//!
//! # configure workers
//!
//! [Runtime::new] prefers [Driver::Multishot] and falls back to [Driver::Splice]
//! if setup fails. [Runtime::with_capacity] sets the concurrent relay limit.
//! [Runtime::for_worker] distributes [drivers](Driver) across worker threads.
//! inspect the current driver and load with [Handle::pressure], and the reason
//! for a fallback with [Handle::setup_error].
//!
//! # build
//!
//! the BPF drivers target Linux 7.3 with BTF and `CONFIG_IO_URING_BPF_OPS`.
//! building Stellio requires Clang with its BPF target, Linux headers,
//! `libbpf`, `libelf` and `zlib`. from the repository root, run `nix develop`
//! to load the pinned toolchain or `nix develop -c cargo test` to run the tests.

#[cfg(not(target_os = "linux"))]
compile_error!("stellio requires linux io_uring");

mod bpf;
mod driver;
pub mod host;
mod multishot;
pub mod net;
mod pool;
mod runtime;
mod splice;
mod uring;
mod user;

use std::io;
use std::net::TcpStream;

pub use self::driver::Driver;
pub use self::multishot::BufferStats;
pub use self::runtime::{
    Admission, Handle, JoinError, Pressure, RelayPermit, Runtime, RuntimeState, Task,
    relay, spawn, time, yield_now,
};

/// return `true` when `error` represents an expected TCP peer close during I/O
/// or shutdown (`ECONNRESET`, `ECONNABORTED`, `EPIPE`, or `ENOTCONN`).
/// preserve the original error for callers. do not apply this classification
/// to unrelated file operations, ring setup, timeouts, or connection refusal.
pub fn is_peer_closed(error: &io::Error) -> bool {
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
struct Event {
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
    // reuse the single poll result word without moving the shared probe.
    limit: u32,
    _reserved: u64,
    probe: Probe,
    events: [Event; 16],
    received: u32,
    // the BPF loop can advance a nonblocking turn from poll to drain.
    mode: u32,
}

impl Control {
    fn events(&self) -> &[Event] {
        &self.events[..self.received as usize]
    }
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

// only the issuer allocates slots. a slot can be reused after its report, when
// both its branches and any outstanding cancellation have been reaped.
trait Scheduler {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_>;
    fn turn(
        &mut self,
        control: &mut Control,
        starts: pool::Starts<'_>,
    ) -> io::Result<(u64, Option<usize>)>;
    fn admit(
        &mut self,
        id: usize,
        client: &TcpStream,
        upstream: &TcpStream,
    ) -> io::Result<()>;
    fn progress(&mut self, id: usize) -> RelayProgress;
    fn report(&mut self, id: usize) -> io::Result<RelayStats>;
}

/// cumulative counters from [RelayPermit::relay_observed], measured at the client
/// socket. the EOF flags track its read and write halves independently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayProgress {
    /// bytes read from the client side (including buffered bytes not yet sent).
    pub upload: u64,
    /// bytes sent to the client side from upstream.
    pub download: u64,
    /// whether the client-to-upstream half has observed EOF.
    pub up_eof: bool,
    /// whether the upstream-to-client half has finished.
    pub down_eof: bool,
    /// total `io_uring` completions processed for this relay.
    pub completions: u64,
    /// readiness waits on reads (splice drivers only).
    pub read_waits: u32,
    /// readiness waits on writes (splice drivers only).
    pub write_waits: u32,
    /// `ENOBUFS` events encountered (multishot driver only).
    pub starved: u64,
    /// partial sends observed (multishot driver only).
    pub short_sends: u64,
    /// whether one direction is blocked waiting for pending writes to drain.
    pub backpressured: bool,
}

/// summary statistics returned when a full-duplex TCP relay completes.
#[derive(Debug)]
pub struct RelayStats {
    /// bytes transferred from client to upstream.
    pub upload: u64,
    /// bytes transferred from upstream to client.
    pub download: u64,
    /// `io_uring_enter` calls while this relay was active (shared with concurrent relays).
    pub enters: u64,
    /// total `io_uring` completions processed for this relay.
    pub completions: u64,
    /// readiness waits on reads (splice drivers only).
    pub read_waits: u32,
    /// readiness waits on writes (splice drivers only).
    pub write_waits: u32,
    /// per-direction `[upload, download]` buffer stats for [Driver::Multishot].
    pub multishot: Option<[BufferStats; 2]>,
}
