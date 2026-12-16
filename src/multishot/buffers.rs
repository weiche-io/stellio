//! the same descriptor pages serve as PBUF descriptors and as IOU_REGION_MEM.
//! only the kernel and the attached step access them during enter.

use std::io;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;

use linux_raw_sys::io_uring::{self as sys, io_uring_register_op as Register};

// mirror the fixed layout in multishot.bpf.c.
pub const COUNT: usize = 8;
const SIZE: usize = 16384;
const STRIDE: usize = 4096;
const GROUP: usize = STRIDE + COUNT * SIZE;
const DIRECT: usize = 4096;

// reserve two burst windows per eight duplex slots, even on uneven workers.
pub const fn groups(capacity: usize) -> usize {
    2 * capacity.div_ceil(8)
}

pub struct Buffers {
    base: NonNull<u8>,
    pub groups: usize,
    len: usize,
}

impl Drop for Buffers {
    fn drop(&mut self) {
        // the owner retires the ring before releasing its private mapping.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
    }
}

// each caller supplies exactly one matching UAPI structure.
fn register<T>(fd: &impl AsRawFd, op: Register, arg: &mut T) -> io::Result<()> {
    let ret = unsafe {
        libc::syscall(libc::SYS_io_uring_register, fd.as_raw_fd(), op as u32, arg, 1u32)
    };
    // setup is unusable if either registration failed.
    if ret < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

impl Buffers {
    pub fn new(capacity: usize) -> io::Result<Self> {
        let groups = groups(capacity);
        let len = groups * GROUP + 2 * capacity * DIRECT;
        // both groups must begin on page boundaries.
        if unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != STRIDE as libc::c_long {
            return Err(io::Error::other("multishot requires 4 KiB pages"));
        }
        // a private, page-aligned allocation keeps the descriptors stationary.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        // MAP_FAILED is non-null and must never be used as a pointer.
        if mapping == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            base: NonNull::new(mapping.cast()).unwrap(),
            groups,
            len,
        })
    }

    // a lane without a lease can always make progress in its own page.
    pub fn direct(&self, lane: usize) -> u64 {
        self.base.as_ptr() as u64 + (self.groups * GROUP + lane * DIRECT) as u64
    }

    pub fn payload(&self, id: usize) -> u64 {
        self.base.as_ptr() as u64 + (self.groups * STRIDE + id * COUNT * SIZE) as u64
    }

    fn entries(&self, id: usize) -> *mut sys::io_uring_buf {
        self.base.as_ptr().wrapping_add(id * STRIDE).cast()
    }

    pub fn attach(&mut self, fd: &impl AsRawFd) -> io::Result<()> {
        // this region is for the callback only. no registered wait arguments.
        let mut desc = sys::io_uring_region_desc {
            user_addr: self.base.as_ptr() as u64,
            size: (self.groups * STRIDE) as u64,
            flags: sys::IORING_MEM_REGION_TYPE_USER as u32,
            ..unsafe { std::mem::zeroed() }
        };
        let mut region = sys::io_uring_mem_region_reg {
            region_uptr: (&raw mut desc) as u64,
            flags: 0,
            __resv: [0; 2],
        };
        register(fd, Register::IORING_REGISTER_MEM_REGION, &mut region)?;
        for id in 0..self.groups {
            let table = self.entries(id);
            for bid in 0..COUNT {
                let buf = sys::io_uring_buf {
                    addr: self.payload(id) + (bid * SIZE) as u64,
                    len: SIZE as u32,
                    bid: bid as u16,
                    // the tail overlays the reserved word of descriptor zero.
                    resv: if bid == 0 { COUNT as u16 } else { 0 },
                };
                // no receive may start until both complete tables are published.
                unsafe { table.add(bid).write(buf) };
            }
            let mut group = sys::io_uring_buf_reg {
                ring_addr: table as u64,
                ring_entries: COUNT as u32,
                bgid: id as u16,
                flags: 0,
                resv: [0; 3],
            };
            register(fd, Register::IORING_REGISTER_PBUF_RING, &mut group)?;
        }
        Ok(())
    }

    pub fn finish(
        &mut self,
        fd: &impl AsRawFd,
        id: usize,
        discard: bool,
    ) -> io::Result<u16> {
        let mut status =
            sys::io_uring_buf_status { buf_group: id as u32, head: 0, resv: [0; 8] };
        register(fd, Register::IORING_REGISTER_PBUF_STATUS, &mut status)?;
        // after the last CQE there is no writer. both indices wrap at 16 bits.
        let head = status.head as u16;
        if discard {
            // a failed transfer can leave unsent buffers. only after both
            // lanes and every cancellation CQE drain can we reoffer them.
            unsafe { (*self.entries(id)).resv = head.wrapping_add(COUNT as u16) };
        }
        Ok(self.cursor(id).wrapping_add(COUNT as u16).wrapping_sub(head))
    }

    pub fn cursor(&self, id: usize) -> u16 {
        // the previous owner drained before the slot was returned.
        unsafe { (*self.entries(id)).resv.wrapping_sub(COUNT as u16) }
    }
}

// a failed enter may leave the kernel holding payload addresses. cancel
// each possible receive and send individually so sync cancellation waits
// for a racing request. shutdown and cancel carry no payload.
pub fn quiesce(fd: &impl AsRawFd, slot: usize) -> io::Result<()> {
    for addr in [0, 1, 4, 5] {
        let mut cancel: sys::io_uring_sync_cancel_reg = unsafe { std::mem::zeroed() };
        cancel.addr = (slot as u64) << 4 | addr;
        cancel.timeout.tv_sec = -1;
        cancel.timeout.tv_nsec = -1;
        loop {
            match register(fd, Register::IORING_REGISTER_SYNC_CANCEL, &mut cancel) {
                Ok(()) => break,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;

    use io_uring::{IoUring, cqueue, opcode, types::Fd};

    use super::*;

    #[test]
    fn worker_budget() -> io::Result<()> {
        for capacity in [1, 7, 9, 128, 256, 512, 1024] {
            let buffers = Buffers::new(capacity)?;
            let base = buffers.base.as_ptr() as u64;
            // neither the last leased group nor a private page may alias another tier.
            assert_eq!(
                buffers.payload(buffers.groups - 1) + (COUNT * SIZE) as u64,
                buffers.direct(0)
            );
            assert_eq!(
                buffers.direct(2 * capacity - 1) + DIRECT as u64,
                base + buffers.len as u64
            );
            // an uneven worker still needs two independent windows for its first pair.
            assert_eq!(buffers.groups, 2 * capacity.div_ceil(8));
        }
        let full = Buffers::new(1024)?;
        // guard against restoring a full burst window per direction at startup.
        assert_eq!((full.groups, full.len), (256, 41 << 20));
        Ok(())
    }

    #[test]
    fn cancel_idle_receive_before_unmapping() -> io::Result<()> {
        let mut buffers = Buffers::new(1)?;
        let (_peer, socket) = UnixStream::pair()?;
        let mut ring: IoUring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .build(16)?;
        buffers.attach(&ring)?;
        let recv = opcode::RecvMulti::new(Fd(socket.as_raw_fd()), 0).build().user_data(4);
        // the socket and both groups stay live until the terminal CQE.
        unsafe { ring.submission().push(&recv) }.unwrap();
        ring.submit()?;
        quiesce(&ring, 0)?;
        ring.submit_and_wait(1)?;
        let cqe = ring.completion().next().unwrap();
        // cancellation of an idle receive cannot consume a buffer.
        assert_eq!((cqe.user_data(), cqe.result()), (4, -libc::ECANCELED));
        assert!(!cqueue::more(cqe.flags()));
        assert_eq!(buffers.finish(&ring, 0, false)?, COUNT as u16);
        Ok(())
    }

    #[test]
    fn receive_uses_only_its_own_group() -> io::Result<()> {
        let mut buffers = Buffers::new(1)?;
        let (mut peer, socket) = UnixStream::pair()?;
        let mut ring: IoUring = IoUring::builder()
            .setup_single_issuer()
            .setup_defer_taskrun()
            .build(16)?;
        buffers.attach(&ring)?;
        peer.write_all(b"hello")?;
        peer.shutdown(Shutdown::Write)?;
        let recv = opcode::RecvMulti::new(Fd(socket.as_raw_fd()), 1).build();
        // the socket and both groups outlive the ring and its last CQE.
        unsafe { ring.submission().push(&recv) }.unwrap();
        ring.submit_and_wait(2)?;
        let mut cq = ring.completion();
        let data = cq.next().unwrap();
        let eof = cq.next().unwrap();
        // one selected slot for the payload, no second debit on EOF.
        assert_eq!(data.result(), 5);
        assert_eq!(cqueue::buffer_select(data.flags()), Some(0));
        assert!(cqueue::more(data.flags()));
        assert_eq!(eof.result(), 0);
        assert!(!cqueue::more(eof.flags()));
        drop(cq);
        // check the real kernel head against the shared producer tail.
        assert_eq!(buffers.finish(&ring, 0, false)?, COUNT as u16);
        assert_eq!(buffers.finish(&ring, 1, false)?, COUNT as u16 - 1);
        // after the terminal CQE there is no writer to the payload.
        let data =
            unsafe { std::slice::from_raw_parts(buffers.payload(1) as *const u8, 5) };
        assert_eq!(data, b"hello");
        // a reset discards the unsent byte range without resetting the kernel head.
        assert_eq!(buffers.finish(&ring, 1, true)?, COUNT as u16);
        assert_eq!(buffers.cursor(1), 1);
        Ok(())
    }
}
