//! ring registrations and page-aligned storage shared by TCP and UDP.
use std::io;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::time::{Duration, Instant};

use linux_raw_sys::io_uring::{self as sys, io_uring_register_op as Register};

pub struct Mapping {
    pub base: NonNull<u8>,
    pub len: usize,
}

impl Mapping {
    pub fn new(len: usize) -> io::Result<Self> {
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
        Self::checked(mapping, len)
    }

    pub fn cq(fd: &impl AsRawFd, len: usize) -> io::Result<Self> {
        // reserve the read-only view while setup can still report mapping errors.
        let mapping = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                sys::IORING_OFF_CQ_RING.into(),
            )
        };
        Self::checked(mapping, len)
    }

    fn checked(mapping: *mut libc::c_void, len: usize) -> io::Result<Self> {
        // MAP_FAILED is non-null and must never be used as a pointer.
        if mapping == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { base: NonNull::new(mapping.cast()).unwrap(), len })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // the caller drains outstanding requests before releasing the mapping.
        unsafe { libc::munmap(self.base.as_ptr().cast(), self.len) };
    }
}

// each caller supplies exactly one matching UAPI structure.
pub fn register<T>(fd: &impl AsRawFd, op: Register, arg: &mut T) -> io::Result<()> {
    let ret = unsafe {
        libc::syscall(libc::SYS_io_uring_register, fd.as_raw_fd(), op as u32, arg, 1u32)
    };
    // setup is unusable if either registration failed.
    if ret < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn retirement_deadline() -> Instant {
    Instant::now() + Duration::from_secs(1)
}

// cancel a payload-bearing operation before its storage can be unmapped.
pub fn cancel(fd: &impl AsRawFd, tag: u64, deadline: Instant) -> io::Result<()> {
    let mut cancel: sys::io_uring_sync_cancel_reg = unsafe { std::mem::zeroed() };
    cancel.addr = tag;
    loop {
        // share the remaining budget across all tags and interrupted syscalls.
        // even at expiry attempt immediate cancellation before retaining memory.
        let left = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_nanos(1));
        cancel.timeout.tv_sec = left.as_secs() as _;
        cancel.timeout.tv_nsec = left.subsec_nanos() as _;
        match register(fd, Register::IORING_REGISTER_SYNC_CANCEL, &mut cancel) {
            Ok(()) => break,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    && Instant::now() < deadline =>
            {
                continue;
            }
            Err(e) if e.raw_os_error() == Some(libc::ETIME) => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
