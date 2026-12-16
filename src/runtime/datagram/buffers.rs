//! one provided ring per multishot listener. selected buffers can return
//! in any order, even after the listener has stopped receiving.
use std::cell::Cell;
use std::io;
use std::os::fd::BorrowedFd;
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::task::Waker;

use io_uring::types::RecvMsgOut;
use linux_raw_sys::io_uring::{self as sys, io_uring_register_op as Register};

use super::super::super::uring::{Mapping, register};

const NAME: usize = size_of::<libc::sockaddr_storage>();
const CONTROL: usize = 256;
const PREFIX: usize = size_of::<sys::io_uring_recvmsg_out>() + NAME + CONTROL;
const TABLE: usize = 4096;

pub struct Buffers {
    pub group: u16,
    pub msg: libc::msghdr,
    mapping: Mapping,
    count: u16,
    size: usize,
    held: Cell<u64>,
    waiter: Cell<Option<Waker>>,
}

impl Buffers {
    pub fn new(
        fd: BorrowedFd<'_>,
        group: u16,
        count: u16,
        payload: usize,
    ) -> io::Result<Rc<Self>> {
        // the ring mask requires a power of two. each selected bid owns
        // one bit and the payload must fit a full-size UDP or GRO frame.
        if !count.is_power_of_two() || count > 64 || !(1..=65536).contains(&payload) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let size = PREFIX + payload;
        // multishot recvmsg uses only the two lengths from this stable template.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_namelen = NAME as _;
        msg.msg_controllen = CONTROL as _;
        let pool = Rc::new(Self {
            group,
            msg,
            mapping: Mapping::new(TABLE + count as usize * size.next_multiple_of(8))?,
            count,
            size,
            held: Cell::default(),
            waiter: Cell::default(),
        });
        for bid in 0..count {
            pool.publish(bid);
        }
        let mut reg = sys::io_uring_buf_reg {
            ring_addr: pool.mapping.base.as_ptr() as u64,
            ring_entries: count.into(),
            bgid: group,
            flags: 0,
            resv: [0; 3],
        };
        register(&fd, Register::IORING_REGISTER_PBUF_RING, &mut reg)?;
        Ok(pool)
    }

    pub fn detach(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let mut reg =
            sys::io_uring_buf_reg { bgid: self.group, ..unsafe { std::mem::zeroed() } };
        register(&fd, Register::IORING_UNREGISTER_PBUF_RING, &mut reg)
    }

    fn address(&self, bid: u16) -> *mut u8 {
        self.mapping
            .base
            .as_ptr()
            .wrapping_add(TABLE + bid as usize * self.size.next_multiple_of(8))
    }

    fn publish(&self, bid: u16) {
        let base = self.mapping.base.as_ptr().cast::<sys::io_uring_buf>();
        // only the issuer publishes descriptors. descriptor zero's reserved
        // word is the shared tail and must never be overwritten as a whole.
        unsafe {
            let tail = AtomicU16::from_ptr(&raw mut (*base).resv);
            let n = tail.load(Ordering::Relaxed);
            let entry = base.add((n & (self.count - 1)) as usize);
            (*entry).addr = self.address(bid) as u64;
            (*entry).len = self.size as u32;
            (*entry).bid = bid;
            tail.store(n.wrapping_add(1), Ordering::Release);
        }
    }

    pub fn exhausted(&self, waker: &Waker) -> bool {
        // don't busy-rearm ENOBUFS while the caller owns every buffer.
        if self.held.get().count_ones() == self.count as u32 {
            self.waiter.set(Some(waker.clone()));
            return true;
        }
        false
    }

    pub fn select(self: &Rc<Self>, bid: u16, len: usize) -> io::Result<Selected> {
        let held = self.held.get();
        // a stale or oversized selection could alias a live datagram or
        // expose bytes outside the kernel's completed write.
        if bid >= self.count || held & (1 << bid) != 0 || len > self.size {
            return Err(io::Error::other("invalid recvmsg selection"));
        }
        self.held.set(held | (1 << bid));
        Ok(Selected { pool: self.clone(), bid, len })
    }
}

pub struct Selected {
    pool: Rc<Buffers>,
    bid: u16,
    len: usize,
}

impl Selected {
    fn bytes(&self) -> &[u8] {
        // a completed selection stays private until this handle is dropped.
        unsafe { std::slice::from_raw_parts(self.pool.address(self.bid), self.len) }
    }

    pub fn parse(&self) -> io::Result<RecvMsgOut<'_>> {
        RecvMsgOut::parse(self.bytes(), &self.pool.msg)
            .map_err(|_| io::Error::other("short recvmsg header"))
    }

    pub fn payload(&self, len: usize) -> &[u8] {
        &self.bytes()[PREFIX..][..len]
    }
}

impl Drop for Selected {
    fn drop(&mut self) {
        self.pool.held.set(self.pool.held.get() & !(1 << self.bid));
        self.pool.publish(self.bid);
        if let Some(waker) = self.pool.waiter.take() {
            waker.wake();
        }
    }
}
