//! encode socket requests in the existing turn command. the high tag byte
//! carries the Linux opcode, leaving zero for polls and bit 63 for UDP.
use super::{Interest, POLL_CANCEL, UDP_TAG};
use io_uring::{opcode as op, squeue::Entry, types::Fd};
use linux_raw_sys::io_uring::IORING_RECVSEND_POLL_FIRST;
use std::ptr::null_mut;

// MSG_PEEK needs a distinct tag because recv uses both argument words.
pub const PEEK: u8 = 127;

pub fn payload(tag: u64) -> bool {
    tag & UDP_TAG != 0
        || matches!(
            (tag >> 56) as u8,
            op::Recv::CODE | op::Send::CODE | op::SendMsg::CODE
        )
}

impl Interest {
    pub fn submission(self) -> (Entry, u64) {
        let Self { fd, tag, mask: len, msg: addr } = self;
        if fd < 0 {
            return (op::AsyncCancel::new(tag).build(), POLL_CANCEL);
        }
        let fd = Fd(fd);
        let entry = match (tag >> 56) as u8 {
            _ if tag & UDP_TAG != 0 => {
                op::RecvMsgMulti::new(fd, addr as *const _, len as u16).build()
            }
            op::Accept::CODE => op::Accept::new(fd, null_mut(), null_mut())
                .flags(libc::SOCK_CLOEXEC)
                .build(),
            op::Connect::CODE => op::Connect::new(fd, addr as *const _, len).build(),
            op::Shutdown::CODE => op::Shutdown::new(fd, len as i32).build(),
            op::Recv::CODE => op::Recv::new(fd, addr as *mut _, len).build(),
            PEEK => op::Recv::new(fd, addr as *mut _, len)
                .ioprio(IORING_RECVSEND_POLL_FIRST as u16)
                .flags(libc::MSG_PEEK)
                .build(),
            op::Send::CODE => op::Send::new(fd, addr as *const _, len)
                .flags(libc::MSG_NOSIGNAL)
                .build(),
            op::SendMsg::CODE => op::SendMsg::new(fd, addr as *const _)
                .flags(libc::MSG_NOSIGNAL as u32)
                .build(),
            _ => op::PollAdd::new(fd, len).build(),
        };
        (entry, tag)
    }
}

/// release a successful accept left in a retired ring's unread CQ prefix.
///
/// # safety
/// the caller owns this unread CQE and must never deliver it to a task.
pub unsafe fn discard(tag: u64, result: i32) {
    if (tag >> 56) as u8 == op::Accept::CODE && result >= 0 {
        // only an accept completion transfers ownership of a new descriptor.
        unsafe { libc::close(result) };
    }
}
