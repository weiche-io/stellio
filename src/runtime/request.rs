//! each request owns all memory reachable from its SQE until the terminal CQE.
use super::super::command::PEEK;
use bytes::{Bytes, BytesMut};
use io_uring::opcode as op;
use socket2::SockAddr;
use std::os::fd::OwnedFd;

pub enum Request {
    Poll(u32),
    Accept(Option<OwnedFd>),
    Connect(Box<SockAddr>),
    Shutdown(u32),
    Recv(BytesMut, bool),
    Send(Bytes),
    Gather(Box<Message>),
}

// the header and iovecs must stay at stable addresses across table growth.
pub struct Message {
    header: libc::msghdr,
    vectors: Vec<libc::iovec>,
    pub parts: Vec<Bytes>,
}

impl Message {
    pub fn new(parts: Vec<Bytes>) -> Box<Self> {
        // no ancillary data, destination address or flags on a connected stream.
        let header = unsafe { std::mem::zeroed() };
        Box::new(Self { header, vectors: Vec::new(), parts })
    }

    pub fn prepare(&mut self, first: usize) {
        self.vectors.clear();
        self.vectors.extend(self.parts[first..].iter().take(64).map(|bytes| {
            libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            }
        }));
        self.header.msg_iov = self.vectors.as_mut_ptr();
        self.header.msg_iovlen = self.vectors.len();
    }
}

impl Request {
    pub fn opcode(&self) -> u8 {
        match self {
            Self::Poll(_) => 0,
            Self::Accept(_) => op::Accept::CODE,
            Self::Connect(_) => op::Connect::CODE,
            Self::Shutdown(_) => op::Shutdown::CODE,
            Self::Recv(_, true) => PEEK,
            Self::Recv(_, false) => op::Recv::CODE,
            Self::Send(_) => op::Send::CODE,
            Self::Gather(_) => op::SendMsg::CODE,
        }
    }

    pub fn args(&mut self) -> (u32, u64) {
        match self {
            Self::Poll(mask) | Self::Shutdown(mask) => (*mask, 0),
            Self::Accept(_) => (0, 0),
            Self::Connect(addr) => (addr.len(), addr.as_ptr() as u64),
            Self::Recv(buf, _) => {
                let tail = buf.spare_capacity_mut();
                (tail.len().min(i32::MAX as usize) as u32, tail.as_mut_ptr() as u64)
            }
            Self::Send(buf) => {
                (buf.len().min(i32::MAX as usize) as u32, buf.as_ptr() as u64)
            }
            Self::Gather(msg) => (1, (&raw const msg.header) as u64),
        }
    }
}
