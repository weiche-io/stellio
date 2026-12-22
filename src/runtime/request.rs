//! each request owns all memory reachable from its SQE until the terminal CQE.
use super::super::{command::PEEK, net::SendQueue};
use bytes::{Bytes, BytesMut};
use io_uring::opcode as op;
use socket2::SockAddr;
use std::os::fd::OwnedFd;

pub enum Request {
    Poll(u32),
    Accept(Option<OwnedFd>),
    Connect(Box<SockAddr>),
    Shutdown(u32),
    Recv(BytesMut, bool, usize),
    Send(Bytes),
    Gather(SendQueue),
}

impl Request {
    pub fn opcode(&self) -> u8 {
        match self {
            Self::Poll(_) => 0,
            Self::Accept(_) => op::Accept::CODE,
            Self::Connect(_) => op::Connect::CODE,
            Self::Shutdown(_) => op::Shutdown::CODE,
            Self::Recv(_, true, _) => PEEK,
            Self::Recv(_, false, _) => op::Recv::CODE,
            Self::Send(_) => op::Send::CODE,
            Self::Gather(queue) if queue.single() => op::Send::CODE,
            Self::Gather(_) => op::SendMsg::CODE,
        }
    }

    pub fn args(&mut self) -> (u32, u64) {
        match self {
            Self::Poll(mask) | Self::Shutdown(mask) => (*mask, 0),
            Self::Accept(_) => (0, 0),
            Self::Connect(addr) => (addr.len(), addr.as_ptr() as u64),
            Self::Recv(buf, _, limit) => {
                let tail = buf.spare_capacity_mut();
                (
                    tail.len().min(*limit).min(i32::MAX as usize) as u32,
                    tail.as_mut_ptr() as u64,
                )
            }
            Self::Send(buf) => {
                (buf.len().min(i32::MAX as usize) as u32, buf.as_ptr() as u64)
            }
            Self::Gather(queue) => queue.args(),
        }
    }
}
