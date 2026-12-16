//! batch independent destinations and optional GSO frames in one sendmmsg.
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::os::fd::{AsRawFd, RawFd};

use socket2::SockAddr;

use super::{MultishotUdp, UdpSocket, retry};

/// one sendmmsg entry. a segmented payload counts as one accepted entry.
#[derive(Clone, Copy, Debug)]
pub struct Transmit<'a> {
    /// the connected peer is used when absent.
    pub peer: Option<SocketAddr>,
    /// one packet, or the concatenated payload of a GSO frame.
    pub payload: &'a [u8],
    /// request UDP_SEGMENT for this entry only. the last segment may be short.
    pub segment_size: Option<NonZeroU16>,
}

impl UdpSocket {
    /// submit up to sixteen messages, retrying only an interrupted or blocked
    /// syscall. advance by the returned entry count before sending the suffix.
    /// unsupported GSO is reported by the kernel when that entry is first.
    pub async fn send_batch(&self, batch: &[Transmit<'_>]) -> io::Result<usize> {
        retry(&self.0, libc::POLLOUT, || send(self.0.as_raw_fd(), batch)).await
    }
}

impl MultishotUdp {
    /// submit a batch with the same partial-progress rules as [UdpSocket::send_batch].
    pub async fn send_batch(&self, batch: &[Transmit<'_>]) -> io::Result<usize> {
        self.socket.send_batch(batch).await
    }
}

// the native header supplies both the alignment and the final CMSG_SPACE padding.
#[repr(C)]
struct Segment {
    header: libc::cmsghdr,
    size: u16,
}

fn send(fd: RawFd, batch: &[Transmit<'_>]) -> io::Result<usize> {
    const LIMIT: usize = 16;
    let n = batch.len().min(LIMIT);
    if n == 0 {
        return Ok(0);
    }
    // the syscall borrows these arrays synchronously. zeroed message fields
    // omit the destination and control data for ordinary connected sends.
    let mut msgs: [libc::mmsghdr; LIMIT] = unsafe { std::mem::zeroed() };
    let mut iov: [libc::iovec; LIMIT] = unsafe { std::mem::zeroed() };
    let mut controls: [Segment; LIMIT] = unsafe { std::mem::zeroed() };
    let mut addresses: [Option<SockAddr>; LIMIT] = std::array::from_fn(|_| None);
    for (i, tx) in batch[..n].iter().enumerate() {
        let msg = &mut msgs[i].msg_hdr;
        iov[i].iov_base = tx.payload.as_ptr().cast_mut().cast();
        iov[i].iov_len = tx.payload.len();
        msg.msg_iov = &raw mut iov[i];
        msg.msg_iovlen = 1;
        if let Some(peer) = tx.peer {
            let addr = addresses[i].insert(peer.into());
            msg.msg_name = addr.as_ptr().cast_mut().cast();
            msg.msg_namelen = addr.len();
        }
        if let Some(size) = tx.segment_size {
            let segment = &mut controls[i];
            segment.header.cmsg_level = libc::SOL_UDP;
            segment.header.cmsg_type = libc::UDP_SEGMENT;
            segment.header.cmsg_len = unsafe { libc::CMSG_LEN(2) } as _;
            segment.size = size.get();
            msg.msg_control = (&raw mut *segment).cast();
            msg.msg_controllen = size_of::<Segment>() as _;
        }
    }
    // a positive result commits exactly that prefix, including empty packets.
    let sent =
        unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), n as _, libc::MSG_DONTWAIT) };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(sent as usize) }
}
