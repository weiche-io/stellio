//! parse one io_uring_recvmsg_out before exposing its selected payload.
use std::io;
use std::net::{IpAddr, SocketAddr};

use socket2::SockAddr;

use super::super::super::runtime::datagram::Selected;

/// a worker-local receive buffer. dropping it returns the buffer credit to its
/// listener. a GRO frame may contain several datagrams from the same peer.
pub struct Datagram {
    selected: Selected,
    len: usize,
    /// source address, including the port and IPv6 scope.
    pub peer: SocketAddr,
    /// datagram size within a GRO frame. the last datagram can be shorter.
    /// an empty datagram has segment size zero.
    pub segment_size: usize,
    /// the supplied buffer size did not cover the complete message.
    pub truncated: bool,
    /// local destination from `IP_PKTINFO` or `IPV6_PKTINFO`, when requested.
    pub destination: Option<IpAddr>,
    /// low two bits of the IP traffic class, when requested.
    pub ecn: Option<u8>,
}

impl Datagram {
    /// borrow the completed payload in place, without its recvmsg prefix.
    pub fn payload(&self) -> &[u8] {
        self.selected.payload(self.len)
    }

    pub(super) fn decode(selected: Selected) -> io::Result<Self> {
        let msg = selected.parse()?;
        // lost ancillary data can hide a GRO stride, crossing packet boundaries.
        if msg.is_name_data_truncated() || msg.is_control_data_truncated() {
            return Err(io::Error::other("truncated recvmsg metadata"));
        }
        let name = msg.name_data();
        // the template reserves sockaddr_storage and the kernel supplies a
        // complete IPv4 or IPv6 address inside it, including any scope id.
        let (_, addr) = unsafe {
            SockAddr::try_init(|addr, len| {
                std::ptr::copy_nonoverlapping(name.as_ptr(), addr.cast(), name.len());
                *len = name.len() as _;
                Ok(())
            })?
        };
        let peer = addr.as_socket().ok_or(io::ErrorKind::InvalidData)?;
        let len = msg.payload_data().len();
        let truncated =
            msg.is_payload_truncated() || len < msg.incoming_payload_len() as usize;
        let meta = Metadata::parse(msg.control_data())?;
        Ok(Self {
            selected,
            peer,
            len,
            truncated,
            segment_size: meta.stride.unwrap_or(len),
            destination: meta.destination,
            ecn: meta.ecn,
        })
    }
}

#[derive(Default)]
struct Metadata {
    stride: Option<usize>,
    destination: Option<IpAddr>,
    ecn: Option<u8>,
}

impl Metadata {
    fn parse(mut data: &[u8]) -> io::Result<Self> {
        let mut meta = Self::default();
        let header = size_of::<libc::cmsghdr>();
        while data.len() >= header {
            // recvmsg control messages use native lengths and word padding.
            let cmsg = unsafe { data.as_ptr().cast::<libc::cmsghdr>().read_unaligned() };
            let len = cmsg.cmsg_len;
            let value = data.get(header..len).ok_or(io::ErrorKind::InvalidData)?;
            match (cmsg.cmsg_level, cmsg.cmsg_type) {
                (libc::SOL_UDP, libc::UDP_GRO) => {
                    let stride = u32::from_ne_bytes(field(value, 0)?) as usize;
                    // a zero stride cannot describe the segments of a GRO frame.
                    if stride == 0 {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    meta.stride = Some(stride);
                }
                (libc::IPPROTO_IP, libc::IP_TOS) => {
                    meta.ecn = Some(field::<1>(value, 0)?[0] & 3);
                }
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                    meta.ecn = Some((u32::from_ne_bytes(field(value, 0)?) & 3) as u8);
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let offset = std::mem::offset_of!(libc::in_pktinfo, ipi_addr);
                    meta.destination = Some(IpAddr::from(field::<4>(value, offset)?));
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    meta.destination = Some(IpAddr::from(field::<16>(value, 0)?));
                }
                _ => {}
            }
            data = data
                .get(len.next_multiple_of(size_of::<usize>())..)
                .unwrap_or_default();
        }
        Ok(meta)
    }
}

// each ancillary type requires its entire field before decoding.
fn field<const N: usize>(data: &[u8], offset: usize) -> io::Result<[u8; N]> {
    data.get(offset..offset + N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}
