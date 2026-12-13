//! connection setup uses a regular io_uring. the peer address and the
//! new descriptor stay in Rust, outside the shared BPF map.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd};
use std::ptr;

use io_uring::{IoUring, opcode, types::Fd};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// bind a dual-stack TCP listener. use port zero for a kernel-assigned port.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_only_v6(false)?;
    socket.set_reuse_address(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

pub enum Open {
    Accept(TcpListener),
    Connect(SocketAddr),
}

#[derive(Default)]
pub struct Setup {
    ring: Option<IoUring>,
}

impl Setup {
    pub fn open(&mut self, request: Open) -> io::Result<TcpStream> {
        let ring = match &mut self.ring {
            Some(ring) => ring,
            None => self.ring.insert(
                IoUring::builder()
                    .setup_single_issuer()
                    .setup_defer_taskrun()
                    .build(2)?,
            ),
        };
        let address: SockAddr;
        let mut outbound = None;
        let entry = match &request {
            Open::Accept(listener) => opcode::Accept::new(
                Fd(listener.as_raw_fd()),
                ptr::null_mut(),
                ptr::null_mut(),
            )
            .flags(libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK)
            .build(),
            Open::Connect(remote) => {
                address = (*remote).into();
                let socket =
                    Socket::new(address.domain(), Type::STREAM, Some(Protocol::TCP))?;
                let entry = opcode::Connect::new(
                    Fd(socket.as_raw_fd()),
                    address.as_ptr().cast(),
                    address.len(),
                )
                .build();
                outbound = Some(socket);
                entry
            }
        };
        // connect copies its address at submission. keep it and both socket
        // owners alive through the CQE, including interrupted waits.
        unsafe { ring.submission().push(&entry) }
            .map_err(|_| io::Error::other("connection setup SQ is full"))?;
        let result = loop {
            match ring.submit_and_wait(1) {
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                // discard the queue before the address goes out of scope.
                Err(e) => {
                    self.ring = None;
                    return Err(e);
                }
            }
            if let Some(cqe) = ring.completion().next() {
                break cqe.result();
            }
        };
        // a failed accept carries a negative errno instead of an owned fd.
        if result < 0 {
            return Err(io::Error::from_raw_os_error(-result));
        }
        match outbound {
            Some(socket) => {
                socket.set_nonblocking(true)?;
                Ok(socket.into())
            }
            // a successful single-shot accept installs one new descriptor.
            None => Ok(unsafe { TcpStream::from_raw_fd(result) }),
        }
    }
}
