//! local datagram sockets with one nonblocking syscall per message.
use std::cell::Cell;
use std::io;
use std::net::{self, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use futures_channel::oneshot;
use socket2::{Domain, Protocol, Socket, Type};

use super::retry;

struct Handle {
    socket: net::UdpSocket,
    // field order closes the fd before dropping the sender releases close().
    retired: Cell<Option<oneshot::Sender<()>>>,
}

impl AsRawFd for Handle {
    fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }
}

/// a worker-local datagram socket. each receive consumes one datagram,
/// including empty ones. excess bytes beyond the supplied slice are lost.
pub struct UdpSocket(Rc<Handle>);

impl UdpSocket {
    /// bind a resolved address. an IPv6 wildcard also accepts IPv4 peers.
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket =
            Socket::new(Domain::for_address(address), Type::DGRAM, Some(Protocol::UDP))?;
        if address.is_ipv6() && address.ip().is_unspecified() {
            socket.set_only_v6(false)?;
        }
        socket.bind(&address.into())?;
        Self::from_std(socket.into())
    }

    /// adopt a preconfigured socket, preserving its buffer and reuseport policy.
    pub fn from_std(socket: net::UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self(Rc::new(Handle { socket, retired: Cell::default() })))
    }

    /// return the bound address, including an automatically allocated port.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.socket.local_addr()
    }

    /// set the default destination and restrict incoming packets to this peer.
    pub fn connect(&self, peer: SocketAddr) -> io::Result<()> {
        self.0.socket.connect(peer)
    }

    /// receive one message and its source. cancelling a pending wait consumes nothing.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        retry(&self.0, libc::POLLIN, || self.0.socket.recv_from(buf)).await
    }

    /// send one message to the given destination.
    pub async fn send_to(&self, buf: &[u8], peer: SocketAddr) -> io::Result<usize> {
        retry(&self.0, libc::POLLOUT, || self.0.socket.send_to(buf, peer)).await
    }

    /// receive one message on a connected socket.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(&self.0, libc::POLLIN, || self.0.socket.recv(buf)).await
    }

    /// send one message to the connected peer.
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        retry(&self.0, libc::POLLOUT, || self.0.socket.send(buf)).await
    }

    /// wait for cancelled readiness polls to release this descriptor before
    /// handing its port to another listener. ordinary drop retires it in the background.
    pub async fn close(self) {
        if Rc::strong_count(&self.0) > 1 {
            let (tx, rx) = oneshot::channel();
            self.0.retired.set(Some(tx));
            drop(self);
            let _ = rx.await;
        }
    }
}
