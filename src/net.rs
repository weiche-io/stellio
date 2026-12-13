//! nonblocking TCP on the current worker. only readiness waits enter the ring.
//! a pending operation never lends a caller's slice to the kernel.
use std::io::{self, Read, Write};
use std::net::{self, Shutdown, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::runtime::readiness::wait;
use super::{Relay, Result, relay};

/// a local TCP listener. an unspecified IPv6 address also accepts IPv4 peers.
pub struct TcpListener(Rc<net::TcpListener>);

impl TcpListener {
    pub fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket =
            Socket::new(Domain::for_address(address), Type::STREAM, Some(Protocol::TCP))?;
        if address.is_ipv6() && address.ip().is_unspecified() {
            socket.set_only_v6(false)?;
        }
        socket.set_reuse_address(true)?;
        socket.bind(&address.into())?;
        socket.listen(1024)?;
        Self::from_std(socket.into())
    }

    /// adopt a preconfigured socket, preserving its reuseport and buffer policy.
    pub fn from_std(listener: net::TcpListener) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self(Rc::new(listener)))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// cancellation while waiting leaves the next connection in the backlog.
    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = retry(&self.0, libc::POLLIN, || self.0.accept()).await?;
        Ok((TcpStream::from_std(stream)?, peer))
    }
}

/// an established stream owned by its local worker.
#[derive(Debug)]
pub struct TcpStream(Rc<net::TcpStream>);

impl AsRawFd for TcpStream {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl TcpStream {
    /// connect to a resolved peer without blocking the issuer.
    pub async fn connect(address: SocketAddr) -> io::Result<Self> {
        let remote = SockAddr::from(address);
        let socket = Socket::new(remote.domain(), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        let pending = match socket.connect(&remote) {
            Ok(()) => false,
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => true,
            Err(e) => return Err(e),
        };
        let stream = Self(Rc::new(socket.into()));
        if pending {
            wait(stream.0.clone(), libc::POLLOUT).await?;
            // a refused connection can also wake a writable poll.
            if let Some(error) = stream.0.take_error()? {
                return Err(error);
            }
        }
        Ok(stream)
    }

    pub fn from_std(stream: net::TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self(Rc::new(stream)))
    }

    /// a recently cancelled poll can retain the old handle until its CQE.
    /// it only observes readiness and cannot read or write application data.
    pub fn into_std(self) -> io::Result<net::TcpStream> {
        Rc::try_unwrap(self.0).or_else(|stream| stream.try_clone())
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }

    pub fn set_nodelay(&self, enabled: bool) -> io::Result<()> {
        self.0.set_nodelay(enabled)
    }

    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.0.shutdown(how)
    }

    /// wait for input respecting the current SO_RCVLOWAT threshold.
    pub async fn readable(&self) -> io::Result<()> {
        wait(self.0.clone(), libc::POLLIN).await
    }

    pub async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(&self.0, libc::POLLIN, || self.0.peek(buf)).await
    }

    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(&self.0, libc::POLLIN, || self.0.as_ref().read(buf)).await
    }

    /// cancellation can leave a consumed prefix in the caller's buffer.
    pub async fn read_exact(&self, mut buf: &mut [u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read(buf).await?;
            // EOF before the requested length is a truncated record.
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        retry(&self.0, libc::POLLOUT, || self.0.as_ref().write(buf)).await
    }

    /// cancellation cannot undo an already written prefix.
    pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            // do not spin on a stalled nonempty write.
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// hand off both directions to the selected data path through both FINs.
    pub async fn relay(self, upstream: Self) -> Result<Relay> {
        relay(self.into_std()?, upstream.into_std()?).await
    }
}

async fn retry<T>(
    socket: &Rc<impl AsRawFd + 'static>,
    mask: i16,
    mut attempt: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    loop {
        match attempt() {
            // readiness may be stale. retry the actual operation after every wake.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(socket.clone(), mask).await?
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}
