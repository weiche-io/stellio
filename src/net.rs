//! nonblocking TCP and UDP on the current worker.
//!
//! - accept a connection with [TcpListener] or dial a peer with [TcpStream::connect].
//!   use [TcpStream::relay] to forward both directions after protocol setup.
//! - start with [UdpSocket] for individual datagrams. for batches, call
//!   [UdpSocket::into_multishot] and drop each [Datagram] to recycle its buffer.
//! - wrap a preconfigured socket in [PollSocket] to drive a poll-based protocol.
//!
//! a pending operation never lends a caller's slice to the kernel.
#[cfg(feature = "tokio")]
mod compat;
mod poll;
mod udp;
pub use self::poll::PollSocket;
pub use self::udp::{Datagram, MultishotUdp, Transmit, UdpReceiver, UdpSocket};

use std::io::{self, Read, Write};
use std::net::{self, Shutdown, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::runtime::readiness::wait;
use super::{Relay, RelayPermit, RelayStats, relay};

/// a local TCP listener. an unspecified IPv6 address also accepts IPv4 peers.
pub struct TcpListener(Rc<net::TcpListener>);

impl TcpListener {
    /// bind and listen on `address`. use port zero to let the kernel choose a port.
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

    /// return the bound address, including the port chosen by the kernel.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// wait for one connection and return the stream and its peer address.
    /// cancelling a pending accept leaves the next connection in the backlog.
    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, peer) = retry(&self.0, libc::POLLIN, || self.0.accept()).await?;
        Ok((TcpStream::from_std(stream)?, peer))
    }
}

/// an established stream owned by its local worker. the optional `tokio`
/// feature implements `AsyncRead` and `AsyncWrite` on the Stellio ring.
/// a Tokio runtime is not required.
#[derive(Debug)]
pub struct TcpStream(PollSocket<net::TcpStream>);

impl AsRawFd for TcpStream {
    fn as_raw_fd(&self) -> RawFd {
        self.0.socket.as_raw_fd()
    }
}

impl TcpStream {
    /// connect to a resolved peer without blocking the worker.
    pub async fn connect(address: SocketAddr) -> io::Result<Self> {
        Self::opening(address, None).await.map(|(stream, _)| stream)
    }

    async fn opening(
        address: SocketAddr,
        mut permit: Option<RelayPermit>,
    ) -> io::Result<(Self, Option<RelayPermit>)> {
        let remote = SockAddr::from(address);
        let socket = Socket::new(remote.domain(), Type::STREAM, Some(Protocol::TCP))?;
        socket.set_nonblocking(true)?;
        let pending = match socket.connect(&remote) {
            Ok(()) => false,
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => true,
            Err(e) => return Err(e),
        };
        let stream = Self(PollSocket::new(socket.into()));
        if pending {
            permit = wait(stream.0.socket.clone(), libc::POLLOUT).holding(permit).await?;
            // a refused connection can also wake a writable poll.
            if let Some(error) = stream.0.socket.take_error()? {
                return Err(error);
            }
        }
        Ok((stream, permit))
    }

    /// take ownership of an established stream and put it in nonblocking mode.
    pub fn from_std(stream: net::TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self(PollSocket::new(stream)))
    }

    /// return a nonblocking standard library stream. if a cancelled readiness
    /// poll still holds the socket, this duplicates the file descriptor.
    pub fn into_std(self) -> io::Result<net::TcpStream> {
        Rc::try_unwrap(self.0.into_inner()).or_else(|stream| stream.try_clone())
    }

    /// return the local address of this connection.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.socket.local_addr()
    }

    /// return the remote address of this connection.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.socket.peer_addr()
    }

    /// set `TCP_NODELAY`. enabling it disables Nagle's algorithm.
    pub fn set_nodelay(&self, enabled: bool) -> io::Result<()> {
        self.0.socket.set_nodelay(enabled)
    }

    /// shut down one or both directions. [`Shutdown::Write`] keeps reads open.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.0.socket.shutdown(how)
    }

    /// wait for input respecting the current SO_RCVLOWAT threshold.
    pub async fn readable(&self) -> io::Result<()> {
        wait(self.0.socket.clone(), libc::POLLIN).await
    }

    /// copy up to `buf.len()` bytes without consuming them. the next read
    /// can still receive the same bytes.
    pub async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(&self.0.socket, libc::POLLIN, || self.0.socket.peek(buf)).await
    }

    /// read into `buf` and return the byte count. zero for a nonempty buffer
    /// indicates end of stream.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        retry(&self.0.socket, libc::POLLIN, || self.0.socket.as_ref().read(buf)).await
    }

    /// fill `buf` or return [`io::ErrorKind::UnexpectedEof`] on early EOF.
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

    /// write a prefix of `buf` and return the byte count. use [Self::write_all]
    /// to retry short writes.
    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        retry(&self.0.socket, libc::POLLOUT, || self.0.socket.as_ref().write(buf)).await
    }

    /// write all of `buf`. cancellation cannot undo an already written prefix.
    pub async fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        self.prefix(buf, None).await.map(drop)
    }

    async fn prefix(
        &self,
        mut buf: &[u8],
        mut permit: Option<RelayPermit>,
    ) -> io::Result<Option<RelayPermit>> {
        while !buf.is_empty() {
            let n = match self.0.socket.as_ref().write(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    permit = wait(self.0.socket.clone(), libc::POLLOUT)
                        .holding(permit)
                        .await?;
                    continue;
                }
                result => result?,
            };
            // do not spin on a stalled nonempty write.
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[n..];
        }
        Ok(permit)
    }

    /// relay both streams, waiting for capacity in FIFO order. use
    /// [RelayPermit::relay] if you reserved a slot before connecting.
    pub async fn relay(self, upstream: Self) -> io::Result<RelayStats> {
        relay(self.into_std()?, upstream.into_std()?).await
    }
}

/// a reserved client before or after establishing an upstream connection.
/// setup consumes the session so cancellation cannot reuse a partially written
/// prefix or return a reservation while its readiness poll is still in flight.
pub struct Session<U = ()> {
    client: TcpStream,
    upstream: U,
    permit: RelayPermit,
}

impl RelayPermit {
    /// bind a client on the worker that granted the reservation.
    pub fn bind(self, client: TcpStream) -> io::Result<Session> {
        self.check_owner()?;
        Ok(Session { client, upstream: (), permit: self })
    }
}

impl Session {
    /// connect upstream while retaining the reservation through cancellation.
    pub async fn connect(self, address: SocketAddr) -> io::Result<Session<TcpStream>> {
        self.permit.check_owner()?;
        let (upstream, permit) = TcpStream::opening(address, Some(self.permit)).await?;
        Ok(Session {
            client: self.client,
            upstream,
            permit: permit.unwrap(),
        })
    }

    /// adopt an already connected upstream for setup before relay admission.
    pub fn with_upstream(self, upstream: TcpStream) -> Session<TcpStream> {
        Session { client: self.client, upstream, permit: self.permit }
    }
}

impl Session<TcpStream> {
    /// access the upstream socket for protocol setup and socket options.
    pub fn upstream(&self) -> &TcpStream {
        &self.upstream
    }

    /// forward bytes consumed during routing. dropping the future abandons
    /// the session and keeps the slot charged through any pending poll.
    pub async fn write_prefix(mut self, bytes: &[u8]) -> io::Result<Self> {
        self.permit.check_owner()?;
        self.permit = self.upstream.prefix(bytes, Some(self.permit)).await?.unwrap();
        Ok(self)
    }

    /// start forwarding both halves on the owning worker.
    pub fn relay(self) -> io::Result<Relay> {
        self.permit.relay(self.client, self.upstream)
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
