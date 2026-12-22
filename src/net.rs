//! completion-based TCP and datagram I/O on the current worker.
//!
//! - accept a connection with [TcpListener] or dial a peer with [TcpStream::connect].
//!   use [TcpStream::relay] to forward both directions after protocol setup.
//! - start with [UdpSocket] for individual datagrams. for batches, call
//!   [UdpSocket::into_multishot] and drop each [Datagram] to recycle its buffer.
//! - wrap a preconfigured socket in [PollSocket] to drive a poll-based protocol.
//!
//! a pending operation never lends a caller's slice to the kernel.
mod poll;
mod udp;
pub use self::poll::PollSocket;
pub use self::udp::{Datagram, MultishotUdp, Transmit, UdpReceiver, UdpSocket};

use bytes::{Buf, Bytes, BytesMut};
use std::io;
use std::net::{self, Shutdown, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::runtime::{
    operation::{submit, wait},
    request::{Message, Request},
};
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
        listener.set_nonblocking(false)?;
        Ok(Self(Rc::new(listener)))
    }

    /// return the bound address, including the port chosen by the kernel.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// wait for one connection and return the stream and its peer address.
    /// cancellation closes a connection if the kernel already accepted it.
    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (Request::Accept(Some(fd)), _, _) =
            submit(self.0.clone(), Request::Accept(None), None).await?
        else {
            unreachable!()
        };
        let stream = TcpStream(Rc::new(fd.into()));
        let peer = stream.peer_addr()?;
        Ok((stream, peer))
    }
}

/// an established stream. submitted operations own their buffers until the
/// kernel completes them. dropping a future requests cancellation, which can
/// race a successful transfer. keep one operation per direction in flight.
#[derive(Debug)]
pub struct TcpStream(Rc<net::TcpStream>);

impl AsRawFd for TcpStream {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

impl TcpStream {
    /// connect to a resolved peer without blocking the worker.
    pub async fn connect(address: SocketAddr) -> io::Result<Self> {
        Self::opening(address, None).await.map(|(stream, _)| stream)
    }

    async fn opening(
        address: SocketAddr,
        permit: Option<RelayPermit>,
    ) -> io::Result<(Self, Option<RelayPermit>)> {
        let remote = SockAddr::from(address);
        let socket = Socket::new(remote.domain(), Type::STREAM, Some(Protocol::TCP))?;
        let stream = Self(Rc::new(socket.into()));
        let (_, _, permit) =
            submit(stream.0.clone(), Request::Connect(Box::new(remote)), permit).await?;
        Ok((stream, permit))
    }

    /// adopt an established stream. io_uring handles waiting for socket progress.
    pub fn from_std(stream: net::TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(false)?;
        Ok(Self(Rc::new(stream)))
    }

    /// return a nonblocking stream for handoff. a retiring request may still
    /// own a reference to the original descriptor.
    pub fn into_std(self) -> io::Result<net::TcpStream> {
        let stream = Rc::try_unwrap(self.0).or_else(|stream| stream.try_clone())?;
        stream.set_nonblocking(true)?;
        Ok(stream)
    }

    /// return the local address of this connection.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }

    /// return the remote address of this connection.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }

    /// set `TCP_NODELAY`. enabling it disables Nagle's algorithm.
    pub fn set_nodelay(&self, enabled: bool) -> io::Result<()> {
        self.0.set_nodelay(enabled)
    }

    /// shut down one or both directions. [`Shutdown::Write`] keeps reads open.
    pub fn shutdown(
        &self,
        how: Shutdown,
    ) -> impl Future<Output = io::Result<()>> + use<> {
        let socket = self.0.clone();
        async move {
            let how = match how {
                Shutdown::Read => libc::SHUT_RD,
                Shutdown::Write => libc::SHUT_WR,
                Shutdown::Both => libc::SHUT_RDWR,
            };
            submit(socket, Request::Shutdown(how as u32), None).await.map(drop)
        }
    }

    /// append one receive to the spare capacity of an owned buffer and return
    /// it with the number of new bytes. reserve space before calling. zero
    /// with a nonempty receive window indicates EOF.
    pub fn recv(
        &self,
        buf: BytesMut,
    ) -> impl Future<Output = io::Result<(BytesMut, usize)>> + use<> {
        Self::receive(self.0.clone(), buf, false)
    }

    async fn receive(
        socket: Rc<net::TcpStream>,
        buf: BytesMut,
        peek: bool,
    ) -> io::Result<(BytesMut, usize)> {
        if buf.len() == buf.capacity() {
            return Ok((buf, 0));
        }
        let (Request::Recv(mut buf, _), n, _) =
            submit(socket, Request::Recv(buf, peek), None).await?
        else {
            unreachable!()
        };
        // the terminal recv CQE initializes exactly n bytes of the spare tail.
        unsafe { buf.set_len(buf.len() + n) };
        Ok((buf, n))
    }

    /// peek without consuming bytes. the kernel waits for SO_RCVLOWAT before
    /// attempting the receive, even if an old prefix is still queued.
    pub async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.copy_into(buf, true).await
    }

    /// receive into owned storage, then copy the completed prefix into buf.
    /// use [Self::recv] to pass a codec buffer directly to the kernel.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.copy_into(buf, false).await
    }

    async fn copy_into(&self, buf: &mut [u8], peek: bool) -> io::Result<usize> {
        let storage = BytesMut::with_capacity(buf.len());
        let (bytes, n) = Self::receive(self.0.clone(), storage, peek).await?;
        buf[..n].copy_from_slice(&bytes);
        Ok(n)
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

    /// send an owned buffer and return it with the completed prefix length.
    pub fn send(
        &self,
        buf: Bytes,
    ) -> impl Future<Output = io::Result<(Bytes, usize)>> + use<> {
        let socket = self.0.clone();
        async move {
            if buf.is_empty() {
                return Ok((buf, 0));
            }
            let (Request::Send(buf), n, _) =
                submit(socket, Request::Send(buf), None).await?
            else {
                unreachable!()
            };
            Ok((buf, n))
        }
    }

    /// copy a slice into a single owned send. a short completion is possible.
    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.send(Bytes::copy_from_slice(buf)).await.map(|(_, n)| n)
    }

    /// write all of `buf`. cancellation cannot undo an already written prefix.
    pub async fn write_all(&self, buf: &[u8]) -> io::Result<()> {
        self.prefix(buf, None).await.map(drop)
    }

    async fn prefix(
        &self,
        buf: &[u8],
        mut permit: Option<RelayPermit>,
    ) -> io::Result<Option<RelayPermit>> {
        let mut bytes = Bytes::copy_from_slice(buf);
        while !bytes.is_empty() {
            let (Request::Send(mut rest), n, held) =
                submit(self.0.clone(), Request::Send(bytes), permit).await?
            else {
                unreachable!()
            };
            // a zero send would spin indefinitely without advancing the prefix.
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest.advance(n);
            bytes = rest;
            permit = held;
        }
        Ok(permit)
    }

    /// send a full batch without copying its contents. return the cleared vector
    /// for reuse. short completions advance through the original slices in order.
    pub fn send_vectored(
        &self,
        mut parts: Vec<Bytes>,
    ) -> impl Future<Output = io::Result<Vec<Bytes>>> + use<> {
        let socket = self.0.clone();
        async move {
            parts.retain(|part| !part.is_empty());
            let mut msg = Message::new(parts);
            let mut first = 0;
            while first < msg.parts.len() {
                msg.prepare(first);
                let (Request::Gather(done), mut n, _) =
                    submit(socket.clone(), Request::Gather(msg), None).await?
                else {
                    unreachable!()
                };
                msg = done;
                // a nonempty batch must make progress or fail.
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                for part in &mut msg.parts[first..] {
                    if n < part.len() {
                        part.advance(n);
                        break;
                    }
                    n -= part.len();
                    first += 1;
                }
            }
            msg.parts.clear();
            Ok(msg.parts)
        }
    }

    /// relay both streams, waiting for capacity in FIFO order. use
    /// [RelayPermit::relay] if you reserved a slot before connecting.
    pub async fn relay(self, upstream: Self) -> io::Result<RelayStats> {
        relay(self.into_std()?, upstream.into_std()?).await
    }
}

/// a reserved client before or after establishing an upstream connection.
/// setup consumes the session so cancellation cannot reuse a partially written
/// prefix or return a reservation while its request is still in flight.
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
    /// the session and keeps the slot charged through any pending send.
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
