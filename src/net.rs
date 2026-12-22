//! completion-based TCP and datagram I/O on the current worker.
//!
//! - accept a connection with [TcpListener] or dial a peer with [TcpStream::connect].
//!   use [TcpStream::relay] to forward both directions after protocol setup.
//! - start with [UdpSocket] for individual datagrams. for batches, call
//!   [UdpSocket::into_multishot] and drop each [Datagram] to recycle its buffer.
//! - wrap a preconfigured socket in [PollSocket] to drive a poll-based protocol.
//!
//! TCP transfers return the owned buffer on success and on I/O errors.
//! dropping an operation requests cancellation and forfeits its buffer.
//! polling an in-flight operation on a foreign worker or failing to confirm
//! kernel retirement returns an error with empty storage. the original buffer
//! must stay with its issuer while the kernel may still reference it.
mod poll;
mod queue;
pub use compio_buf::BufResult;
pub use queue::SendQueue;
mod transfer;
mod udp;
pub use self::poll::PollSocket;
pub use self::transfer::{Recv, SendBatch, SendBytes};
pub use self::udp::{Datagram, MultishotUdp, Transmit, UdpReceiver, UdpSocket};

use bytes::{Buf, Bytes, BytesMut};
use std::cell::Cell;
use std::io;
use std::net::{self, Shutdown, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::runtime::{
    operation::{shared, submit},
    request::Request,
    socket::Stream,
};
use super::{Relay, RelayPermit, RelayStats, relay};

// keep at most one completed allocation of each kind per issuer thread.
// a cancelled operation retains its own storage until retirement.
const SCRATCH: usize = 64 * 1024;
thread_local! {
    static BUFFER: Cell<BytesMut> = Cell::new(BytesMut::new());
    static ADDRESS: Cell<Option<Box<SockAddr>>> = const { Cell::new(None) };
}

fn scratch(n: usize) -> BytesMut {
    let mut buf = BUFFER.take();
    buf.clear();
    buf.reserve(n);
    buf
}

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
            shared(self.0.clone(), Request::Accept(None), None).await?
        else {
            unreachable!()
        };
        let stream = TcpStream(Stream::new(fd.into()));
        let peer = stream.peer_addr()?;
        Ok((stream, peer))
    }
}

/// an established stream. submitted operations own their buffers until the
/// kernel completes them. dropping a future requests cancellation, which can
/// race a successful transfer. keep one operation per direction in flight.
#[derive(Debug)]
pub struct TcpStream(Rc<Stream>);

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
        permit: Option<RelayPermit>,
    ) -> io::Result<(Self, Option<RelayPermit>)> {
        let remote = SockAddr::from(address);
        let socket = Socket::new(remote.domain(), Type::STREAM, Some(Protocol::TCP))?;
        let stream = Self(Stream::new(socket.into()));
        let addr = if let Some(mut addr) = ADDRESS.take() {
            *addr = remote;
            addr
        } else {
            Box::new(remote)
        };
        let (Request::Connect(addr), _, permit) =
            submit(stream.0.clone(), Request::Connect(addr), permit).await?
        else {
            unreachable!()
        };
        ADDRESS.set(Some(addr));
        Ok((stream, permit))
    }

    /// adopt an established stream. io_uring handles waiting for socket progress.
    pub fn from_std(stream: net::TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(false)?;
        Ok(Self(Stream::new(stream)))
    }

    /// give the receive and send directions to independent owners. both use
    /// the same descriptor and worker. dropping a half does not send a FIN.
    pub fn into_split(self) -> (Reader, Writer) {
        (Reader(Self(self.0.clone())), Writer(self))
    }

    /// wait for discarded operations to retire before handing off the stream.
    /// a live operation still owned by a caller returns ResourceBusy.
    pub async fn settle(&self) -> io::Result<()> {
        self.0.settle().await
    }

    /// transfer exclusive ownership as a nonblocking socket. returns ResourceBusy
    /// while any operation, including an unpolled future, holds the socket.
    pub fn into_std(self) -> io::Result<net::TcpStream> {
        let stream = Rc::try_unwrap(self.0)
            .map_err(|_| io::ErrorKind::ResourceBusy)?
            .socket;
        stream.set_nonblocking(true)?;
        Ok(stream)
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
    pub fn recv(&self, buf: BytesMut) -> Recv {
        self.recv_limit(buf, usize::MAX)
    }

    /// append at most `limit` bytes, even if the allocator provided extra space.
    pub fn recv_limit(&self, buf: BytesMut, limit: usize) -> Recv {
        Recv(submit(self.0.clone(), Request::Recv(buf, false, limit), None))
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
        let limit = if peek { buf.len() } else { buf.len().min(SCRATCH) };
        let storage = scratch(limit);
        let BufResult(result, bytes) =
            Recv(submit(self.0.clone(), Request::Recv(storage, peek, limit), None)).await;
        if let Ok(n) = result {
            buf[..n].copy_from_slice(&bytes);
        }
        if bytes.capacity() <= SCRATCH {
            BUFFER.set(bytes);
        }
        result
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
    pub fn send(&self, buf: Bytes) -> SendBytes {
        SendBytes(submit(self.0.clone(), Request::Send(buf), None))
    }

    /// copy a slice into a single owned send. a short completion is possible.
    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(SCRATCH);
        let mut storage = scratch(len);
        storage.extend_from_slice(&buf[..len]);
        let BufResult(result, storage) = self.send(storage.freeze()).await;
        if let Ok(storage) = storage.try_into_mut() {
            BUFFER.set(storage);
        }
        result
    }

    /// write all of `buf`. cancellation cannot undo an already written prefix.
    pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    async fn prefix(
        &self,
        mut bytes: Bytes,
        mut permit: Option<RelayPermit>,
    ) -> io::Result<Option<RelayPermit>> {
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

    /// send a full batch without copying its contents. reuse the returned
    /// [SendQueue] for the next batch, including its scatter metadata.
    /// success reports total bytes sent. an I/O error returns the unsent suffix.
    pub fn send_vectored(&self, parts: impl Into<SendQueue>) -> SendBatch {
        let mut queue = parts.into();
        queue.prepare();
        SendBatch::new(self.0.clone(), queue)
    }

    /// relay both streams, waiting for capacity in FIFO order. use
    /// [RelayPermit::relay] if you reserved a slot before connecting.
    pub async fn relay(self, upstream: Self) -> io::Result<RelayStats> {
        relay(self.into_std()?, upstream.into_std()?).await
    }
}

/// the receive direction of a split TCP connection.
#[derive(Debug)]
pub struct Reader(TcpStream);

impl Reader {
    /// append one completion to the spare capacity of the supplied buffer.
    pub fn recv(&self, buf: BytesMut) -> Recv {
        self.0.recv(buf)
    }

    /// bound this receive without changing the buffer allocation.
    pub fn recv_limit(&self, buf: BytesMut, limit: usize) -> Recv {
        self.0.recv_limit(buf, limit)
    }
}

/// the send direction of a split TCP connection.
#[derive(Debug)]
pub struct Writer(TcpStream);

impl Writer {
    /// return the original bytes and the completed prefix length.
    pub fn send(&self, buf: Bytes) -> SendBytes {
        self.0.send(buf)
    }

    /// send the whole queue, returning the unwritten suffix on error.
    pub fn send_vectored(&self, parts: impl Into<SendQueue>) -> SendBatch {
        self.0.send_vectored(parts)
    }

    /// send FIN without closing the receive direction.
    pub fn shutdown(&self) -> impl Future<Output = io::Result<()>> + use<> {
        self.0.shutdown(Shutdown::Write)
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
    pub async fn write_prefix(mut self, bytes: Bytes) -> io::Result<Self> {
        self.permit.check_owner()?;
        self.permit = self.upstream.prefix(bytes, Some(self.permit)).await?.unwrap();
        Ok(self)
    }

    /// start forwarding both halves on the owning worker.
    pub fn relay(self) -> io::Result<Relay> {
        self.permit.relay(self.client, self.upstream)
    }
}
