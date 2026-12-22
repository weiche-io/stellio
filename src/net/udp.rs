//! local UDP with optional multishot reception on the worker ring.
mod receive;
mod send;
pub use receive::Datagram;
pub use send::Transmit;

use super::super::runtime::{datagram::Receiver, operation::wait};
use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::net::{self, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;
use std::task::{Context, Poll, ready};

use futures_channel::oneshot;
use socket2::{Domain, Protocol, Socket, Type};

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

/// an exclusive multishot receiver bound to the current worker. cancelling
/// a receive future leaves the stream and queued datagrams intact. dropping
/// the socket cancels the stream and discards its unread queue.
pub struct MultishotUdp {
    receiver: UdpReceiver,
    socket: UdpSocket,
}

/// a multishot stream for protocols with their own sender. obtain one
/// through [super::PollSocket::udp_receiver] on the current worker.
pub struct UdpReceiver {
    inner: Receiver,
    deferred: Option<io::Error>,
}

impl UdpSocket {
    /// register a private buffer ring on the current worker. `buffer_count` must
    /// be a power of two from 1 to 64, and `buffer_size` must be from 1 to 65536
    /// bytes. large frames need room for every coalesced segment when `UDP_GRO` is
    /// enabled. registration is per listener and independent of TCP relay capacity.
    /// call this inside [super::super::Runtime::block_on]. the ordinary
    /// single-packet API uses readiness and has no provided-buffer pool.
    ///
    /// ```no_run
    /// use std::num::NonZeroU16;
    /// use stellio::{Runtime, net::{Transmit, UdpSocket}};
    /// # fn receive_once() -> std::io::Result<()> {
    /// Runtime::new()?.block_on(async {
    ///     let socket = UdpSocket::bind("[::]:4433".parse().unwrap())?;
    ///     let mut listener = socket.into_multishot(32, 65536)?;
    ///     listener.set_recv_metadata(true)?;
    ///     listener.set_gro(true)?;
    ///     let mut frames = Vec::with_capacity(16);
    ///     listener.recv_batch(&mut frames).await?;
    ///     // skip truncated frames. send aggregated replies with the
    ///     // same segment boundaries, including a short final segment.
    ///     let replies: Vec<_> = frames.iter().filter(|f| !f.truncated).map(|f| {
    ///         Transmit {
    ///             peer: Some(f.peer),
    ///             payload: f.payload(),
    ///             segment_size: if f.segment_size < f.payload().len() {
    ///                 NonZeroU16::new(f.segment_size as u16)
    ///             } else { None },
    ///         }
    ///     }).collect();
    ///     let mut pending = replies.as_slice();
    ///     while !pending.is_empty() {
    ///         let sent = listener.send_batch(pending).await?;
    ///         pending = &pending[sent..];
    ///     }
    ///     frames.clear(); // return the buffers before the next batch
    ///     listener.close().await;
    ///     Ok::<_, std::io::Error>(())
    /// })?
    /// # }
    /// ```
    pub fn into_multishot(
        self,
        buffer_count: u16,
        buffer_size: usize,
    ) -> io::Result<MultishotUdp> {
        let receiver = UdpReceiver::new(self.0.clone(), buffer_count, buffer_size)?;
        Ok(MultishotUdp { receiver, socket: self })
    }
}

impl UdpReceiver {
    pub(super) fn new(
        socket: Rc<dyn AsRawFd>,
        buffer_count: u16,
        buffer_size: usize,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: Receiver::new(socket, buffer_count, buffer_size)?,
            deferred: None,
        })
    }

    /// poll one selected buffer. release at least one credit before waiting
    /// for more packets when all buffers are held by the application.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Datagram>> {
        if let Some(error) = self.deferred.take() {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Datagram::decode(ready!(self.inner.poll(cx))?))
    }

    /// wait for a packet or GRO frame. empty datagrams are valid.
    pub async fn recv(&mut self) -> io::Result<Datagram> {
        poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// append up to sixteen queued frames, waiting only for the first one.
    /// after a partial batch, the next receive reports any deferred error.
    pub async fn recv_batch(&mut self, output: &mut Vec<Datagram>) -> io::Result<usize> {
        poll_fn(|cx| {
            let start = output.len();
            for _ in 0..16 {
                match self.poll_recv(cx) {
                    Poll::Ready(Ok(packet)) => output.push(packet),
                    Poll::Ready(Err(e)) if output.len() == start => {
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Err(e)) => {
                        self.deferred = Some(e);
                        break;
                    }
                    Poll::Pending if output.len() == start => return Poll::Pending,
                    Poll::Pending => break,
                }
            }
            Poll::Ready(Ok(output.len() - start))
        })
        .await
    }
}

impl MultishotUdp {
    /// return the listener address, including an automatically allocated port.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// poll the listener for one packet or GRO frame.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Datagram>> {
        self.receiver.poll_recv(cx)
    }

    /// wait for one frame. drop it to return its buffer to the listener.
    pub async fn recv(&mut self) -> io::Result<Datagram> {
        self.receiver.recv().await
    }

    /// append a batch as described by [UdpReceiver::recv_batch].
    pub async fn recv_batch(&mut self, output: &mut Vec<Datagram>) -> io::Result<usize> {
        self.receiver.recv_batch(output).await
    }

    /// send a reply without competing with the stream for receives.
    pub async fn send_to(&self, buf: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.socket.send_to(buf, peer).await
    }

    /// drain the original recvmsg CQE before allowing port reuse.
    /// datagrams already returned to the application stay readable.
    pub async fn close(self) {
        drop(self.receiver);
        self.socket.close().await;
    }

    /// request `UDP_GRO` before receiving. with GRO enabled, split payloads
    /// at [Datagram::segment_size] and discard truncated frames. an unsupported
    /// kernel returns an error and the socket remains usable without GRO.
    pub fn set_gro(&self, enabled: bool) -> io::Result<()> {
        self.option(libc::SOL_UDP, libc::UDP_GRO, enabled)
    }

    /// request local destination and ECN information for a protocol adapter.
    /// a dual-stack listener also needs the IPv4 options for mapped senders.
    pub fn set_recv_metadata(&self, enabled: bool) -> io::Result<()> {
        if self.local_addr()?.is_ipv6() {
            self.option(libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, enabled)?;
            self.option(libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, enabled)?;
        }
        self.option(libc::IPPROTO_IP, libc::IP_PKTINFO, enabled)?;
        self.option(libc::IPPROTO_IP, libc::IP_RECVTOS, enabled)
    }

    fn option(&self, level: i32, name: i32, enabled: bool) -> io::Result<()> {
        let value = i32::from(enabled);
        // these linux socket options take one native int synchronously.
        let ret = unsafe {
            libc::setsockopt(
                self.socket.0.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<i32>() as _,
            )
        };
        if ret < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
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
