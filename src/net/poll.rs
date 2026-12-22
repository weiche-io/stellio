//! poll-based transports with their own socket setup and send policy.
use super::super::runtime::readiness::{Registration, wait};
use super::UdpReceiver;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, ready};

/// poll a nonblocking descriptor with one waiter per direction. clones
/// share the socket but register independent wakers on the same worker.
pub struct PollSocket<S> {
    pub(super) socket: Rc<S>,
    read: Option<Registration>,
    write: Option<Registration>,
}

impl<S: std::fmt::Debug> std::fmt::Debug for PollSocket<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.socket.fmt(f)
    }
}

impl<S> Clone for PollSocket<S> {
    fn clone(&self) -> Self {
        Self::from_rc(self.socket.clone())
    }
}

impl<S> PollSocket<S> {
    /// the caller must configure nonblocking mode before polling the socket.
    pub fn new(socket: S) -> Self {
        Self::from_rc(Rc::new(socket))
    }

    pub(super) fn from_rc(socket: Rc<S>) -> Self {
        Self { socket, read: None, write: None }
    }

    pub(super) fn into_inner(self) -> Rc<S> {
        // drop pending poll registrations before trying to unwrap the socket.
        self.socket
    }

    /// access socket options or attempt an immediate operation.
    pub fn get_ref(&self) -> &S {
        &self.socket
    }
}

impl<S: AsRawFd + 'static> PollSocket<S> {
    /// start a multishot receive stream on a preconfigured UDP socket. keep using
    /// this wrapper and its clones for writes, including independent writable
    /// polls. the receiver holds the original socket and any associated guard
    /// through the terminal CQE. use only one reader per socket.
    ///
    /// the buffer limits are the same as [super::UdpSocket::into_multishot].
    pub fn udp_receiver(
        &self,
        buffer_count: u16,
        buffer_size: usize,
    ) -> io::Result<UdpReceiver> {
        UdpReceiver::new(self.socket.clone(), buffer_count, buffer_size)
    }

    /// retry a nonblocking read after each readiness notification.
    pub fn poll_read<T>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnMut(&S) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        poll_io(cx, &self.socket, &mut self.read, libc::POLLIN, op)
    }

    /// retry a nonblocking write, leaving partial writes to the protocol.
    pub fn poll_write<T>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnMut(&S) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        poll_io(cx, &self.socket, &mut self.write, libc::POLLOUT, op)
    }

    /// wait after a separate send operation encountered backpressure.
    pub fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write
            .get_or_insert_with(|| wait(self.socket.clone(), libc::POLLOUT));
        poll_io(cx, &self.socket, &mut self.write, libc::POLLOUT, |_| Ok(()))
    }
}

fn poll_io<S: AsRawFd + 'static, T>(
    cx: &mut Context<'_>,
    socket: &Rc<S>,
    slot: &mut Option<Registration>,
    events: i16,
    mut op: impl FnMut(&S) -> io::Result<T>,
) -> Poll<io::Result<T>> {
    loop {
        if let Some(pending) = slot {
            let result = ready!(Pin::new(pending).poll(cx));
            *slot = None;
            result?;
        }
        match op(socket) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                *slot = Some(wait(socket.clone(), events));
            }
            result => return Poll::Ready(result),
        }
    }
}
