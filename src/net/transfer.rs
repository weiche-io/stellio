//! concrete operations let duplex codecs keep both directions in flight
//! without boxing a future for each TCP completion.
use super::super::runtime::{
    operation::{Submission, submit},
    request::Request,
    socket::Stream,
};
use super::SendQueue;
use bytes::{Bytes, BytesMut};
use std::{
    io,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
};

/// one receive, including the original prefix and the appended byte count.
pub struct Recv(pub(super) Submission);

impl Future for Recv {
    type Output = io::Result<(BytesMut, usize)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (Request::Recv(mut buf, ..), n, _) = ready!(Pin::new(&mut self.0).poll(cx))?
        else {
            unreachable!()
        };
        // the terminal recv CQE initializes exactly n bytes of the spare tail.
        unsafe { buf.set_len(buf.len() + n) };
        Poll::Ready(Ok((buf, n)))
    }
}

/// one send, returning the original bytes and the completed prefix length.
pub struct SendBytes(pub(super) Submission);

impl Future for SendBytes {
    type Output = io::Result<(Bytes, usize)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (Request::Send(buf), n, _) = ready!(Pin::new(&mut self.0).poll(cx))? else {
            unreachable!()
        };
        Poll::Ready(Ok((buf, n)))
    }
}

/// ordered gather writes. each short completion advances the slice cursor.
pub struct SendBatch {
    socket: Option<Rc<Stream>>,
    sent: usize,
    pending: Submission,
}

impl SendBatch {
    pub(super) fn new(socket: Rc<Stream>, queue: SendQueue) -> Self {
        let pending = submit(socket.clone(), Request::Gather(queue), None);
        Self { socket: Some(socket), sent: 0, pending }
    }

    /// bytes confirmed by terminal CQEs so far, including before a later error.
    pub fn sent(&self) -> usize {
        self.sent
    }
}

impl Future for SendBatch {
    type Output = io::Result<SendQueue>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let (Request::Gather(mut queue), n, _) =
                ready!(Pin::new(&mut self.pending).poll(cx))?
            else {
                unreachable!()
            };
            self.sent += n;
            queue.advance(n)?;
            if queue.is_empty() {
                self.socket = None;
                return Poll::Ready(Ok(queue));
            }
            self.pending = submit(
                self.socket.as_ref().unwrap().clone(),
                Request::Gather(queue),
                None,
            );
        }
    }
}
