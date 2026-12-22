//! concrete operations let duplex codecs keep both directions in flight
//! without boxing a future for each TCP completion.
use super::super::runtime::{
    operation::{Submission, submit},
    request::Request,
    socket::Stream,
};
use super::{BufResult, SendQueue};
use bytes::{Bytes, BytesMut};
use std::{
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
};

/// one receive, including the original prefix and the appended byte count.
pub struct Recv(pub(super) Submission);

impl Future for Recv {
    type Output = BufResult<usize, BytesMut>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let BufResult(result, mut buf) = ready!(self.0.poll_transfer(cx, |request| {
            let Request::Recv(buf, ..) = request else { unreachable!() };
            buf
        }));
        if let Ok(n) = result {
            // only a successful recv CQE initializes the spare tail.
            unsafe { buf.set_len(buf.len() + n) };
        }
        Poll::Ready(BufResult(result, buf))
    }
}

/// one send, returning the original bytes and the completed prefix length.
pub struct SendBytes(pub(super) Submission);

impl Future for SendBytes {
    type Output = BufResult<usize, Bytes>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.0.poll_transfer(cx, |request| {
            let Request::Send(buf) = request else { unreachable!() };
            buf
        })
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
    type Output = BufResult<usize, SendQueue>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let BufResult(result, mut queue) =
                ready!(self.pending.poll_transfer(cx, |request| {
                    let Request::Gather(queue) = request else { unreachable!() };
                    queue
                }));
            let progress = result.and_then(|n| {
                self.sent += n;
                queue.advance(n)
            });
            if progress.is_err() || queue.is_empty() {
                self.socket = None;
                return Poll::Ready(BufResult(progress.map(|()| self.sent), queue));
            }
            self.pending = submit(
                self.socket.as_ref().unwrap().clone(),
                Request::Gather(queue),
                None,
            );
        }
    }
}
