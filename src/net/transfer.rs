//! concrete operations let duplex codecs keep both directions in flight
//! without boxing a future for each TCP completion.
use super::super::runtime::{
    operation::{Submission, submit},
    request::{Message, Request},
};
use bytes::{Buf, Bytes, BytesMut};
use std::{
    io, net,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, ready},
};

/// one receive, including the original prefix and the appended byte count.
pub struct Recv(pub(super) Submission);

impl Future for Recv {
    type Output = io::Result<(BytesMut, usize)>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (Request::Recv(mut buf, _), n, _) = ready!(Pin::new(&mut self.0).poll(cx))?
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
    socket: Rc<net::TcpStream>,
    first: usize,
    pending: Submission,
}

impl SendBatch {
    pub(super) fn new(socket: Rc<net::TcpStream>, msg: Box<Message>) -> Self {
        let pending = submit(socket.clone(), Request::Gather(msg), None);
        Self { socket, first: 0, pending }
    }
}

impl Future for SendBatch {
    type Output = io::Result<Vec<Bytes>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            let (Request::Gather(mut msg), mut n, _) =
                ready!(Pin::new(&mut self.pending).poll(cx))?
            else {
                unreachable!()
            };
            // zero on nonempty output cannot advance the cursor.
            if n == 0 && !msg.parts.is_empty() {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            for part in &mut msg.parts[self.first..] {
                if n < part.len() {
                    part.advance(n);
                    break;
                }
                n -= part.len();
                self.first += 1;
            }
            if self.first == msg.parts.len() {
                msg.parts.clear();
                return Poll::Ready(Ok(msg.parts));
            }
            msg.prepare(self.first);
            self.pending = submit(self.socket.clone(), Request::Gather(msg), None);
        }
    }
}
