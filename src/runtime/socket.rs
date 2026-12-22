//! keep a TCP direction leased until its original completion retires.
use super::{CURRENT, Local, current, request::Request};
use std::{
    cell::{Cell, OnceCell, RefCell},
    io, net,
    os::fd::{AsRawFd, RawFd},
    rc::{Rc, Weak},
    task::{Context, Poll, Waker},
};

const READ: u8 = 1;
const WRITE: u8 = 2;
const BOTH: u8 = READ | WRITE;

#[derive(Debug)]
pub struct Stream {
    pub socket: net::TcpStream,
    owner: OnceCell<Weak<Local>>,
    busy: Cell<u8>,
    retiring: Cell<u8>,
    waiters: RefCell<Vec<Waker>>,
}

impl Stream {
    pub fn new(socket: net::TcpStream) -> Rc<Self> {
        let owner = OnceCell::new();
        if let Some(local) = CURRENT.with_borrow(Weak::upgrade) {
            let _ = owner.set(Rc::downgrade(&local));
        }
        Rc::new(Self {
            socket,
            owner,
            busy: Cell::default(),
            retiring: Cell::default(),
            waiters: RefCell::default(),
        })
    }

    fn available(&self, mask: u8, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let owner = self.owner.get_or_init(|| Rc::downgrade(&current()));
        check_owner(owner)?;
        let blocked = self.busy.get() & mask;
        if blocked == 0 {
            return Poll::Ready(Ok(()));
        }
        // a live operation must be awaited or dropped by its owner. only
        // cancellation can finish independently while a successor sleeps.
        if blocked & !self.retiring.get() != 0 {
            return Poll::Ready(Err(io::ErrorKind::ResourceBusy.into()));
        }
        let mut waiters = self.waiters.borrow_mut();
        if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
            waiters.push(cx.waker().clone());
        }
        Poll::Pending
    }

    pub async fn settle(&self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.available(BOTH, cx)).await
    }
}

pub(super) fn check_owner(owner: &Weak<Local>) -> io::Result<()> {
    // a different issuer cannot drive the original ring or deliver its CQE.
    if CURRENT.with_borrow(|active| active.ptr_eq(owner)) {
        Ok(())
    } else if owner.strong_count() == 0 {
        Err(io::ErrorKind::BrokenPipe.into())
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

pub enum Source {
    Shared(Rc<dyn AsRawFd>),
    Tcp(Rc<Stream>, u8),
}

impl Source {
    pub fn acquire(
        &self,
        request: &Request,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Self>> {
        let Self::Tcp(stream, _) = self else {
            let Self::Shared(socket) = self else { unreachable!() };
            return Poll::Ready(Ok(Self::Shared(socket.clone())));
        };
        let mask = match request {
            Request::Recv(..) => READ,
            Request::Send(_) | Request::Gather(_) => WRITE,
            Request::Shutdown(how) if *how == libc::SHUT_WR as u32 => WRITE,
            Request::Shutdown(how) if *how == libc::SHUT_RD as u32 => READ,
            _ => BOTH,
        };
        std::task::ready!(stream.available(mask, cx))?;
        stream.busy.set(stream.busy.get() | mask);
        Poll::Ready(Ok(Self::Tcp(stream.clone(), mask)))
    }

    pub fn cancel(&self) {
        if let Self::Tcp(stream, mask) = self {
            stream.retiring.set(stream.retiring.get() | mask);
        }
    }
}

impl AsRawFd for Source {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Tcp(stream, _) => stream.socket.as_raw_fd(),
            Self::Shared(socket) => socket.as_raw_fd(),
        }
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        if let Self::Tcp(stream, mask) = self
            && *mask != 0
        {
            stream.busy.set(stream.busy.get() & !*mask);
            if stream.retiring.get() & *mask != 0 {
                stream.retiring.set(stream.retiring.get() & !*mask);
                for wake in stream.waiters.take() {
                    wake.wake();
                }
            }
        }
    }
}
