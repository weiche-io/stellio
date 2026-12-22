//! the issuer owns the ready FIFO. only foreign wakers use the inbox.
use std::cell::{RefCell, RefMut};
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{
    AtomicBool, AtomicU8,
    Ordering::{AcqRel, Acquire},
};
use std::sync::{Arc, Weak, mpsc};
use std::task::{Context, Wake, Waker};
use std::time::{Duration, Instant};

use super::{super::Control, CURRENT};

fn own(fd: i32) -> io::Result<OwnedFd> {
    // successful eventfd and timerfd calls each transfer a fresh descriptor.
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[derive(Clone, Copy)]
pub struct Key {
    pub slot: Option<usize>,
    pub id: u64,
}

type Entry = (Key, Instant);

pub struct Ready {
    local: RefCell<VecDeque<Entry>>,
    inbox: mpsc::Receiver<Entry>,
    remote: Arc<Remote>,
}

const RUNNING: u8 = 0;
const NOTIFIED: u8 = 1;
const SLEEPING: u8 = 2;

struct Remote {
    sender: mpsc::Sender<Entry>,
    state: AtomicU8,
    event: OwnedFd,
}

/// keep both handles on the issuer so a poll never clones an Arc.
pub struct Registration {
    signal: Arc<Signal>,
    pub waker: Waker,
}

impl Registration {
    pub fn context(&self, id: u64) -> Option<Context<'_>> {
        // slots and the borrowed root are reused. an old wake must never
        // clear the queued bit of a later occupant.
        if self.signal.key.id != id {
            return None;
        }
        // acquire even a coalesced wake before polling the future.
        self.signal.queued.swap(false, AcqRel);
        Some(Context::from_waker(&self.waker))
    }
}

struct Signal {
    key: Key,
    remote: Weak<Remote>,
    queued: AtomicBool,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref()
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // coalesce both paths, including wakes racing the next poll.
        if self.queued.swap(true, AcqRel) {
            return;
        }
        let queued = Instant::now();
        // another runtime may be driving this thread between block_on calls.
        // the weak reference keeps the address unique even after shutdown.
        let local = CURRENT.try_with(|current| {
            let Some(owner) = current.borrow().upgrade() else { return false };
            if self.remote.as_ptr() != Arc::as_ptr(&owner.ready.remote) {
                return false;
            }
            owner.ready.queue().push_back((self.key, queued));
            true
        });
        if matches!(local, Ok(true)) {
            return;
        }
        // publish after sending. only the first wake of a parked issuer
        // needs to interrupt the ring.
        if let Some(remote) = self.remote.upgrade()
            && remote.sender.send((self.key, queued)).is_ok()
            && remote.state.swap(NOTIFIED, AcqRel) == SLEEPING
        {
            remote.interrupt();
        }
    }
}

impl Ready {
    pub fn new() -> io::Result<Self> {
        let event =
            own(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        let (sender, inbox) = mpsc::channel();
        Ok(Self {
            local: RefCell::default(),
            inbox,
            remote: Arc::new(Remote { sender, state: RUNNING.into(), event }),
        })
    }

    pub fn schedule(&self, id: u64, slot: Option<usize>) -> Registration {
        let key = Key { id, slot };
        let signal = Arc::new(Signal {
            key,
            remote: Arc::downgrade(&self.remote),
            queued: true.into(),
        });
        self.queue().push_back((key, Instant::now()));
        Registration { waker: Waker::from(signal.clone()), signal }
    }

    fn queue(&self) -> RefMut<'_, VecDeque<Entry>> {
        // import earlier remote wakes before appending local work. a busy
        // self-waker must never postpone the inbox until the worker parks.
        let mut queue = self.local.borrow_mut();
        if self.remote.state.load(Acquire) == NOTIFIED {
            // clear before draining so a racing sender can notify us again.
            self.remote.state.swap(RUNNING, AcqRel);
            queue.extend(self.inbox.try_iter());
        }
        queue
    }

    pub fn prioritize(&self, wake: impl FnOnce()) {
        // only appends are possible while the timer wakers run.
        let pending = self.queue().len();
        wake();
        if pending > 0 {
            let mut queue = self.queue();
            let added = queue.len() - pending;
            queue.rotate_right(added);
        }
    }

    pub fn pop(&self) -> Option<(Key, Instant, usize)> {
        let mut queue = self.queue();
        let (key, queued) = queue.pop_front()?;
        Some((key, queued, queue.len()))
    }

    pub fn prepare(&self, active: bool, more: bool) -> Option<Turn<'_>> {
        // either a sender has already published NOTIFIED and we cannot
        // park, or its swap observes SLEEPING and writes eventfd.
        if !more
            && self.local.borrow().is_empty()
            && self
                .remote
                .state
                .compare_exchange(RUNNING, SLEEPING, AcqRel, Acquire)
                .is_ok()
        {
            return Some(Turn(Some(&self.remote)));
        }
        // local work needs no interrupt. service active I/O without parking.
        active.then_some(Turn(None))
    }
}

pub struct Turn<'a>(Option<&'a Remote>);

impl Turn<'_> {
    pub fn nonblocking(&self) -> bool {
        self.0.is_none()
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        // disarm even on timer or ring errors. never erase a notification
        // that arrived while returning from the kernel.
        if let Some(remote) = self.0 {
            let _ = remote.state.compare_exchange(SLEEPING, RUNNING, AcqRel, Acquire);
        }
    }
}

impl Remote {
    fn interrupt(&self) {
        let one = 1u64;
        loop {
            // eventfd consumes one native 64-bit word. a full counter is readable.
            if unsafe { libc::write(self.event.as_raw_fd(), (&raw const one).cast(), 8) }
                >= 0
            {
                return;
            }
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => return,
                _ => unreachable!("live eventfd rejected a wake"),
            }
        }
    }
}

pub struct Clock {
    timer: OwnedFd,
    next: Option<Instant>,
    pub control: Control,
}

impl Clock {
    pub fn new(ready: &Ready) -> io::Result<Self> {
        let timer = own(unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_CLOEXEC | libc::TFD_NONBLOCK,
            )
        })?;
        let fd = [ready.remote.event.as_raw_fd(), timer.as_raw_fd()];
        Ok(Self {
            timer,
            next: None,
            control: Control { fd, ..Control::default() },
        })
    }

    pub fn arm(
        &mut self,
        deadline: Option<Instant>,
        nonblocking: bool,
    ) -> io::Result<()> {
        // reset the mode on every enter, even when the deadline is unchanged.
        self.control.mode = u32::from(nonblocking);
        // an unchanged earliest deadline needs no new syscall.
        if deadline != self.next {
            let delay = deadline.map_or(Duration::ZERO, |t| {
                // a zero timerfd delay would disarm an already due timer.
                t.saturating_duration_since(Instant::now())
                    .max(Duration::from_nanos(1))
            });
            let mut spec: libc::itimerspec = unsafe { std::mem::zeroed() };
            spec.it_value.tv_sec = delay.as_secs() as _;
            spec.it_value.tv_nsec = delay.subsec_nanos() as _;
            // a failed timer update would leave the ring waiting indefinitely.
            if unsafe {
                libc::timerfd_settime(
                    self.timer.as_raw_fd(),
                    0,
                    &spec,
                    std::ptr::null_mut(),
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            self.next = deadline;
        }
        // near deadlines must not wait behind a full batch of multishot
        // receives. this bounds step count, never the duration of one step.
        let urgent = urgent(deadline);
        self.control.budget = if urgent { 24 } else { 128 };
        // near a deadline, hand a burst back before filling the entire batch.
        let capacity = self.control.events.len() as u32;
        self.control.limit = if urgent { capacity / 2 } else { capacity };
        Ok(())
    }

    pub fn consume(&mut self) -> io::Result<()> {
        for (i, &fd) in self.control.fd.iter().enumerate() {
            // only drain polls consumed on this turn. a timer can be
            // reprogrammed while an old poll CQE is still queued.
            if self.control.armed & (1 << i) != 0 {
                continue;
            }
            if i == 1 {
                self.next = None;
            }
            let mut value = 0u64;
            loop {
                if unsafe { libc::read(fd, (&raw mut value).cast(), 8) } >= 0 {
                    break;
                }
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => break,
                    _ => return Err(error),
                }
            }
        }
        Ok(())
    }
}

pub fn urgent(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|t| {
        t.saturating_duration_since(Instant::now()) <= Duration::from_millis(2)
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::net::UdpSocket;
    use super::super::{Runtime, RuntimeState, current};
    use super::*;
    use std::future::poll_fn;
    use std::io::Read;
    use std::task::Poll;

    #[test]
    fn timer_failure_stops_both_normal_turns_and_udp_drain() -> io::Result<()> {
        for draining in [false, true] {
            let mut runtime = Runtime::for_worker(1, 3, 4)?;
            let handle = runtime.handle();
            let mut receiver = runtime.block_on(async {
                let mut listener =
                    UdpSocket::bind("[::]:0".parse().unwrap())?.into_multishot(4, 512)?;
                // leave a live kernel receive on the ring before breaking the timer.
                let addr = (std::net::Ipv6Addr::LOCALHOST, listener.local_addr()?.port());
                std::net::UdpSocket::bind("[::]:0")?.send_to(b"ready", addr)?;
                listener.recv().await?;
                Ok::<_, io::Error>(listener)
            })??;
            // an eventfd is owned and valid but cannot be armed as a timerfd.
            let worker = runtime.worker.as_mut().unwrap();
            worker.clock.timer = worker.local.ready.remote.event.try_clone()?;
            let result = if draining {
                runtime.shutdown()
            } else {
                runtime.block_on(super::super::time::sleep(Duration::from_secs(1)))
            };
            // either path must force retirement and leave the receiver inert.
            assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EINVAL));
            assert_eq!(handle.state(), RuntimeState::Failed);
            assert!(handle.try_reserve().is_none());
            let error =
                futures::executor::block_on(receiver.recv()).map(drop).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
        Ok(())
    }

    #[test]
    fn local_and_remote_wakes_coalesce_in_either_order() -> io::Result<()> {
        let mut polls = 0;
        Runtime::with_capacity(1)?.block_on(poll_fn(|cx| {
            let owner = current();
            let ready = &owner.ready;
            let waker = cx.waker();
            let remote = || {
                std::thread::scope(|scope| {
                    scope.spawn(|| waker.wake_by_ref());
                })
            };
            polls += 1;
            match polls {
                1 => {
                    waker.wake_by_ref();
                    remote();
                    // the local wake bypasses the inbox and suppresses a duplicate.
                    assert_eq!(ready.local.borrow().len(), 1);
                    assert_eq!(ready.remote.state.load(Acquire), RUNNING);
                }
                2 => {
                    remote();
                    waker.wake_by_ref();
                    // the remote wake already owns the next poll.
                    assert!(ready.local.borrow().is_empty());
                    assert_eq!(ready.remote.state.load(Acquire), NOTIFIED);
                }
                _ => {
                    // no duplicate may survive dequeue and consume another turn.
                    assert!(ready.queue().is_empty());
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        }))
    }

    #[test]
    fn deadline_limits_are_reset_on_the_next_turn() -> io::Result<()> {
        let ready = Ready::new()?;
        let mut clock = Clock::new(&ready)?;
        // an urgent deadline shortens both budgets, without permanently
        // reducing delivery capacity after the timer is disarmed.
        clock.arm(Some(Instant::now()), true)?;
        assert_eq!((clock.control.budget, clock.control.limit), (24, 8));
        clock.arm(None, true)?;
        assert_eq!((clock.control.budget, clock.control.limit), (128, 16));
        Ok(())
    }

    #[test]
    fn local_turns_leave_eventfd_for_remote_wakers() -> io::Result<()> {
        let ready = Ready::new()?;
        let mut clock = Clock::new(&ready)?;
        let mut event = std::fs::File::from(ready.remote.event.try_clone()?);
        for backlog in [true, false] {
            // either more commands or a runnable task rules out sleep.
            if !backlog {
                ready.schedule(1, None);
            }
            let turn = ready.prepare(true, backlog).unwrap();
            clock.arm(None, turn.nonblocking())?;
            assert_eq!(clock.control.mode, 1);
            assert_eq!(ready.remote.state.load(Acquire), RUNNING);
            // an artificial interrupt would leave the counter readable.
            let read = event.read(&mut [0; 8]);
            assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
        ready.pop().unwrap();
        // an unchanged deadline must not carry polling into the idle turn.
        let turn = ready.prepare(true, false).unwrap();
        clock.arm(None, turn.nonblocking())?;
        assert_eq!(clock.control.mode, 0);
        assert_eq!(ready.remote.state.load(Acquire), SLEEPING);
        Ok(())
    }

    #[test]
    fn remote_wakes_on_both_sides_of_parking() -> io::Result<()> {
        let ready = Ready::new()?;
        let mut event = std::fs::File::from(ready.remote.event.try_clone()?);
        let a = ready.schedule(1, None);
        let b = ready.schedule(2, Some(0));
        a.context(ready.pop().unwrap().0.id).unwrap();
        b.context(ready.pop().unwrap().0.id).unwrap();

        // a message already published must veto the park, even with no I/O.
        let first = a.waker.clone();
        std::thread::spawn(move || first.wake()).join().unwrap();
        assert!(ready.prepare(false, false).is_none());
        a.context(ready.pop().unwrap().0.id).unwrap();

        let turn = ready.prepare(false, false).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                a.waker.wake_by_ref();
                b.waker.wake_by_ref();
                a.waker.wake_by_ref();
            });
        });
        drop(turn);
        // the whole batch needs one interrupt, and returning from the ring
        // must preserve both distinct notifications in arrival order.
        let mut count = [0; 8];
        event.read_exact(&mut count)?;
        assert_eq!(u64::from_ne_bytes(count), 1);
        assert_eq!(ready.pop().unwrap().0.id, 1);
        assert_eq!(ready.pop().unwrap().0.id, 2);
        assert!(ready.pop().is_none());
        Ok(())
    }
}
