//! the ready queue is the only part shared with remote wakers.
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::Wake;
use std::time::{Duration, Instant};

use super::super::Control;

fn own(fd: i32) -> io::Result<OwnedFd> {
    // successful eventfd and timerfd calls each transfer a fresh descriptor.
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[derive(Default)]
struct Queue {
    tasks: VecDeque<(Arc<Signal>, Instant)>,
    sleeping: bool,
}

pub struct Ready {
    queue: Mutex<Queue>,
    event: OwnedFd,
}

pub struct Signal {
    pub id: u64,
    ready: Weak<Ready>,
    queued: AtomicBool,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref()
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // coalesce duplicate wakes. stale wakers cannot retain the runtime.
        if self.queued.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(ready) = self.ready.upgrade() {
            let mut queue = ready.queue.lock().unwrap();
            queue.tasks.push_back((self.clone(), Instant::now()));
            if std::mem::take(&mut queue.sleeping) {
                ready.interrupt();
            }
        }
    }
}

impl Ready {
    pub fn new() -> io::Result<Arc<Self>> {
        let event =
            own(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        Ok(Arc::new(Self { queue: Mutex::default(), event }))
    }

    pub fn signal(self: &Arc<Self>, id: u64) -> Arc<Signal> {
        Arc::new(Signal {
            id,
            ready: Arc::downgrade(self),
            queued: false.into(),
        })
    }

    pub fn prioritize(&self, wake: impl FnOnce()) {
        // the issuer is the sole consumer. only appends are possible while
        // these wakers run, including remote notifications racing a timer.
        let pending = self.queue.lock().unwrap().tasks.len();
        wake();
        if pending > 0 {
            let mut queue = self.queue.lock().unwrap();
            let added = queue.tasks.len() - pending;
            queue.tasks.rotate_right(added);
        }
    }

    pub fn pop(&self) -> Option<(Arc<Signal>, Instant, usize)> {
        let mut queue = self.queue.lock().unwrap();
        let (signal, queued) = queue.tasks.pop_front()?;
        // acquire even a coalesced wake before the future is polled.
        signal.queued.swap(false, Ordering::AcqRel);
        Some((signal, queued, queue.tasks.len()))
    }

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

    pub fn prepare(&self, active: bool, more: bool) -> bool {
        // serialize the empty check with remote notifications before parking.
        let mut queue = self.queue.lock().unwrap();
        queue.sleeping = !more && queue.tasks.is_empty();
        if !queue.sleeping && active {
            // a hot local task still owes the ring a nonblocking turn.
            self.interrupt();
        }
        queue.sleeping || active
    }

    pub fn resume(&self) {
        self.queue.lock().unwrap().sleeping = false;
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
        let fd = [ready.event.as_raw_fd(), timer.as_raw_fd()];
        Ok(Self {
            timer,
            next: None,
            control: Control { fd, ..Control::default() },
        })
    }

    pub fn arm(&mut self, deadline: Option<Instant>) -> io::Result<()> {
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
        self.control.budget = if urgent(deadline) { 24 } else { 128 };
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
