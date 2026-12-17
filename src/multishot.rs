//! a single BPF loop owns both directions of every active relay.
mod buffers;

use std::io;
use std::net::TcpStream;
use std::os::fd::AsRawFd;

use self::buffers::{Buffers, COUNT};
use super::{MAX_RELAYS, RelayStats, bpf::Ring};

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/multishot.bpf.o"));

/// buffer ownership and backpressure in one direction of a TCP relay.
#[derive(Debug)]
pub struct BufferStats {
    /// receive submissions, including direct reads and multishot rearms.
    pub shots: u64,
    /// positive receive CQEs across both tiers.
    pub received: u64,
    /// buffers returned after their final send CQE.
    pub recycled: u64,
    /// free credits at retirement. one for a direct lane, eight after promotion.
    pub available: u16,
    /// requests terminated by ENOBUFS.
    pub starved: u64,
    /// send completions that left part of the buffer to send again.
    pub short_sends: u64,
}

// these layouts mirror multishot.bpf.c. only the issuer touches the
// mapping outside enter. both data pointers refer to the owned allocation.
#[repr(C)]
#[derive(Default)]
struct Window {
    data: u64,
    group: u32,
    cursor: u32,
}

#[repr(C)]
#[derive(Default)]
struct Lane {
    window: Window,
    bytes: u64,
    received: u64,
    recycled: u64,
    shots: u64,
    starved: u64,
    short_sends: u64,
    lengths: [u32; COUNT],
    offset: u32,
    from: i32,
    to: i32,
    receiving: u32,
    writing: u32,
    eof: u32,
    done: u32,
}

#[repr(C)]
#[derive(Default)]
struct Transfer {
    lanes: [Lane; 2],
    completions: u64,
    error: i32,
    live: u32,
    cancelling: u32,
}

#[repr(C)]
struct State {
    slots: [Transfer; MAX_RELAYS],
    start: [u32; MAX_RELAYS],
    done: [u32; MAX_RELAYS],
    queued: u32,
    completed: u32,
    goal: u32,
    fatal: i32,
    control: super::Control,
    free: [Window; buffers::groups(MAX_RELAYS)],
    count: u32,
}

impl State {
    fn release(&mut self, buffers: &Buffers, id: usize) {
        self.free[self.count as usize] = Window {
            data: buffers.payload(id),
            // zero denotes a private direct receive in the BPF loop.
            group: id as u32 + 1,
            cursor: buffers.cursor(id).into(),
        };
        self.count += 1;
    }
}

pub struct Multishot {
    ring: Ring<State>,
    buffers: Option<Buffers>,
    capacity: usize,
}

impl Drop for Multishot {
    fn drop(&mut self) {
        // a dropped pool or failed enter may still have kernel users of
        // the payload. only a drained slot can skip synchronous cancellation.
        for slot in 0..self.capacity {
            if self.ring.state().slots[slot].live != 0
                && buffers::quiesce(self.ring.fd(), slot).is_err()
            {
                // on cancellation failure no address in the mapping is safe to reuse.
                std::mem::forget(self.buffers.take());
                break;
            }
        }
    }
}

impl Multishot {
    pub fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.ring.fd().as_fd()
    }

    pub fn new(capacity: usize) -> io::Result<Self> {
        let mut buffers = Buffers::new(capacity)?;
        // the state mirrors the scheduler map. the CQ has room for all buffers,
        // terminal receives, outstanding sends and a UDP burst on small workers.
        let mut ring = unsafe {
            Ring::<State>::load(
                OBJECT,
                (16 * capacity as u32).max(64),
                capacity as u32,
                buffers.groups as u32,
            )?
        };
        buffers.attach(ring.fd())?;
        for id in 0..buffers.groups {
            ring.state().release(&buffers, id);
        }
        Ok(Self { ring, buffers: Some(buffers), capacity })
    }

    pub fn schedule(&mut self, slot: usize, client: &TcpStream, upstream: &TcpStream) {
        let buffers = self.buffers.as_ref().unwrap();
        let state = self.ring.state();
        let transfer = &mut state.slots[slot];
        *transfer = Transfer::default();
        for (id, (from, to)) in
            [(client, upstream), (upstream, client)].into_iter().enumerate()
        {
            transfer.lanes[id] = Lane {
                from: from.as_raw_fd(),
                to: to.as_raw_fd(),
                window: Window {
                    data: buffers.direct(2 * slot + id),
                    ..Window::default()
                },
                ..Lane::default()
            };
        }
        state.start[state.queued as usize] = slot as u32;
        state.queued += 1;
    }

    pub fn progress(&mut self, id: usize) -> super::RelayProgress {
        let slot = &self.ring.state().slots[id];
        let [up, down] = &slot.lanes;
        // partially sent data is still in the first outstanding descriptor.
        let queued = (up.recycled..up.received)
            .map(|i| u64::from(up.lengths[i as usize % COUNT]))
            .sum::<u64>();
        super::RelayProgress {
            // after ENOBUFS, a partial drain may leave fewer than COUNT
            // descriptors in use while a pending send still prevents rearm.
            backpressured: slot.error == 0
                && [up, down].iter().any(|p| {
                    let outstanding = p.received - p.recycled;
                    outstanding >= COUNT as u64
                        || (p.receiving == 0 && p.eof == 0 && outstanding > 0)
                }),
            upload: up.bytes + queued - u64::from(up.offset),
            download: down.bytes,
            up_eof: up.eof != 0,
            down_eof: down.done != 0,
            completions: slot.completions,
            starved: up.starved + down.starved,
            short_sends: up.short_sends + down.short_sends,
            ..Default::default()
        }
    }

    pub fn turn(&mut self, control: &mut super::Control) -> io::Result<(u64, bool)> {
        self.ring.state().control = *control;
        self.ring.state().goal = 1;
        let enters = self.ring.enter()?;
        let fatal = self.ring.state().fatal;
        // protocol or submission failures invalidate the entire ring.
        if fatal < 0 {
            return Err(io::Error::from_raw_os_error(-fatal));
        }
        let state = self.ring.state();
        *control = state.control;
        Ok((enters, state.completed != 0))
    }

    pub fn pop(&mut self) -> io::Result<(usize, io::Result<RelayStats>)> {
        let state = self.ring.state();
        state.completed -= 1;
        let slot = state.done[state.completed as usize] as usize;
        let failed = state.slots[slot].error < 0;
        let buffers = self.buffers.as_mut().unwrap();
        let groups = state.slots[slot].lanes.each_ref().map(|p| p.window.group);
        for group in groups {
            if group != 0 {
                let id = group as usize - 1;
                // never hand a group to another lane with a missing credit.
                if buffers.finish(self.ring.fd(), id, failed)? != COUNT as u16 {
                    return Err(io::Error::other("incomplete multishot drain"));
                }
                self.ring.state().release(buffers, id);
            }
        }
        let transfer = &self.ring.state().slots[slot];
        // only this pair was cancelled. all of its selected buffers are free.
        if failed {
            return Ok((slot, Err(io::Error::from_raw_os_error(-transfer.error))));
        }
        let stats = |id: usize| -> io::Result<BufferStats> {
            let lane = &transfer.lanes[id];
            // never reuse a ring with a missing FIN or a lost buffer credit.
            if lane.done == 0 || lane.received != lane.recycled {
                return Err(io::Error::other("incomplete multishot drain"));
            }
            Ok(BufferStats {
                shots: lane.shots,
                received: lane.received,
                recycled: lane.recycled,
                available: if groups[id] == 0 { 1 } else { COUNT as u16 },
                starved: lane.starved,
                short_sends: lane.short_sends,
            })
        };
        let report = RelayStats {
            upload: transfer.lanes[0].bytes,
            download: transfer.lanes[1].bytes,
            enters: 0,
            completions: transfer.completions,
            read_waits: 0,
            write_waits: 0,
            multishot: Some([stats(0)?, stats(1)?]),
        };
        Ok((slot, Ok(report)))
    }
}
