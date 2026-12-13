//! a single BPF loop owns both directions of every active relay.
mod buffers;

use std::io;
use std::net::TcpStream;
use std::os::fd::AsRawFd;

use self::buffers::{Buffers, COUNT};
use super::{MAX_RELAYS, Relay, bpf::Ring};

pub const HALF: u32 = COUNT as u32 / 2;

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/multishot.bpf.o"));

/// buffer ownership and backpressure in one direction of a TCP relay.
#[derive(Debug)]
pub struct BufferStats {
    /// number of multishot recv submissions, including rearms.
    pub shots: u64,
    /// positive receive CQEs with a selected buffer.
    pub received: u64,
    /// buffers returned after their final send CQE.
    pub recycled: u64,
    /// remaining descriptors measured against the kernel's buffer head.
    pub available: u16,
    /// requests terminated by ENOBUFS.
    pub starved: u64,
    pub short_sends: u64,
}

// these layouts mirror multishot.bpf.c. only the issuer touches the
// mapping outside enter. both data pointers refer to the owned allocation.
#[repr(C)]
#[derive(Default)]
struct Lane {
    data: u64,
    start: u64,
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
    rearm: u32,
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
    pub fn new(capacity: usize) -> io::Result<Self> {
        let mut buffers = Buffers::new(capacity)?;
        // the state mirrors the scheduler map. the CQ has room for all buffers,
        // terminal receives, outstanding sends and targeted cancellations.
        let ring = unsafe { Ring::load(OBJECT, 16 * capacity as u32, capacity as u32)? };
        buffers.attach(ring.fd())?;
        Ok(Self { ring, buffers: Some(buffers), capacity })
    }

    pub fn schedule(
        &mut self,
        slot: usize,
        client: &TcpStream,
        upstream: &TcpStream,
        rearm: u32,
    ) {
        let buffers = self.buffers.as_ref().unwrap();
        let state = self.ring.state();
        let transfer = &mut state.slots[slot];
        *transfer = Transfer { rearm, ..Transfer::default() };
        for (id, (from, to)) in
            [(client, upstream), (upstream, client)].into_iter().enumerate()
        {
            let group = 2 * slot + id;
            // group positions survive slot reuse, including after a reset.
            let cursor = buffers.cursor(group) as u64;
            transfer.lanes[id] = Lane {
                from: from.as_raw_fd(),
                to: to.as_raw_fd(),
                data: buffers.payload(group),
                received: cursor,
                start: cursor,
                recycled: cursor,
                ..Lane::default()
            };
        }
        state.start[state.queued as usize] = slot as u32;
        state.queued += 1;
    }

    pub fn turn(&mut self, control: &mut super::Control) -> io::Result<(u64, bool)> {
        self.ring.state().control = *control;
        let enters = self.wait(1)?;
        let state = self.ring.state();
        *control = state.control;
        Ok((enters, state.completed != 0))
    }

    pub fn wait(&mut self, count: usize) -> io::Result<u64> {
        self.ring.state().goal = count as u32;
        let enters = self.ring.enter()?;
        let fatal = self.ring.state().fatal;
        // protocol or submission failures invalidate the entire ring.
        if fatal < 0 {
            return Err(io::Error::from_raw_os_error(-fatal));
        }
        Ok(enters)
    }

    pub fn pop(&mut self) -> io::Result<(usize, io::Result<Relay>)> {
        let state = self.ring.state();
        state.completed -= 1;
        let slot = state.done[state.completed as usize] as usize;
        let failed = state.slots[slot].error < 0;
        let buffers = self.buffers.as_mut().unwrap();
        let available = [
            buffers.finish(self.ring.fd(), slot * 2, failed)?,
            buffers.finish(self.ring.fd(), slot * 2 + 1, failed)?,
        ];
        let transfer = &self.ring.state().slots[slot];
        // only this pair was cancelled. all of its selected buffers are free.
        if failed {
            return Ok((slot, Err(io::Error::from_raw_os_error(-transfer.error))));
        }
        let stats = |id: usize| -> io::Result<BufferStats> {
            let lane = &transfer.lanes[id];
            // never reuse a ring with a missing FIN or a lost buffer credit.
            if lane.done == 0
                || lane.received != lane.recycled
                || available[id] != COUNT as u16
            {
                return Err(io::Error::other("incomplete multishot drain"));
            }
            Ok(BufferStats {
                shots: lane.shots,
                received: lane.received - lane.start,
                recycled: lane.recycled - lane.start,
                available: available[id],
                starved: lane.starved,
                short_sends: lane.short_sends,
            })
        };
        let report = Relay {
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
