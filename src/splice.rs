//! fixed duplex state shared by Rust and the BPF loop in flow.bpf.c.
use std::io;
use std::net::TcpStream;
use std::os::fd::AsRawFd;

use super::{
    Control, RelayProgress, RelayStats,
    driver::{Backend, Starts},
};

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Lane {
    pub bytes: u64,
    pub completions: u64,
    pub input: i32,
    pub output: i32,
    pub reader: i32,
    pub writer: i32,
    pub window: u32,
    pub buffered: u32,
    pub pending: u32,
    pub error: i32,
    pub polling: u32,
    pub read_waits: u32,
    pub write_waits: u32,
    pub eof: u32,
    pub done: u32,
}

type Pipe = (io::PipeReader, io::PipeWriter);

impl Lane {
    fn new(input: &TcpStream, output: &TcpStream, pipe: &Pipe, window: u32) -> Self {
        Self {
            input: input.as_raw_fd(),
            output: output.as_raw_fd(),
            reader: pipe.0.as_raw_fd(),
            writer: pipe.1.as_raw_fd(),
            window,
            ..Self::default()
        }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Batch {
    pub branches: [Lane; 2],
    pub cancel: u32,
}

impl Batch {
    pub fn failed(&self) -> Option<i32> {
        self.branches.iter().find(|p| p.error < 0).map(|p| -p.error)
    }

    pub fn blocked(&self) -> bool {
        self.failed().is_none()
            && self.branches.iter().any(|p| p.buffered > 0 && p.polling != 0)
    }

    fn progress(&self) -> RelayProgress {
        let [up, down] = &self.branches;
        RelayProgress {
            backpressured: self.blocked(),
            upload: up.bytes + u64::from(up.buffered),
            download: down.bytes,
            up_eof: up.eof != 0,
            down_eof: down.done != 0,
            completions: up.completions + down.completions,
            read_waits: up.read_waits + down.read_waits,
            write_waits: up.write_waits + down.write_waits,
            ..Default::default()
        }
    }

    fn report(&self) -> io::Result<RelayStats> {
        // keep the first socket error across cancellation of its sibling.
        if let Some(errno) = self.failed() {
            return Err(io::Error::from_raw_os_error(errno));
        }
        let [up, down] = &self.branches;
        Ok(RelayStats {
            upload: up.bytes,
            download: down.bytes,
            enters: 0,
            completions: up.completions + down.completions,
            read_waits: up.read_waits + down.read_waits,
            write_waits: up.write_waits + down.write_waits,
            multishot: None,
        })
    }
}

// user space and BPF drive the same batches in different storage.
pub trait Engine: Sized {
    const WINDOW: u32;

    fn new(capacity: usize) -> io::Result<Self>;
    fn fd(&self) -> std::os::fd::BorrowedFd<'_>;
    fn batch(&mut self, id: usize) -> &mut Batch;
    fn turn(
        &mut self,
        control: &mut Control,
        starts: Starts<'_>,
    ) -> io::Result<(u64, Option<usize>)>;
}

pub struct Splice<E> {
    // on early exit retire the ring before dropping its pipe descriptors.
    engine: E,
    pipes: Vec<Option<[Pipe; 2]>>,
}

impl<E: Engine> Splice<E> {
    pub fn new(capacity: usize) -> io::Result<Self> {
        Ok(Self {
            engine: E::new(capacity)?,
            pipes: (0..capacity).map(|_| None).collect(),
        })
    }
}

impl<E: Engine> Backend for Splice<E> {
    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.engine.fd()
    }

    fn admit(
        &mut self,
        id: usize,
        client: &TcpStream,
        upstream: &TcpStream,
    ) -> io::Result<()> {
        client.set_nonblocking(true)?;
        upstream.set_nonblocking(true)?;
        let pipes = [io::pipe()?, io::pipe()?];
        let branches = [
            Lane::new(client, upstream, &pipes[0], E::WINDOW),
            Lane::new(upstream, client, &pipes[1], E::WINDOW),
        ];
        *self.engine.batch(id) = Batch { branches, cancel: 0 };
        self.pipes[id] = Some(pipes);
        Ok(())
    }

    fn progress(&mut self, id: usize) -> RelayProgress {
        self.engine.batch(id).progress()
    }

    fn turn(
        &mut self,
        control: &mut Control,
        starts: Starts<'_>,
    ) -> io::Result<(u64, Option<usize>)> {
        self.engine.turn(control, starts)
    }

    fn report(&mut self, id: usize) -> io::Result<io::Result<RelayStats>> {
        self.pipes[id] = None;
        Ok(self.engine.batch(id).report())
    }
}
