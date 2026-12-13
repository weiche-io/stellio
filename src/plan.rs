//! lower borrowed operations into the fixed-size map shared by both drivers.

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use io_uring::opcode::{Fsync, PollAdd, Shutdown, Splice};

use super::{Error, Result};

/// maximum number of instructions in a single submission.
pub const CAPACITY: usize = 16;

/// a descriptor-only operation. descriptors must stay open through submit.
#[derive(Clone, Copy, Debug)]
pub struct Op<'fd> {
    step: Step,
    borrow: PhantomData<BorrowedFd<'fd>>,
}

impl<'fd> Op<'fd> {
    fn new(code: u8, fd: &'fd impl AsFd) -> Self {
        Self {
            step: Step {
                code: code.into(),
                fd: fd.as_fd().as_raw_fd(),
                ..Step::default()
            },
            borrow: PhantomData,
        }
    }

    /// wait for input, reporting the kernel poll mask including hangups.
    pub fn readable(fd: &'fd impl AsFd) -> Self {
        Self::poll(fd, libc::POLLIN)
    }

    /// wait for write readiness, including completion of a nonblocking
    /// connect. check SO_ERROR on the socket to obtain its actual result.
    pub fn writable(fd: &'fd impl AsFd) -> Self {
        Self::poll(fd, libc::POLLOUT)
    }

    fn poll(fd: &'fd impl AsFd, events: i16) -> Self {
        let mut op = Self::new(PollAdd::CODE, fd);
        op.step.input = events.into();
        op
    }

    /// propagate EOF to the writer while keeping the receive half open.
    pub fn shutdown_write(socket: &'fd std::net::TcpStream) -> Self {
        Self::new(Shutdown::CODE, socket)
    }

    /// flush the file and its metadata.
    pub fn fsync(fd: &'fd impl AsFd) -> Self {
        Self::new(Fsync::CODE, fd)
    }

    /// splice from the current cursor until EOF.
    pub fn copy(src: &'fd impl AsFd, dst: &'fd impl AsFd) -> Self {
        Self::copy_n(src, dst, u64::MAX)
    }

    /// copy at most n bytes. early EOF finishes this operation successfully.
    pub fn copy_n(src: &'fd impl AsFd, dst: &'fd impl AsFd, n: u64) -> Self {
        let mut op = Self::new(Splice::CODE, dst);
        op.step.input = src.as_fd().as_raw_fd();
        op.step.limit = n;
        op
    }
}

/// completion of one logical operation, in submission order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// the POLL_ADD event mask.
    Ready(u32),
    /// eof is true only after observing a zero input completion.
    Copied {
        bytes: u64,
        eof: bool,
    },
    Synced,
    WriteClosed,
}

/// results and counters for one submission, excluding setup and attachment.
#[derive(Debug)]
pub struct Report<const N: usize> {
    pub results: [Outcome; N],
    pub completions: u64,
    /// calls for the entire submission, shared by both branches of a join.
    pub enters: u64,
    pub read_waits: u32,
    pub write_waits: u32,
    /// final adaptive copy window, in bytes.
    pub window: u32,
    pub grows: u32,
    pub shrinks: u32,
}

// the wire format contains no userspace pointers or Rust enum layouts.
// keep these records in sync with flow.bpf.c.
#[repr(C)]
#[derive(Default, Clone, Copy, Debug)]
pub struct Step {
    pub limit: u64,
    pub result: u64,
    pub code: u32,
    pub input: i32,
    pub fd: i32,
    pub eof: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Program {
    pub steps: [Step; CAPACITY],
    pub completions: u64,
    pub len: u32,
    pub pc: u32,
    pub reader: i32,
    pub writer: i32,
    pub window: u32,
    pub buffered: u32,
    pub grows: u32,
    pub shrinks: u32,
    pub pending: u32,
    pub error: i32,
    pub polling: u32,
    pub read_waits: u32,
    pub write_waits: u32,
    pub reserved: u32,
}

impl Program {
    pub fn compile<const N: usize>(ops: &[Op<'_>; N]) -> Self {
        // the verifier and the shared map require a bounded instruction array.
        const { assert!(N <= CAPACITY) };
        let mut program = Self { len: N as u32, window: 4096, ..Self::default() };
        for (slot, op) in program.steps.iter_mut().zip(ops) {
            *slot = op.step;
        }
        program
    }

    pub fn needs_pipe(&self) -> bool {
        self.steps[..self.len as usize]
            .iter()
            .any(|s| s.code == Splice::CODE as u32 && s.limit != 0)
    }

    pub fn report<const N: usize>(&self, enters: u64) -> Report<N> {
        Report {
            results: std::array::from_fn(|i| {
                let step = self.steps[i];
                match step.code as u8 {
                    PollAdd::CODE => Outcome::Ready(step.result as u32),
                    Splice::CODE => {
                        Outcome::Copied { bytes: step.result, eof: step.eof != 0 }
                    }
                    Fsync::CODE => Outcome::Synced,
                    Shutdown::CODE => Outcome::WriteClosed,
                    _ => unreachable!("unknown operation in completed plan"),
                }
            }),
            completions: self.completions,
            enters,
            read_waits: self.read_waits,
            write_waits: self.write_waits,
            window: self.window,
            grows: self.grows,
            shrinks: self.shrinks,
        }
    }
}

/// one independent program counter and pipe per direction. user_data
/// identifies a branch. tag two is reserved for sibling cancellation.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Batch {
    pub branches: [Program; 2],
    pub cancel: u32,
    pub reserved: u32,
}

pub type Pipes = [Option<(io::PipeReader, io::PipeWriter)>; 2];

impl Batch {
    pub fn failed(&self) -> Option<(usize, &Program)> {
        self.branches.iter().enumerate().find(|(_, p)| p.error < 0)
    }

    pub fn compile<const A: usize, const B: usize>(
        first: &[Op<'_>; A],
        second: &[Op<'_>; B],
    ) -> Self {
        Self {
            branches: [Program::compile(first), Program::compile(second)],
            ..Self::default()
        }
    }

    pub fn pipes(&mut self) -> io::Result<Pipes> {
        let mut pipes = [None, None];
        for (program, pipe) in self.branches.iter_mut().zip(&mut pipes) {
            if program.needs_pipe() {
                let (reader, writer) = io::pipe()?;
                program.reader = reader.as_raw_fd();
                program.writer = writer.as_raw_fd();
                *pipe = Some((reader, writer));
            }
        }
        Ok(pipes)
    }

    pub fn check(&self) -> Result<()> {
        // preserve the original CQE failure even if a sibling was cancelled.
        if let Some((branch, job)) = self.failed() {
            return Err(Error {
                branch: Some(branch),
                operation: Some(job.pc as usize),
                source: io::Error::from_raw_os_error(-job.error),
            });
        }
        Ok(())
    }
}
