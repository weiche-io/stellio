//! a reusable cursor over codec output, shared by TCP and plaintext encoders.
use bytes::{Buf, Bytes};
use std::io::{self, IoSlice};

const WIDTH: usize = 64;

/// ordered owned output. keep the returned queue to reuse its scatter storage.
#[derive(Default)]
pub struct SendQueue {
    parts: Vec<Bytes>,
    first: usize,
    // allocate metadata only for a real gather. the kernel holds both
    // addresses independently of the operation table's backing allocation.
    gather: Option<Box<Gather>>,
}

struct Gather {
    header: libc::msghdr,
    vectors: Vec<libc::iovec>,
}

impl From<Vec<Bytes>> for SendQueue {
    fn from(parts: Vec<Bytes>) -> Self {
        Self { parts, ..Self::default() }
    }
}

impl SendQueue {
    /// append output from a codec, discarding any fully consumed prefix.
    pub fn parts(&mut self) -> &mut Vec<Bytes> {
        if self.first != 0 {
            self.parts.drain(..self.first);
            self.first = 0;
        }
        &mut self.parts
    }

    /// skip empty frames before submitting the next batch.
    pub fn prepare(&mut self) {
        self.parts().retain(|part| !part.is_empty());
    }

    /// return whether all output has been consumed.
    pub fn is_empty(&self) -> bool {
        self.first == self.parts.len()
    }

    /// pass a bounded group of slices to an encoder without lending them to the kernel.
    pub fn with_slices<T>(&self, f: impl FnOnce(&[IoSlice<'_>]) -> T) -> T {
        let mut slices = [IoSlice::new(&[]); WIDTH];
        let parts = &self.parts[self.first..];
        for (slice, bytes) in slices.iter_mut().zip(parts) {
            *slice = IoSlice::new(bytes);
        }
        f(&slices[..WIDTH.min(parts.len())])
    }

    /// apply a short write and release the original slices as they drain.
    pub fn advance(&mut self, mut n: usize) -> io::Result<()> {
        // no progress on nonempty output would spin the caller forever.
        if n == 0 && !self.is_empty() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        while let Some(bytes) = self.parts.get_mut(self.first) {
            if n < bytes.len() {
                bytes.advance(n);
                return Ok(());
            }
            n -= bytes.len();
            *bytes = Bytes::new();
            self.first += 1;
        }
        self.parts.clear();
        self.first = 0;
        Ok(())
    }

    pub(crate) fn single(&self) -> bool {
        self.parts.len() == self.first + 1
    }

    pub(crate) fn args(&mut self) -> (u32, u64) {
        let parts = &self.parts[self.first..];
        if let [part] = parts {
            return (part.len().min(i32::MAX as usize) as u32, part.as_ptr() as u64);
        }
        let gather = self.gather.get_or_insert_with(|| {
            Box::new(Gather {
                // a connected stream carries no address or ancillary data.
                header: unsafe { std::mem::zeroed() },
                vectors: Vec::new(),
            })
        });
        gather.vectors.clear();
        gather
            .vectors
            .extend(parts.iter().take(WIDTH).map(|part| libc::iovec {
                iov_base: part.as_ptr().cast_mut().cast(),
                iov_len: part.len(),
            }));
        gather.header.msg_iov = gather.vectors.as_mut_ptr();
        gather.header.msg_iovlen = gather.vectors.len();
        (1, (&raw const gather.header) as u64)
    }
}

#[test]
fn plaintext_cursor_resumes_at_the_first_unwritten_byte() -> io::Result<()> {
    let mut queue = SendQueue::from(vec![
        Bytes::from_static(b"abc"),
        Bytes::new(),
        Bytes::from_static(b"def"),
    ]);
    queue.prepare();
    queue.advance(4)?;
    // compaction must preserve an already partially written slice.
    queue.parts().push(Bytes::from_static(b"ghi"));
    queue.prepare();
    queue.with_slices(|s| {
        assert_eq!(
            s.iter().flat_map(|part| part.iter().copied()).collect::<Vec<_>>(),
            b"efghi"
        )
    });
    assert_eq!(queue.advance(0).unwrap_err().kind(), io::ErrorKind::WriteZero);
    queue.advance(5)?;
    assert!(queue.is_empty());
    Ok(())
}
