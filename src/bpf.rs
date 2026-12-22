//! one issuer, one attached loop. only BPF advances the SQ and CQ.

use std::ffi::{CStr, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::{self, NonNull};

use libbpf_sys as bpf;
use linux_raw_sys::io_uring as uring;

use super::splice::{Batch, Engine};
use super::{
    Control, MAX_RELAYS,
    driver::{Starts, Turn},
};

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/flow.bpf.o"));
// linux 7.3 UAPI, missing from linux-raw-sys 0.12
const IORING_SETUP_SQ_REWIND: u32 = 1 << 20;

// libbpf represents the callback as a bpf_program pointer before load.
#[repr(C)]
struct Ops {
    step: *mut c_void,
    ring_fd: u32,
}

struct Object(NonNull<bpf::bpf_object>);

impl Drop for Object {
    fn drop(&mut self) {
        // the object owns its maps and their mappings.
        unsafe { bpf::bpf_object__close(self.0.as_ptr()) }
    }
}

fn checked<T>(p: *mut T) -> io::Result<NonNull<T>> {
    // libbpf 1.x reports pointer-returning failures through errno.
    NonNull::new(p).ok_or_else(io::Error::last_os_error)
}

impl Object {
    fn map(&self, name: &CStr) -> io::Result<NonNull<bpf::bpf_map>> {
        // the object outlives all map accesses in Ring::load.
        checked(unsafe {
            bpf::bpf_object__find_map_by_name(self.0.as_ptr(), name.as_ptr())
        })
    }

    fn data<T>(&self, map: NonNull<bpf::bpf_map>) -> io::Result<NonNull<T>> {
        let mut size = 0;
        // libbpf owns the storage, including the remapped .bss after load.
        let ptr =
            checked(unsafe { bpf::bpf_map__initial_value(map.as_ptr(), &mut size) })?;
        // a stale C layout would overwrite adjacent map data.
        if size != size_of::<T>() {
            return Err(io::Error::other("incompatible BPF map layout"));
        }
        Ok(ptr.cast())
    }
}

// both schedulers share the same queue and control layout after their
// slots. only multishot appends a free list of receive windows.
#[repr(C)]
pub struct State<T, Extra = ()> {
    pub slots: [T; MAX_RELAYS],
    start: [u32; MAX_RELAYS],
    done: [u32; MAX_RELAYS],
    queued: u32,
    completed: u32,
    goal: u32,
    fatal: i32,
    control: Control,
    pub extra: Extra,
}

pub struct Ring<T> {
    fd: OwnedFd,
    _object: Object,
    link: NonNull<bpf::bpf_link>,
    state: NonNull<T>,
    view: super::uring::Mapping,
    cq: uring::io_cqring_offsets,
    entries: u32,
}

impl<T> Drop for Ring<T> {
    fn drop(&mut self) {
        // detach while the ring and the object are both alive.
        unsafe { bpf::bpf_link__destroy(self.link.as_ptr()) };
        self.discard_accepts();
    }
}

impl<T> Ring<T> {
    /// the object must have the shared loop ABI and a plain-data .bss of type T.
    pub unsafe fn load(
        elf: &'static [u8],
        depth: u32,
        slots: u32,
        groups: u32,
    ) -> io::Result<Self> {
        // the setup ABI requires every reserved field to be zero.
        let mut p: uring::io_uring_params = unsafe { std::mem::zeroed() };
        p.flags = uring::IORING_SETUP_SINGLE_ISSUER
            | uring::IORING_SETUP_DEFER_TASKRUN
            | uring::IORING_SETUP_NO_SQARRAY
            | IORING_SETUP_SQ_REWIND;
        // the kernel initializes p and returns a new owned descriptor.
        let raw = unsafe { libc::syscall(libc::SYS_io_uring_setup, depth, &mut p) };
        // never hand an invalid ring descriptor to struct_ops.
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
        // the ELF is embedded for the lifetime of this process.
        let object = Object(checked(unsafe {
            bpf::bpf_object__open_mem(elf.as_ptr().cast(), elf.len(), ptr::null())
        })?);
        let ops = object.map(c"ops")?;
        let registration = object.data::<Ops>(ops)?;
        let offsets = object.data::<[u32; 6]>(object.map(c".rodata")?)?;
        // before load, these two initial values are exclusively ours.
        let cq = p.cq_off;
        let len =
            cq.cqes as usize + p.cq_entries as usize * size_of::<uring::io_uring_cqe>();
        let view = super::uring::Mapping::cq(&fd, len)?;
        unsafe {
            (*registration.as_ptr()).ring_fd = raw as u32;
            offsets.as_ptr().write([
                cq.head,
                cq.tail,
                cq.cqes,
                p.cq_entries - 1,
                slots,
                groups,
            ]);
        }
        let ret = unsafe { bpf::bpf_object__load(object.0.as_ptr()) };
        // a failed verifier or permission check leaves the maps unusable.
        if ret < 0 {
            return Err(io::Error::from_raw_os_error(-ret));
        }
        let state = object.data::<T>(object.map(c".bss")?)?;
        // attach only after the maps have their final addresses.
        let link = checked(unsafe { bpf::bpf_map__attach_struct_ops(ops.as_ptr()) })?;
        Ok(Self {
            fd,
            _object: object,
            link,
            state,
            view,
            cq,
            entries: p.cq_entries,
        })
    }

    // a fatal turn cannot re-enter the BPF loop to consume queued accepts.
    // the sole issuer has cancelled its requests and detached the callback.
    fn discard_accepts(&self) {
        use std::sync::atomic::{AtomicU32, Ordering};
        let cq = self.cq;
        let map = self.view.base.as_ptr();
        // acquire the published tail before reading any corresponding CQE.
        // the ring has standard 16-byte CQEs and a power-of-two capacity.
        unsafe {
            let index = |offset: u32| {
                (*map.byte_add(offset as usize).cast::<AtomicU32>())
                    .load(Ordering::Acquire)
            };
            let head = index(cq.head);
            let count = index(cq.tail).wrapping_sub(head);
            let base = map.byte_add(cq.cqes as usize).cast::<uring::io_uring_cqe>();
            for i in 0..count {
                let slot = head.wrapping_add(i) & (self.entries - 1);
                let cqe = &*base.add(slot as usize);
                super::command::discard(cqe.user_data, cqe.res);
            }
        }
    }

    pub fn state(&mut self) -> &mut T {
        // the attached callback only runs during enter on this issuer.
        // borrowing self exclusively keeps Rust references out of enter.
        unsafe { self.state.as_mut() }
    }

    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    fn enter(&mut self) -> io::Result<u64> {
        let mut enters = 0;
        loop {
            enters += 1;
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.fd().as_raw_fd(),
                    0u32,
                    0u32,
                    uring::IORING_ENTER_GETEVENTS,
                    ptr::null::<c_void>(),
                    0usize,
                )
            };
            if rc >= 0 {
                return Ok(enters);
            }
            // a signal can interrupt an outstanding request. resume the same
            // state without overwriting the request or resubmitting it.
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

impl<T, Extra> Ring<State<T, Extra>> {
    pub fn turn(
        &mut self,
        control: &mut Control,
        starts: Starts<'_>,
    ) -> io::Result<Turn> {
        let state = self.state();
        // the kernel pops from the end. all seeds run before CQ processing.
        state.queued = starts.len() as u32;
        for (dst, id) in state.start.iter_mut().zip(starts.rev()) {
            *dst = id;
        }
        state.control = *control;
        state.goal = 1;
        let result = self.enter();
        let state = self.state();
        // preserve every consumed accept even when the turn failed.
        *control = state.control;
        let enters = result?;
        // failed submissions can leave kernel users of descriptors and buffers.
        if state.fatal < 0 {
            return Err(io::Error::from_raw_os_error(-state.fatal));
        }
        // both loops stop at the first completed relay. a control wake or
        // budget exit alone must never release a live slot.
        let completed = (state.completed != 0).then(|| state.done[0] as usize);
        state.completed = 0;
        Ok((enters, completed))
    }
}

pub struct Bpf(Ring<State<Batch>>);

impl Engine for Bpf {
    const WINDOW: u32 = 65536;

    fn new(_capacity: usize) -> io::Result<Self> {
        // the state mirrors the flow scheduler, with at most two live branches per slot.
        unsafe {
            Ring::load(OBJECT, 2 * MAX_RELAYS as u32, MAX_RELAYS as u32, 0).map(Self)
        }
    }

    fn fd(&self) -> std::os::fd::BorrowedFd<'_> {
        use std::os::fd::AsFd;
        self.0.fd().as_fd()
    }

    fn batch(&mut self, id: usize) -> &mut Batch {
        &mut self.0.state().slots[id]
    }

    fn turn(&mut self, control: &mut Control, starts: Starts<'_>) -> io::Result<Turn> {
        self.0.turn(control, starts)
    }
}
