#[path = "support/isolation.rs"]
mod isolation;
use stellio::{Backend, Result};

#[test]
fn reset_reuse_and_drain() -> Result<()> {
    isolation::reset_reuse_and_drain(&mut Backend::User.pool()?)
}

#[test]
fn bounded_pool() -> Result<()> {
    // invalid sizes must fail before allocating a ring or loading a BPF program.
    for n in [0, stellio::MAX_RELAYS + 1] {
        let err = Backend::Bpf.pool_with_capacity::<usize>(n).err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
    // two slots force each new transfer to reuse the failed neighbor's slot.
    isolation::reset_reuse_and_drain(&mut Backend::User.pool_with_capacity(2)?)
}
