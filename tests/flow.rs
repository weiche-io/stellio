//! run the same loop_step with synthetic CQEs, without BPF privileges.
use std::{io, path::Path, process::Command};

#[test]
fn completion_sequences() -> io::Result<()> {
    let binary = Path::new(env!("CARGO_TARGET_TMPDIR")).join("flow");
    let status = Command::new("cc")
        .args(["-O2", "tests/flow.c", "-o"])
        .arg(&binary)
        .status()?;
    // never run a stale test binary after a compilation failure.
    assert!(status.success());
    // C assertions report the exact transition that lost progress or data.
    assert!(Command::new(binary).status()?.success());
    Ok(())
}
