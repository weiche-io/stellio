//! run the same loop_step with synthetic CQEs, without BPF privileges.
use std::{io, path::Path, process::Command};

#[test]
fn completion_sequences() -> io::Result<()> {
    run("flow")
}

#[test]
fn multishot_sequences() -> io::Result<()> {
    run("multishot")
}

fn run(name: &str) -> io::Result<()> {
    let binary = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let status = Command::new("cc")
        .args(["-O2", &format!("tests/{name}.c"), "-o"])
        .arg(&binary)
        .status()?;
    // never run a stale test binary after a compilation failure.
    assert!(status.success());
    // C assertions report the exact transition that lost progress or data.
    assert!(Command::new(binary).status()?.success());
    Ok(())
}
