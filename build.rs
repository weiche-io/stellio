use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/flow.bpf.c");
    let object = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("flow.bpf.o");
    let status = Command::new("clang")
        .args(["-target", "bpf", "-O2", "-g", "-Wall", "-Werror"])
        .args(["-c", "src/flow.bpf.c", "-o"])
        .arg(object)
        .status()
        .expect("install clang with the BPF target (on NixOS use nix-shell)");
    // a stale object could use a different shared memory layout.
    assert!(status.success(), "failed to compile flow.bpf.c");
}
