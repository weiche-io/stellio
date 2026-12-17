use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=src/loop.h");
    compile("flow");
    compile("multishot");
}

fn compile(name: &str) {
    println!("cargo:rerun-if-changed=src/{name}.bpf.c");
    let object =
        PathBuf::from(env::var_os("OUT_DIR").unwrap()).join(format!("{name}.bpf.o"));
    let status = Command::new("clang")
        .args(["-target", "bpf", "-O2", "-g", "-Wall", "-Werror"])
        .arg("-c")
        .arg(format!("src/{name}.bpf.c"))
        .arg("-o")
        .arg(object)
        .status()
        .expect("install clang with the BPF target (on NixOS use nix develop)");
    // a stale object could use a different shared memory layout.
    assert!(status.success(), "failed to compile {name}.bpf.c");
}
