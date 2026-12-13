//! forward a dual-stack TCP port to a fixed upstream, sharing one ring.
//! run with `cargo run --release --example proxy -- user 8080 '[::1]:9000'`.
use std::{env, error::Error, net::SocketAddr};

use stellio::{Backend, tcp};

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    // require an explicit port and upstream before exposing a listener.
    let usage = "usage: proxy <user|bpf> <port> <upstream-ip:port>";
    let backend = match args.next().as_deref() {
        Some("user") => Backend::User,
        Some("bpf") => Backend::Bpf,
        _ => return Err(usage.into()),
    };
    let port = args.next().ok_or(usage)?.parse()?;
    let upstream: SocketAddr = args.next().ok_or(usage)?.parse()?;
    let listener = tcp::listen(port)?;
    eprintln!("listening on {} -> {upstream}", listener.local_addr()?);
    let mut gateway = backend.gateway(listener, |_| Ok(upstream))?;
    loop {
        let (peer, result) = gateway.wait_one()?;
        match result {
            Ok(stats) => eprintln!("relay {peer} {stats:?}"),
            Err(e) => eprintln!("relay {peer} failed: {e}"),
        }
    }
}
