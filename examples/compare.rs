//! compare TCP data paths on the same verified, full-duplex loopback stream.
//! run in a subshell with ulimit -Sn 16384. use "plain" without BPF privileges
//! or "check" for a short pass through all backends before the full run.
mod common;
#[path = "../tests/support/isolation.rs"]
mod isolation;

use std::io;
use std::sync::Barrier;
use std::thread;
use std::time::Instant;

use compio::{io::copy, net::TcpStream as Stream, runtime::Runtime};
use futures::future::try_join_all;
use stellio::adaptive::busy_ticks;
use stellio::{Backend, MAX_RELAYS, Pool, Result, tcp};

use self::common::{CHUNK, V4, V6, pair, traffic};

enum Driver {
    Stellio(&'static str, Pool<usize>),
    Compio(Runtime),
}

async fn relay((client, upstream): (Stream, Stream)) -> io::Result<(u64, u64)> {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    // match Weiche's raw TCP proxy, including shutdown on EOF in both copies.
    futures::try_join!(copy(&mut cr, &mut uw), copy(&mut ur, &mut cw))
}

impl Driver {
    fn measure(&mut self, width: usize, mib: usize, sample: usize) -> Result<()> {
        let rounds = (mib << 20) / (2 * CHUNK * width);
        let bytes = (rounds * CHUNK) as u64;
        let total = bytes * 2 * width as u64;
        let listener = tcp::listen(0)?;
        let mut clients = Vec::new();
        let mut origins = Vec::new();
        let mut streams = Vec::new();
        for id in 0..width {
            let (client, down) = pair(&listener, if id % 2 == 0 { V4 } else { V6 })?;
            let (server, up) = pair(&listener, if id % 2 == 0 { V6 } else { V4 })?;
            match self {
                Self::Stellio(_, pool) => pool.relay(id, down, up)?,
                Self::Compio(rt) => {
                    let pair = rt.enter(|| -> io::Result<_> {
                        Ok((Stream::from_std(down)?, Stream::from_std(up)?))
                    })?;
                    streams.push(pair);
                }
            }
            clients.push(client);
            origins.push(server);
        }
        drop(listener);
        let go = Barrier::new(5);
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
        let (name, elapsed, cpu, counts) = thread::scope(|scope| -> Result<_> {
            let a = scope.spawn(|| traffic(&clients, rounds, true, true, &go));
            let b = scope.spawn(|| traffic(&origins, rounds, false, true, &go));
            let c = scope.spawn(|| traffic(&origins, rounds, true, false, &go));
            let d = scope.spawn(|| traffic(&clients, rounds, false, false, &go));
            // all peers are ready before sampling. release them even on a read error.
            go.wait();
            let initial = busy_ticks();
            let start = Instant::now();
            go.wait();
            let mut reports = Vec::new();
            let mut copied = Vec::new();
            let (name, enters) = match self {
                Self::Stellio(name, pool) => {
                    let before = pool.enters();
                    reports = pool.drain()?;
                    (*name, pool.enters() - before)
                }
                Self::Compio(rt) => {
                    copied = rt.block_on(try_join_all(streams.into_iter().map(relay)))?;
                    ("compio", 0)
                }
            };
            for peer in [a, b, c, d] {
                peer.join().unwrap()?;
            }
            let elapsed = start.elapsed().as_secs_f64();
            let cpu = (busy_ticks()? - initial?) as f64 / hz;

            // never publish a partial run, a repeated key or one-way traffic.
            let mut seen = vec![false; width];
            let mut cqes = 0;
            let mut starved = 0;
            for (id, result) in reports {
                let report = result?;
                assert!(!std::mem::replace(&mut seen[id], true));
                assert_eq!((report.upload, report.download), (bytes, bytes));
                cqes += report.completions;
                if let Some(stats) = report.multishot {
                    for lane in stats {
                        // don't count data if a buffer failed to return to its group.
                        assert_eq!(lane.received, lane.recycled);
                        assert_eq!(lane.available, 8);
                        starved += lane.starved;
                    }
                }
            }
            let counts = if name == "compio" {
                assert_eq!(copied, vec![(bytes, bytes); width]);
                String::new()
            } else {
                assert!(seen.into_iter().all(|v| v));
                format!(" enters={enters} cqes={cqes} enobufs={starved}")
            };
            Ok((name, elapsed, cpu, counts))
        })?;
        let gbps = total as f64 * 8e-9 / elapsed;
        let cost = cpu * (1u64 << 30) as f64 / total as f64;
        println!(
            "{name} n={width} sample={sample} bytes={total} sec={elapsed:.6} gbps={gbps:.3} cpu_s={cpu:.3} cpu_s_gib={cost:.3}{counts}"
        );
        Ok(())
    }
}

fn main() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut drivers = vec![
        Driver::Stellio("user-splice", Backend::User.splice_pool()?),
        Driver::Compio(Runtime::new()?),
    ];
    if mode != "plain" {
        let mut pool = Backend::Bpf.pool()?;
        isolation::reset_reuse_and_drain(&mut pool)?;
        println!("multishot isolation and reuse ok");
        drivers.push(Driver::Stellio("bpf-multi", pool));
        drivers.push(Driver::Stellio("bpf-splice", Backend::Bpf.splice_pool()?));
    }
    for width in [1, 64, MAX_RELAYS] {
        // sample zero warms every path. rotate order between measured samples.
        for sample in 0..=if mode.is_empty() { 5 } else { 0 } {
            for driver in &mut drivers {
                driver.measure(width, if sample == 0 { 64 } else { 1024 }, sample)?;
            }
            drivers.rotate_left(1);
        }
    }
    Ok(())
}
