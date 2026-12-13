//! "plain" skips BPF. "load" uses 1024 connections and needs ulimit -Sn 16384.
//! setup and traffic generation use loopback only. the relay has one issuer.
mod common;
#[path = "../tests/support/worker.rs"]
mod worker;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

use stellio::time::sleep_until;
use stellio::{MAX_RELAYS, Result, Runtime, Strategy, relay, spawn, tcp};

use self::common::{CHUNK, V4, V6, pair, traffic};

async fn heartbeat(samples: Rc<RefCell<Vec<Duration>>>) {
    loop {
        let deadline = Instant::now() + Duration::from_millis(1);
        sleep_until(deadline).await;
        samples.borrow_mut().push(deadline.elapsed());
    }
}

fn load(runtime: &mut Runtime, strategy: Strategy) -> Result<()> {
    const ROUNDS: usize = 4;
    let listener = tcp::listen(0)?;
    let mut clients = Vec::new();
    let mut origins = Vec::new();
    let mut pairs = Vec::new();
    for id in 0..MAX_RELAYS {
        let (client, down) = pair(&listener, if id % 2 == 0 { V4 } else { V6 })?;
        let (origin, up) = pair(&listener, if id % 2 == 0 { V6 } else { V4 })?;
        clients.push(client);
        origins.push(origin);
        pairs.push((down, up));
    }
    drop(listener);
    let go = Barrier::new(5);
    let samples = Rc::new(RefCell::new(Vec::new()));
    thread::scope(|scope| -> Result<()> {
        let a = scope.spawn(|| traffic(&clients, ROUNDS, true, true, &go));
        let b = scope.spawn(|| traffic(&origins, ROUNDS, false, true, &go));
        let c = scope.spawn(|| traffic(&origins, ROUNDS, true, false, &go));
        let d = scope.spawn(|| traffic(&clients, ROUNDS, false, false, &go));
        go.wait();
        go.wait();
        runtime.block_on(async {
            let clock = spawn(heartbeat(samples.clone()));
            let tasks: Vec<_> =
                pairs.into_iter().map(|(a, b)| spawn(relay(a, b))).collect();
            let bytes = (ROUNDS * CHUNK) as u64;
            for task in tasks {
                let report = task.await.unwrap()?;
                // both EOFs and all buffer credits must survive a budget yield.
                assert_eq!((report.upload, report.download), (bytes, bytes));
                if let Some(lanes) = report.multishot {
                    for lane in lanes {
                        assert_eq!(lane.available, 8);
                        assert_eq!(lane.received, lane.recycled);
                    }
                }
            }
            clock.abort();
            assert!(clock.await.is_err());
            Ok::<_, stellio::Error>(())
        })??;
        for peer in [a, b, c, d] {
            peer.join().unwrap()?;
        }
        Ok(())
    })?;
    let mut samples = samples.borrow_mut();
    // the timer must run during traffic. wall-clock latency is diagnostic only.
    assert!(!samples.is_empty());
    samples.sort_unstable();
    println!(
        "load {strategy:?} pairs={MAX_RELAYS} ticks={} late_p50_us={} late_max_us={}",
        samples.len(),
        samples[samples.len() / 2].as_micros(),
        samples.last().unwrap().as_micros()
    );
    Ok(())
}

fn main() -> Result<()> {
    let plain = std::env::args().any(|arg| arg == "plain");
    let stress = std::env::args().any(|arg| arg == "load");
    let choices = if plain { &Strategy::ALL[..2] } else { &Strategy::ALL[..] };
    if stress {
        // a full multishot pool alone consumes the host's 8 MiB lock budget.
        // share it between compatible strategies instead of reopening it.
        for group in choices.chunk_by(|a, b| a.shares_ring(*b)) {
            let mut runtime = Runtime::with_strategy(group[0], MAX_RELAYS)?;
            for &strategy in group {
                runtime.retune(strategy)?;
                load(&mut runtime, strategy)?;
            }
        }
    } else {
        for &strategy in choices {
            worker::exercise(strategy)?;
            println!("passed {strategy:?}");
        }
    }
    Ok(())
}
