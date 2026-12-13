//! run with ulimit -Sn 16384 for the full calibration and held-out test.
//! "check" runs a short correctness pass, "plain" only needs ordinary io_uring.
mod common;

use std::io;
use std::sync::Barrier;
use std::thread;

use stellio::adaptive::{AdaptivePool, Decision, Goal, Measurement, Policy, Workload};
use stellio::{MAX_RELAYS, Result, Strategy, tcp};

use self::common::{CHUNK, V4, V6, pair, traffic};

fn run(
    pool: &mut AdaptivePool<usize>,
    n: usize,
    mib: usize,
    policy: Policy,
) -> Result<(Decision, Measurement)> {
    let rounds = (mib << 20) / (2 * CHUNK * n);
    let bytes = (rounds * CHUNK) as u64;
    let total = 2 * n as u64 * bytes;
    let mut clients = Vec::new();
    let mut origins = Vec::new();
    let listener = tcp::listen(0)?;
    for id in 0..n {
        let (client, downstream) = pair(&listener, if id % 2 == 0 { V4 } else { V6 })?;
        let (origin, upstream) = pair(&listener, if id % 2 == 0 { V6 } else { V4 })?;
        pool.relay(id, downstream, upstream)?;
        clients.push(client);
        origins.push(origin);
    }
    drop(listener);
    let go = Barrier::new(5);
    let batch = thread::scope(|scope| -> Result<_> {
        let a = scope.spawn(|| traffic(&clients, rounds, true, true, &go));
        let b = scope.spawn(|| traffic(&origins, rounds, false, true, &go));
        let c = scope.spawn(|| traffic(&origins, rounds, true, false, &go));
        let d = scope.spawn(|| traffic(&clients, rounds, false, false, &go));
        go.wait();
        go.wait();
        // the generator knows its size before the transfer starts.
        let batch = pool.drain_with_hint(policy, Some(total))?;
        for peer in [a, b, c, d] {
            peer.join().unwrap()?;
        }
        Ok(batch)
    })?;
    let mut seen = vec![false; n];
    let mut starved = 0;
    for (id, result) in batch.reports {
        let report = result?;
        // duplicate completions or short transfers would corrupt training labels.
        assert!(!std::mem::replace(&mut seen[id], true));
        assert_eq!((report.upload, report.download), (bytes, bytes));
        if let Some(stats) = report.multishot {
            for lane in stats {
                // both rearm policies must return every descriptor to its group.
                assert_eq!(lane.available, 8);
                assert_eq!(lane.received, lane.recycled);
                starved += lane.starved;
            }
        }
    }
    assert!(seen.into_iter().all(|v| v));
    let m = batch
        .measured
        .ok_or_else(|| io::Error::other("no valid CPU sample"))?;
    let decision = batch.decision;
    println!(
        "run n={n} mib={mib} policy={policy:?} reason={:?} strategy={:?} gbps={:.3} cpu={:.3} enobufs={starved}",
        decision.reason, decision.strategy, m.gbps, m.cpu_seconds_per_gib
    );
    Ok((decision, m))
}

fn median(mut values: [f64; 3]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[1]
}

fn validate(
    pool: &mut AdaptivePool<usize>,
    n: usize,
    choices: &mut [Strategy],
) -> Result<()> {
    let load = Workload { connections: n, expected_bytes: Some(512 << 20) };
    // freeze both recommendations before collecting any held-out measurements.
    let goals = [Goal::Throughput, Goal::Cpu];
    let decisions = goals.map(|g| pool.scheduler.recommend(load, g, choices).unwrap());
    let mut rows = choices.iter().map(|&s| (s, [0.; 3], [0.; 3])).collect::<Vec<_>>();
    for i in 0..3 {
        for (s, speeds, costs) in &mut rows {
            let (_, m) = run(pool, n, 512, Policy::Fixed(*s))?;
            speeds[i] = m.gbps;
            costs[i] = m.cpu_seconds_per_gib;
        }
        rows.rotate_left(1);
    }
    for (goal, pick) in goals.into_iter().zip(decisions) {
        let score = |row: &(Strategy, [f64; 3], [f64; 3])| match goal {
            Goal::Throughput => median(row.1),
            Goal::Cpu => 1. / median(row.2),
        };
        let best = rows.iter().max_by(|a, b| score(a).total_cmp(&score(b))).unwrap();
        let chosen = rows.iter().find(|r| r.0 == pick.strategy).unwrap();
        let ratio = score(chosen) / score(best);
        let (actual, _) = run(pool, n, 512, Policy::Frozen(goal))?;
        // a held-out run must neither probe nor update the weights.
        assert_eq!(actual.strategy, pick.strategy);
        println!(
            "validation n={n} goal={goal:?} pick={:?} best={:?} relative={ratio:.4} prediction={:?}",
            pick.strategy,
            best.0,
            pick.estimate.unwrap()
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut pool = if mode == "plain" {
        AdaptivePool::with_strategies(16, &Strategy::ALL[..2])?
    } else {
        AdaptivePool::new(MAX_RELAYS)?
    };
    for (s, error) in pool.unavailable() {
        eprintln!("unavailable {s:?} {error}");
    }
    let mut choices = pool.strategies().to_vec();
    // an incomplete sweep must never be presented as the full comparison.
    if mode != "plain" && choices.len() != Strategy::ALL.len() {
        return Err(io::Error::other("missing BPF driver").into());
    }
    if !mode.is_empty() {
        for _ in 0..2 * choices.len() + 2 {
            run(&mut pool, 8, 128, Policy::Auto(Goal::Throughput))?;
        }
        return Ok(());
    }

    // rotate paths and workloads. the model never trains on 512 MiB
    // batches, nor on the 32- or 512-connection cases below.
    let mut widths = [1, 8, 64, 256, MAX_RELAYS];
    for mib in [256, 1024, 256, 1024] {
        for &n in &widths {
            for &s in &choices {
                run(&mut pool, n, mib, Policy::Calibrate(s))?;
            }
            choices.rotate_left(1);
        }
        widths.rotate_left(1);
    }
    let count = |pool: &AdaptivePool<usize>| {
        pool.strategies()
            .iter()
            .map(|&s| pool.scheduler.samples(s))
            .sum::<usize>()
    };
    let trained = count(&pool);
    for n in [1, 32, 64, 512, MAX_RELAYS] {
        validate(&mut pool, n, &mut choices)?;
    }
    // held-out observations stay separate until the live feedback phase.
    assert_eq!(count(&pool), trained);
    for n in [1, 64, MAX_RELAYS] {
        for goal in [Goal::Throughput, Goal::Cpu] {
            run(&mut pool, n, 512, Policy::Auto(goal))?;
        }
    }
    assert_eq!(count(&pool), trained + 6);
    println!("training={trained} online={} held_out_updates=0", count(&pool) - trained);
    Ok(())
}
