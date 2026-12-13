use std::io;
use stellio::Strategy;
use stellio::adaptive::{Goal, Measurement, NeuralScheduler, Reason, Workload};

const SMALL: Workload = Workload { connections: 1, expected_bytes: None };
const LARGE: Workload = Workload { connections: 1024, expected_bytes: None };
const PATHS: [Strategy; 2] = [Strategy::ALL[0], Strategy::ALL[4]];

fn rates(gbps: f64, cpu_seconds_per_gib: f64) -> Measurement {
    Measurement { gbps, cpu_seconds_per_gib }
}

#[test]
fn learned_choices_depend_on_load_and_goal() -> io::Result<()> {
    let mut net = NeuralScheduler::default();
    // both candidates win somewhere, so a constant ranking must fail.
    for _ in 0..8 {
        net.observe(PATHS[0], SMALL, rates(50., 1.5))?;
        net.observe(PATHS[1], SMALL, rates(10., 0.5))?;
        net.observe(PATHS[0], LARGE, rates(10., 0.5))?;
        net.observe(PATHS[1], LARGE, rates(50., 1.5))?;
    }
    let best = |load, goal| net.recommend(load, goal, &PATHS).unwrap().strategy;
    assert_eq!(best(SMALL, Goal::Throughput), PATHS[0]);
    assert_eq!(best(SMALL, Goal::Cpu), PATHS[1]);
    assert_eq!(best(LARGE, Goal::Throughput), PATHS[1]);
    assert_eq!(best(LARGE, Goal::Cpu), PATHS[0]);
    // a forbidden path must never win, even with a higher prediction.
    let decision = net.recommend(SMALL, Goal::Throughput, &PATHS[1..]).unwrap();
    assert_eq!(decision.strategy, PATHS[1]);
    Ok(())
}

#[test]
fn an_unknown_size_is_distinct_from_a_known_batch() -> io::Result<()> {
    let mut net = NeuralScheduler::default();
    let load = |expected_bytes| Workload { connections: 32, expected_bytes };
    // a missing hint and a 512 MiB hint share a normalized size of zero.
    // only the presence feature can distinguish their opposite rankings.
    for _ in 0..12 {
        for (hint, fast) in [(None, 0), (Some(512 << 20), 1), (Some(8 << 20), 0)] {
            net.observe(PATHS[fast], load(hint), rates(40., 1.))?;
            net.observe(PATHS[1 - fast], load(hint), rates(10., 1.))?;
        }
    }
    let best =
        |hint| net.recommend(load(hint), Goal::Throughput, &PATHS).unwrap().strategy;
    // erasing either feature would now make two of these decisions identical.
    assert_eq!(best(None), PATHS[0]);
    assert_eq!(best(Some(512 << 20)), PATHS[1]);
    assert_eq!(best(Some(8 << 20)), PATHS[0]);
    Ok(())
}

#[test]
fn cold_start_and_replay() -> io::Result<()> {
    let mut net = NeuralScheduler::default();
    // an untrained or empty candidate list has no predicted winner.
    assert!(net.recommend(SMALL, Goal::Cpu, &PATHS).is_none());
    assert!(net.choose(SMALL, Goal::Cpu, &[]).is_none());
    for step in 0..32 {
        let chosen = net.choose(SMALL, Goal::Cpu, &PATHS).unwrap();
        // cold start must cover both paths before the first exploitation.
        if step < 4 {
            assert_eq!(chosen.reason, Reason::ColdStart);
            assert_eq!(chosen.strategy, PATHS[step % 2]);
        } else if step == 31 {
            assert_eq!(chosen.reason, Reason::Probe);
        } else {
            assert_eq!(chosen.reason, Reason::Predicted);
        }
        net.observe(chosen.strategy, SMALL, rates(10., 0.5))?;
    }
    // a shift lasting longer than replay history should displace old rates.
    for _ in 0..60 {
        net.observe(PATHS[0], SMALL, rates(5., 2.0))?;
    }
    assert!(net.predict(PATHS[0], SMALL).unwrap().cpu_seconds_per_gib > 1.5);
    // a new concurrency band still deserves its own coverage.
    assert_eq!(net.choose(LARGE, Goal::Cpu, &PATHS).unwrap().reason, Reason::ColdStart);
    Ok(())
}

#[test]
fn bad_feedback_never_updates_a_head() {
    let mut net = NeuralScheduler::default();
    // bad counters must not turn every subsequent prediction into NaN.
    for invalid in [0.0, -1.0, f64::INFINITY, f64::NAN] {
        assert!(net.observe(PATHS[0], SMALL, rates(invalid, 1.)).is_err());
        assert!(net.observe(PATHS[0], SMALL, rates(1., invalid)).is_err());
    }
    assert_eq!(net.samples(PATHS[0]), 0);
}
