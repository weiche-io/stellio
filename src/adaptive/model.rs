//! a shared tanh layer with a pair of log-rate outputs per strategy.
//! train only the observed pair and its connections to the shared layer.

use super::{Measurement, Strategy, Workload};

const INPUTS: usize = 4;
const HIDDEN: usize = 16;
const ACTIONS: usize = Strategy::ALL.len();
const HISTORY: usize = 48;

pub fn index(strategy: Strategy) -> usize {
    Strategy::ALL.iter().position(|s| *s == strategy).unwrap()
}

fn inputs(load: Workload) -> [f64; INPUTS] {
    let n = load.connections as f64;
    // an optional size estimate must be available *before* the batch.
    // keep a separate presence bit for callers with unknown stream lengths.
    let (size, known) = match load.expected_bytes {
        Some(bytes) => (((bytes.max(1) as f64).log2() - 29.0) / 4.0, 1.0),
        None => (0.0, 0.0),
    };
    [n.log2() / 5.0 - 1.0, size.clamp(-2.0, 2.0), known, 1.0]
}

#[derive(Clone, Copy)]
struct Sample {
    input: [f64; INPUTS],
    target: [f64; 2],
}

#[derive(Clone)]
struct Head {
    weights: [[f64; HIDDEN]; 2],
    bias: [f64; 2],
    history: Vec<Sample>,
    samples: usize,
}

// reproducible initialization and replay, independent of the system RNG.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize
    }
}

#[derive(Clone)]
pub struct Model {
    hidden: [[f64; INPUTS]; HIDDEN],
    heads: [Head; ACTIONS],
    rng: Rng,
}

impl Default for Model {
    fn default() -> Self {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let hidden = std::array::from_fn(|_| {
            std::array::from_fn(|_| (rng.next() % 2001) as f64 / 1000.0 - 1.0)
        });
        Self {
            hidden,
            heads: std::array::from_fn(|_| Head {
                weights: [[0.0; HIDDEN]; 2],
                bias: [0.0; 2],
                history: Vec::with_capacity(HISTORY),
                samples: 0,
            }),
            rng,
        }
    }
}

fn dot<const N: usize>(a: &[f64; N], b: &[f64; N]) -> f64 {
    a.iter().zip(b).map(|(a, b)| a * b).sum()
}

impl Model {
    fn forward(&self, id: usize, input: &[f64; INPUTS]) -> ([f64; HIDDEN], [f64; 2]) {
        let h = self.hidden.map(|row| dot(&row, input).tanh());
        let head = &self.heads[id];
        let y = std::array::from_fn(|j| head.bias[j] + dot(&head.weights[j], &h));
        (h, y)
    }

    fn step(&mut self, id: usize, sample: Sample) {
        const RATE: f64 = 0.025;
        let (h, y) = self.forward(id, &sample.input);
        let head = &mut self.heads[id];
        let mut grad = [0.0; HIDDEN];
        for (j, predicted) in y.iter().enumerate() {
            // huber loss limits the influence of host activity spikes.
            let delta = (predicted - sample.target[j]).clamp(-0.4, 0.4);
            head.bias[j] -= RATE * delta;
            for (i, weight) in head.weights[j].iter_mut().enumerate() {
                grad[i] += *weight * delta;
                *weight -= RATE * delta * h[i];
            }
        }
        for (i, row) in self.hidden.iter_mut().enumerate() {
            let delta = grad[i] * (1.0 - h[i] * h[i]);
            for (weight, x) in row.iter_mut().zip(sample.input) {
                *weight -= RATE * delta * x;
            }
        }
    }

    pub fn samples(&self, strategy: Strategy) -> usize {
        self.heads[index(strategy)].samples
    }

    pub fn predict(&self, strategy: Strategy, load: Workload) -> Option<Measurement> {
        let id = index(strategy);
        // unobserved heads have no basis for a performance estimate.
        if self.heads[id].samples == 0 {
            return None;
        }
        let (_, [speed, cost]) = self.forward(id, &inputs(load));
        Some(Measurement { gbps: speed.exp(), cpu_seconds_per_gib: cost.exp() })
    }

    pub fn observe(&mut self, strategy: Strategy, load: Workload, metric: Measurement) {
        let id = index(strategy);
        let head = &mut self.heads[id];
        let sample = Sample {
            input: inputs(load),
            target: [metric.gbps.ln(), metric.cpu_seconds_per_gib.ln()],
        };
        if head.samples == 0 {
            head.bias = sample.target;
        }
        if head.history.len() < HISTORY {
            head.history.push(sample);
        } else {
            head.history[head.samples % HISTORY] = sample;
        }
        head.samples += 1;
        // spend a bounded number of updates outside the I/O loop. replay
        // every observed strategy so the latest winner cannot erase the others.
        for _ in 0..32 {
            for j in 0..ACTIONS {
                let history = &self.heads[j].history;
                if !history.is_empty() {
                    let example = history[self.rng.next() % history.len()];
                    self.step(j, example);
                }
            }
        }
    }
}
