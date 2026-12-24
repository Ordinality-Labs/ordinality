//! Property tests for the benchmark workload generator.
//!
//! `proptest` is not a dependency of this crate, so the 100 cases are drawn
//! from a fixed-seed `BenchRng` instead.
use pqvcs_bench::prng::BenchRng;
use pqvcs_bench::workload::{generate, WorkloadConfig, CHANGE_SIZES};
use pqvcs_kernel::hash::HashAlgorithm;

const CASES: usize = 100;

fn random_config(rng: &mut BenchRng) -> WorkloadConfig {
    WorkloadConfig {
        seed: rng.next_u64(),
        writer: rng.next_u64() % 1024,
        change_size: CHANGE_SIZES[(rng.next_u64() % 4) as usize],
        actions: (rng.next_u64() % 12) as usize + 1,
        alg: HashAlgorithm::ALL[(rng.next_u64() % 2) as usize],
    }
}

// Feature: m1-trust-kernel, Property 27: Benchmark workloads are deterministic
#[test]
fn benchmark_workloads_are_deterministic() {
    let mut cases = BenchRng::seed_from_u64(27);
    for case in 0..CASES {
        let config = random_config(&mut cases);
        let first = generate(&config).unwrap();
        let second = generate(&config).unwrap();
        assert_eq!(first.changes, second.changes, "case {case}: {config:?}");
        assert_eq!(first.actions, second.actions, "case {case}: {config:?}");
        assert_eq!(
            first.encoded_actions().unwrap(),
            second.encoded_actions().unwrap(),
            "case {case}: {config:?}"
        );

        // A different seed gives different changes.
        let other = WorkloadConfig {
            seed: config.seed ^ 1,
            ..config.clone()
        };
        let different = generate(&other).unwrap();
        assert_ne!(first.changes, different.changes, "case {case}: {config:?}");
    }
}
