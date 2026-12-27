//! Deterministic property-test shard helpers backed by `proptest`.

use crate::run_parallel;

/// `count` deterministic seeds generated from `rng_seed`, one per case.
/// `ORD_TEST_SEEDS` (comma-separated) replays chosen seeds instead, such as
/// the one a failure reported. Each shard of a property passes a different
/// fixed seed, so the shards are reproducible and cover distinct case streams.
fn fixed_seeds(count: u32, rng_seed: u64) -> Vec<u64> {
    use proptest::arbitrary::any;
    use proptest::strategy::Strategy;
    use proptest::test_runner::{Config, RngSeed, TestRunner};

    if let Ok(text) = std::env::var("ORD_TEST_SEEDS") {
        let seeds: Vec<u64> = text
            .split(',')
            .filter(|seed| !seed.trim().is_empty())
            .map(|seed| {
                seed.trim()
                    .parse()
                    .expect("ORD_TEST_SEEDS holds comma-separated u64 seeds")
            })
            .collect();
        assert!(!seeds.is_empty(), "ORD_TEST_SEEDS is empty");
        return seeds;
    }
    let mut config = Config::with_cases(count);
    config.rng_seed = RngSeed::Fixed(rng_seed);
    config.failure_persistence = None;
    let seeds = std::sync::Mutex::new(Vec::new());
    TestRunner::new(config)
        .run(&any::<u64>().no_shrink(), |seed| {
            seeds.lock().unwrap().push(seed);
            Ok(())
        })
        .unwrap();
    seeds.into_inner().unwrap()
}

/// The one case `strategy` generates from `seed`.
fn case_from_seed<S: proptest::strategy::Strategy>(strategy: &S, seed: u64) -> S::Value {
    use proptest::test_runner::{Config, RngSeed, TestRunner};

    let mut config = Config::with_cases(1);
    config.rng_seed = RngSeed::Fixed(seed);
    config.failure_persistence = None;
    let generated = std::sync::Mutex::new(None);
    TestRunner::new(config)
        .run(strategy, |case| {
            *generated.lock().unwrap() = Some(case);
            Ok(())
        })
        .unwrap();
    generated.into_inner().unwrap().expect("one seeded case")
}

/// Runs one deterministic shard of a property over `count` seeded cases from
/// `rng_seed` on [`crate::workers`] threads. `count` is the shard's case count
/// (normally the property's count divided by its shard count), and `rng_seed`
/// is the shard's fixed stream seed. Each case is generated inside its worker
/// from `strategy()`, so the strategy itself need not be shared between
/// threads. A failure names the seed and the case; `ORD_TEST_SEEDS=<seed>`
/// replays it. Cases are not shrunk.
pub fn run_property_shard<S, M, F>(
    count: u32,
    rng_seed: u64,
    strategy: M,
    run: F,
) -> Result<(), String>
where
    S: proptest::strategy::Strategy,
    M: Fn() -> S + Sync,
    F: Fn(&S::Value) -> Result<(), proptest::test_runner::TestCaseError> + Sync,
{
    let seeds = fixed_seeds(count, rng_seed);
    run_parallel(
        &seeds,
        |seed| format!("seed {seed} (replay with ORD_TEST_SEEDS={seed})"),
        |&seed| {
            let case = case_from_seed(&strategy(), seed);
            run(&case).map_err(|error| format!("{error}\ncase: {case:#?}"))
        },
    )
}
