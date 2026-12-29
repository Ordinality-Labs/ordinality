//! Parallel test and seeded property-shard runner helpers.

use std::ffi::OsStr;
use std::sync::atomic::Ordering;

pub fn workers_from(
    override_var: Option<&OsStr>,
    _nextest_var: Option<&OsStr>,
    _available_parallelism: Option<std::num::NonZeroUsize>,
) -> usize {
    if let Some(override_count) = override_var
        .and_then(|raw| raw.to_str())
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count;
    }
    1
}

/// Threads [`run_parallel`] and property test worker pools use:
/// `ORD_TEST_WORKERS` when set to a positive integer (e.g. `2` under
/// `[profile.ci-fault]` matching `threads-required = 2`, or a caller override),
/// else `1` so both `cargo test` and `cargo-nextest` avoid internal thread
/// oversubscription across concurrent test threads.
pub fn workers() -> usize {
    workers_from(
        std::env::var_os("ORD_TEST_WORKERS").as_deref(),
        std::env::var_os("NEXTEST").as_deref(),
        std::thread::available_parallelism().ok(),
    )
}

/// The text of a caught panic.
pub fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

/// Runs `run` on every item on [`workers`] threads. A failure or panic is
/// reported as `label(item): message`. After the first one no new item starts,
/// and that first report is returned.
pub fn run_parallel<T, L, F>(items: &[T], label: L, run: F) -> Result<(), String>
where
    T: Sync,
    L: Fn(&T) -> String + Sync,
    F: Fn(&T) -> Result<(), String> + Sync,
{
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    let next = AtomicUsize::new(0);
    let failure: Mutex<Option<String>> = Mutex::new(None);
    let failed = || {
        failure
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    };
    std::thread::scope(|scope| {
        for _ in 0..workers().min(items.len()) {
            scope.spawn(|| loop {
                if failed() {
                    break;
                }
                let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                let message = match catch_unwind(AssertUnwindSafe(|| run(item))) {
                    Ok(result) => result.err(),
                    Err(payload) => Some(format!("panic: {}", panic_text(&*payload))),
                };
                if let Some(message) = message {
                    let mut first = failure.lock().unwrap_or_else(|error| error.into_inner());
                    if first.is_none() {
                        *first = Some(format!("{}: {message}", label(item)));
                    }
                    break;
                }
            });
        }
    });
    match failure
        .into_inner()
        .unwrap_or_else(|error| error.into_inner())
    {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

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
/// `rng_seed` on [`workers`] threads. `count` is the shard's case count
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
