//! Deterministic property-test case sharding and parallel runner helpers.

use std::ffi::OsStr;
use std::sync::atomic::Ordering;

/// A property test's case count: `default`, or `PROPTEST_CASES` when that is
/// a smaller positive number, so a quick loop (`check.ps1 -Quick`) runs fewer
/// cases. CI and checkpoint runs leave it unset and run the full count.
pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&count| count > 0)
        .map_or(default, |count| count.min(default))
}

/// Partitions sequential `0..total` case indices into `shards` disjoint
/// deterministic shards without dropping or duplicating any index.
pub fn shard_indices(total: u32, shard: usize, shards: usize) -> Vec<u64> {
    shard_indices_with_offset(total, shard, shards, 0)
}

/// Like [`shard_indices`], but rotates the remainder start index by `offset`
/// (modulo `shards`) so modules with `total % shards != 0` can stagger which
/// shards receive the extra case without dropping or duplicating any index.
pub fn shard_indices_with_offset(
    total: u32,
    shard: usize,
    shards: usize,
    offset: usize,
) -> Vec<u64> {
    assert!(shards > 0, "shard count must be positive");
    assert!(
        shard < shards,
        "shard index {shard} out of range for {shards} shards"
    );
    let rotated = (shard + shards - (offset % shards)) % shards;
    let start = u64::try_from(rotated).expect("shard index fits in u64");
    (start..u64::from(total)).step_by(shards).collect()
}

/// Canonical remainder-rotation schedule for all 22 8-way sharded property
/// modules in `crates/pqvcs-cli/tests/integration/*.rs`.
///
/// Each entry is `(module_name, default_cases, offset, uses_contiguous_range)`.
/// Complementary offsets (`o` and `(o + 4) % 8`) ensure that when
/// `default_cases % 8 == 4` (100 cases across 8 shards), remainder cases are
/// distributed evenly across shards 0..7 rather than stacking on shards 0..3.
pub const SHARDED_PROPERTY_SCHEDULE: &[(&str, u32, usize, bool)] = &[
    // Priority-100 Git subprocess-heavy modules (every shard gets 2 remainders)
    ("prop_git_export", 100, 0, false),
    ("prop_git_import", 100, 4, false),
    ("prop_git_no_panic", 100, 2, true),
    ("prop_git_smudge", 100, 6, false),
    // Remaining cli_integration Git subprocess-heavy modules
    ("prop_git_index", 100, 2, false),
    ("prop_git_agent", 100, 6, false),
    ("prop_git_clean", 100, 0, false),
    ("prop_git_drift", 100, 4, false),
    ("prop_git_ignore", 100, 1, false),
    ("prop_git_objects", 100, 5, false),
    ("prop_git_undo", 100, 3, false),
    ("prop_git_verify", 100, 7, false),
    ("prop_git_wc", 100, 1, false),
    // backend_integration + cli_integration ord property modules
    ("backend_prop_no_panic", 100, 5, true),
    ("prop_roundtrip", 100, 0, false),
    ("prop_unmaterialized", 100, 4, false),
    ("prop_undo", 100, 2, false),
    ("prop_undo_run", 100, 6, false),
    ("prop_verify", 100, 3, false),
    ("prop_no_escape", 256, 7, false),
    // fault_integration modules (paired 0/4)
    ("backend_prop_git_crash", 100, 0, false),
    ("prop_checkout_safety", 100, 4, false),
];

/// Returns the configured remainder-rotation offset for a sharded property
/// module listed in [`SHARDED_PROPERTY_SCHEDULE`].
pub fn shard_offset(module: &str) -> usize {
    SHARDED_PROPERTY_SCHEDULE
        .iter()
        .find(|&&(name, _, _, _)| name == module)
        .map(|&(_, _, offset, _)| offset)
        .unwrap_or_else(|| panic!("unknown sharded property module: {module}"))
}

/// Partitions sequential `0..total` case indices into `shards` disjoint
/// contiguous balanced ranges without dropping or duplicating any index.
///
/// Unlike strided [`shard_indices`], contiguous ranges preserve consecutive
/// seed residues (`seed % 8`, `seed % 2`, etc.) within every shard so each
/// shard exercises every mutation mode.
pub fn shard_range(total: u32, shard: usize, shards: usize) -> std::ops::Range<u64> {
    shard_range_with_offset(total, shard, shards, 0)
}

/// Like [`shard_range`], but rotates the remainder start shard by `offset`
/// (modulo `shards`) so contiguous-range modules with `total % shards != 0`
/// can stagger which shards receive the extra case while keeping contiguous
/// seed residues (`seed % 8`, `seed % 2`, etc.) inside every shard.
pub fn shard_range_with_offset(
    total: u32,
    shard: usize,
    shards: usize,
    offset: usize,
) -> std::ops::Range<u64> {
    assert!(shards > 0, "shard count must be positive");
    assert!(
        shard < shards,
        "shard index {shard} out of range for {shards} shards"
    );
    let rotated = (shard + shards - (offset % shards)) % shards;
    let total = u64::from(total);
    let shards = u64::try_from(shards).expect("shard count fits in u64");
    let rotated = u64::try_from(rotated).expect("shard index fits in u64");
    let base = total / shards;
    let remainder = total % shards;
    let start = rotated * base + rotated.min(remainder);
    let len = base + u64::from(rotated < remainder);
    start..(start + len)
}

/// Returns the number of cases assigned to `shard` out of `shards` total
/// shards for a property whose default case count is `default_cases`.
pub fn shard_case_count(default_cases: u32, shard: usize, shards: usize, offset: usize) -> u32 {
    u32::try_from(shard_indices_with_offset(cases(default_cases), shard, shards, offset).len())
        .expect("shard case count fits in u32")
}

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
