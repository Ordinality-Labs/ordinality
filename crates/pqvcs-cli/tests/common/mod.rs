//! Helpers shared by the CLI test files. Each test file includes this with
//! `mod common;`.
//!
//! - [`TestDir`]: a temporary directory made by hand, as in
//!   `crates/pqvcs-kernel/tests/test_dir.rs` (no `tempfile` crate is pinned).
//! - [`Sor`]: runs the `ord` binary with an isolated environment, so no test
//!   reads or writes the real user's keys (design.md, "Testing Strategy").

#![allow(dead_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A directory under the test temp root, unique to this process and call,
/// removed on drop.
pub struct TestDir(PathBuf);

#[cfg(any(target_os = "linux", test))]
fn disk_tmp_disabled(value: Option<&OsStr>) -> bool {
    value.is_some_and(|raw| {
        let text = raw.to_string_lossy();
        let trimmed = text.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

#[cfg(target_os = "linux")]
fn disk_tmp_requested() -> bool {
    disk_tmp_disabled(std::env::var_os("ORD_TEST_DISK_TMP").as_deref())
}

impl TestDir {
    /// Creates a unique directory removed on drop. On Linux, places it under
    /// `/dev/shm` when `/dev/shm` exists and is writable unless
    /// `ORD_TEST_DISK_TMP` is set, falling back to [`std::env::temp_dir`].
    pub fn new(name: &str) -> Self {
        #[cfg(target_os = "linux")]
        if !disk_tmp_requested() {
            let shm = Path::new("/dev/shm");
            if shm.is_dir() {
                let n = COUNTER.fetch_add(1, Ordering::Relaxed);
                let p = shm.join(format!("pqvcs-cli-{name}-{}-{n}", std::process::id()));
                let _ = std::fs::remove_dir_all(&p);
                if std::fs::create_dir_all(&p).is_ok() {
                    return Self(p);
                }
            }
        }
        Self::new_on_disk(name)
    }

    /// Creates `<temp>/pqvcs-cli-<name>-<pid>-<n>` under
    /// [`std::env::temp_dir`], opting out of Linux `/dev/shm` tmpfs storage.
    pub fn new_on_disk(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("pqvcs-cli-{name}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// Creates a directory for fixture files the test or its child processes
    /// execute. These use the traditional system temp root rather than
    /// `/dev/shm`, which Linux systems may mount `noexec`.
    pub fn new_executable(name: &str) -> Self {
        Self::new_on_disk(name)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The `ord` binary Cargo built for this test run.
pub fn binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_ord")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_ord")))
}

/// Runs `ord` in an isolated environment inside one [`TestDir`], on every
/// platform:
///
/// - `PQVCS_KEY_DIR` set to `<dir>/device-keys`, so device keys are only ever
///   created there;
/// - `PQVCS_SIGN_KEY_DIR` set to `<dir>/sign-keys`, so the Signing_Tool's
///   key directory is never the real one either;
/// - `ORD_AGENT_RUN` and `ORD_AGENT_KEY` removed, so a test never runs as an
///   agent by accident (for example when the tests themselves run under
///   `ord agent`);
/// - the working directory set to `<dir>/work`, an empty directory.
pub struct Sor {
    dir: TestDir,
    /// Another environment whose device and signing key directories this one
    /// uses instead of its own ([`Sor::sharing_keys`]).
    keys: Option<(PathBuf, PathBuf)>,
}

impl Sor {
    /// A fresh isolated environment.
    pub fn new(name: &str) -> Self {
        Self::with_dir(TestDir::new(name))
    }

    /// A fresh isolated environment for a test whose child processes execute
    /// fixture files from it.
    pub fn new_executable(name: &str) -> Self {
        Self::with_dir(TestDir::new_executable(name))
    }

    fn with_dir(dir: TestDir) -> Self {
        for sub in ["device-keys", "sign-keys", "work"] {
            let path = dir.path().join(sub);
            std::fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            if sub != "work" {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self { dir, keys: None }
    }

    /// A fresh environment with a Device_Key already created in it, for
    /// property tests to share through [`Sor::sharing_keys`]. Creating the key
    /// once, before any case runs, means parallel cases never race to create
    /// it and no case pays for a key of its own.
    pub fn key_holder(name: &str) -> Self {
        let holder = Self::new(name);
        let init = holder.run(["init"]);
        assert!(
            init.status.success(),
            "ord init for the shared key: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        holder
    }

    /// A fresh environment that uses `holder`'s key directories. Everything
    /// else (the working directory, the Repository) is its own.
    pub fn sharing_keys(name: &str, holder: &Sor) -> Self {
        let mut sor = Self::new(name);
        sor.keys = Some((holder.key_dir(), holder.sign_key_dir()));
        sor
    }

    /// The directory everything happens in.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The working directory commands run in.
    pub fn work(&self) -> PathBuf {
        self.dir().join("work")
    }

    /// `PQVCS_KEY_DIR` for `ord`.
    pub fn key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((device, _)) => device.clone(),
            None => self.dir().join("device-keys"),
        }
    }

    /// `PQVCS_SIGN_KEY_DIR` for `ord`.
    pub fn sign_key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((_, sign)) => sign.clone(),
            None => self.dir().join("sign-keys"),
        }
    }

    /// A command for the binary with the isolated environment and `args`,
    /// run in `cwd`. Callers may add or remove more variables before running it.
    pub fn command_in<I, S>(&self, cwd: &Path, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(binary());
        cmd.args(args)
            .current_dir(cwd)
            .env("PQVCS_KEY_DIR", self.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", self.sign_key_dir())
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        cmd
    }

    /// [`command_in`](Self::command_in) the working directory.
    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command_in(&self.work(), args)
    }

    /// Runs `ord` with `args` in the working directory and returns its output
    /// (standard input is empty).
    pub fn run<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command(args).output().unwrap()
    }
}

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
    assert!(shards > 0, "shard count must be positive");
    assert!(
        shard < shards,
        "shard index {shard} out of range for {shards} shards"
    );
    let start = u64::try_from(shard).expect("shard index fits in u64");
    (start..u64::from(total)).step_by(shards).collect()
}

/// Threads [`run_parallel`] and property test worker pools use:
/// `ORD_TEST_WORKERS` when set, else at most 2 under `cargo-nextest` (matching
/// `threads-required = 2` in `.config/nextest.toml` so sharded tests do not
/// oversubscribe host cores), else the machine's parallelism capped at 8.
pub fn workers() -> usize {
    if let Some(override_count) = std::env::var("ORD_TEST_WORKERS")
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count;
    }
    if std::env::var_os("NEXTEST").is_some_and(|value| !value.is_empty()) {
        return std::thread::available_parallelism().map_or(2, |n| n.get().min(2));
    }
    std::thread::available_parallelism().map_or(4, |n| n.get().min(8))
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

/// `count` random seeds, one per case. `ORD_TEST_SEEDS` (comma-separated)
/// replays chosen seeds instead, such as the one a failure reported.
pub fn seeds(count: u32) -> Vec<u64> {
    seeds_impl(count, None)
}

/// `count` deterministic seeds generated from `rng_seed`, in the same format
/// as [`seeds`]. Each shard of a property passes a different fixed seed, so
/// the shards are reproducible and cover distinct case streams.
pub fn fixed_seeds(count: u32, rng_seed: u64) -> Vec<u64> {
    seeds_impl(count, Some(rng_seed))
}

fn seeds_impl(count: u32, rng_seed: Option<u64>) -> Vec<u64> {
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
    if let Some(seed) = rng_seed {
        config.rng_seed = RngSeed::Fixed(seed);
    }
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
pub fn case_from_seed<S: proptest::strategy::Strategy>(strategy: &S, seed: u64) -> S::Value {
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

/// Runs a property over `count` seeded cases on [`workers`] threads. Each case
/// is generated inside its worker from `strategy()`, so the strategy itself
/// need not be shared between threads. A failure names the seed and the case;
/// `ORD_TEST_SEEDS=<seed>` replays it. Cases are not shrunk.
pub fn run_property<S, M, F>(count: u32, strategy: M, run: F) -> Result<(), String>
where
    S: proptest::strategy::Strategy,
    M: Fn() -> S + Sync,
    F: Fn(&S::Value) -> Result<(), proptest::test_runner::TestCaseError> + Sync,
{
    run_property_seeds(&seeds(count), strategy, run)
}

/// One deterministic shard of [`run_property`]. `count` is the shard's case
/// count (normally the property's count divided by its shard count), and
/// `rng_seed` is the shard's fixed stream seed.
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
    run_property_seeds(&fixed_seeds(count, rng_seed), strategy, run)
}

fn run_property_seeds<S, M, F>(seeds: &[u64], strategy: M, run: F) -> Result<(), String>
where
    S: proptest::strategy::Strategy,
    M: Fn() -> S + Sync,
    F: Fn(&S::Value) -> Result<(), proptest::test_runner::TestCaseError> + Sync,
{
    run_parallel(
        seeds,
        |seed| format!("seed {seed} (replay with ORD_TEST_SEEDS={seed})"),
        |&seed| {
            let case = case_from_seed(&strategy(), seed);
            run(&case).map_err(|error| format!("{error}\ncase: {case:#?}"))
        },
    )
}

#[cfg(test)]
mod test_dir_tests {
    use super::*;

    #[test]
    fn disk_tmp_override_parses_truthy_and_falsy_values() {
        assert!(!disk_tmp_disabled(None));
        assert!(!disk_tmp_disabled(Some(OsStr::new(""))));
        assert!(!disk_tmp_disabled(Some(OsStr::new("0"))));
        assert!(!disk_tmp_disabled(Some(OsStr::new(" 0 "))));
        assert!(disk_tmp_disabled(Some(OsStr::new("1"))));
        assert!(disk_tmp_disabled(Some(OsStr::new("true"))));
    }

    #[test]
    fn test_dir_new_on_disk_uses_temp_dir_and_cleans_up_on_drop() {
        let dir = TestDir::new_on_disk("disk-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn executable_fixture_dirs_use_temp_dir_and_clean_up_on_drop() {
        let dir = TestDir::new_executable("executable-check");
        let path = dir.path().to_path_buf();
        assert!(path.starts_with(std::env::temp_dir()));
        assert!(path.is_dir());
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());

        let sor = Sor::new_executable("sor-executable-check");
        let sor_path = sor.dir().to_path_buf();
        assert!(sor_path.starts_with(std::env::temp_dir()));
        drop(sor);
        assert!(!sor_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_dir_new_uses_dev_shm_when_available_and_cleans_up_on_drop() {
        let dir = TestDir::new("shm-check");
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        if disk_tmp_requested() {
            assert!(path.starts_with(std::env::temp_dir()));
        } else if Path::new("/dev/shm").is_dir() {
            assert!(
                path.starts_with(Path::new("/dev/shm")) || path.starts_with(std::env::temp_dir())
            );
        }
        std::fs::write(path.join("probe"), b"ok").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn shard_indices_partitions_range_without_drops_or_duplicates() {
        for total in [0u32, 1, 3, 4, 10, 100] {
            let mut combined = Vec::new();
            for shard in 0..4 {
                let indices = shard_indices(total, shard, 4);
                combined.extend(indices);
            }
            combined.sort_unstable();
            let expected: Vec<u64> = (0..u64::from(total)).collect();
            assert_eq!(combined, expected, "total={total}");
        }
        for shard in 0..4 {
            assert_eq!(shard_indices(100, shard, 4).len(), 25);
            assert_eq!(shard_indices(4, shard, 4).len(), 1);
        }
        assert_eq!(shard_indices(1, 0, 4), vec![0]);
        assert!(shard_indices(1, 1, 4).is_empty());
        assert!(shard_indices(1, 2, 4).is_empty());
        assert!(shard_indices(1, 3, 4).is_empty());
    }
}
