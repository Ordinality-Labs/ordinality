//! `pqvcs-cli-test-support`: dev-only shared helpers for `pqvcs-cli`
//! integration tests.
//!
//! - [`TestDir`]: a temporary directory made by hand, as in
//!   `crates/pqvcs-kernel/tests/test_dir.rs` (no `tempfile` crate is pinned).
//! - [`OrdHarness`]: runs the `ord` binary with an isolated environment, so no test
//!   reads or writes the real user's keys (design.md, "Testing Strategy").

#![forbid(unsafe_code)]

#[cfg(not(debug_assertions))]
compile_error!(
    "pqvcs-cli-test-support is dev-only and must never be compiled into a release build"
);

pub mod fixture;
mod fixture_built;
pub mod git;
pub mod git_in_process;
pub mod lib_fixture;
pub mod m9_support;
pub mod reference;
pub mod rng;
mod sharding;
mod test_dir;

pub use rng::Rng;
pub use sharding::{
    cases, panic_text, run_parallel, run_property_shard, shard_case_count, shard_indices,
    shard_indices_with_offset, shard_offset, shard_range, shard_range_with_offset, workers,
    workers_from, SHARDED_PROPERTY_SCHEDULE,
};
pub use test_dir::TestDir;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::LazyLock;

use pqvcs_cli::keys::{device_signer, publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{KeyStore, DEVICE_KEY_DIR_VAR, LEGACY_DEVICE_KEY_DIR_VAR};

static SHARED_KEYS: LazyLock<OrdHarness> = LazyLock::new(|| OrdHarness::key_holder("shared-keys"));

/// Returns a process-wide read-only [`OrdHarness`] key holder initialized once
/// per test binary, for tests that do not mutate or inspect device key
/// creation.
pub fn shared_keys() -> &'static OrdHarness {
    &SHARED_KEYS
}

pub use pqvcs_cli::test_tmp::{disk_tmp_disabled, disk_tmp_requested};

/// The `ord` binary Cargo built for this test run.
pub fn binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_ord")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_ord"))
        .map(PathBuf::from)
        .expect("NEXTEST_BIN_EXE_ord or CARGO_BIN_EXE_ord must be set by Cargo or nextest")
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
pub struct OrdHarness {
    dir: TestDir,
    /// Another environment whose device and signing key directories this one
    /// uses instead of its own ([`OrdHarness::sharing_keys`]).
    keys: Option<(PathBuf, PathBuf)>,
}

impl OrdHarness {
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
        pqvcs_cli::commands::RunContext::forbid_platform_default_key_store_for_test();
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

    fn with_shared_keys(dir: TestDir, keys: (PathBuf, PathBuf)) -> Self {
        pqvcs_cli::commands::RunContext::forbid_platform_default_key_store_for_test();
        std::fs::create_dir_all(dir.path().join("work")).unwrap();
        Self {
            dir,
            keys: Some(keys),
        }
    }

    /// A fresh environment with a Device_Key already created in it, for
    /// property tests to share through [`OrdHarness::sharing_keys`]. Creating the key
    /// once, before any case runs, means parallel cases never race to create
    /// it and no case pays for a key of its own.
    pub fn key_holder(name: &str) -> Self {
        let holder = Self::new(name);
        key_store(&holder)
            .load_or_create(
                pqvcs_keystore::device_entry_name(
                    pqvcs_kernel::crypto::default_composite_algorithm(),
                ),
                Profile::Default,
            )
            .expect("create shared device key");
        holder
    }

    /// A fresh environment that uses `holder`'s key directories. Everything
    /// else (the working directory, the Repository) is its own.
    pub fn sharing_keys(name: &str, holder: &OrdHarness) -> Self {
        Self::with_shared_keys(
            TestDir::new(name),
            (holder.key_dir(), holder.sign_key_dir()),
        )
    }

    /// A fresh environment sharing the process-wide read-only key directories
    /// from [`shared_keys`].
    pub fn shared(name: &str) -> Self {
        Self::sharing_keys(name, shared_keys())
    }

    /// A fresh executable-fixture environment sharing the process-wide
    /// read-only key directories from [`shared_keys`].
    pub fn shared_executable(name: &str) -> Self {
        let holder = shared_keys();
        Self::with_shared_keys(
            TestDir::new_executable(name),
            (holder.key_dir(), holder.sign_key_dir()),
        )
    }

    /// The directory everything happens in.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The working directory commands run in.
    pub fn work(&self) -> PathBuf {
        self.dir().join("work")
    }

    /// [`Self::work`]'s canonical path: symlinks resolved (on macOS `/var` is
    /// a symlink to `/private/var`, so the temp root has two spellings) and any
    /// Windows verbatim prefix stripped.
    ///
    /// The `ord` binary resolves its working directory with `getcwd`, which
    /// reports the physical path, while [`Self::run_in_process_in`] uses the
    /// caller's path verbatim. A test that compares absolute paths the binary
    /// prints against the same paths printed in-process must run both from
    /// this path, so both sides report one form and the comparison can stay an
    /// exact one.
    pub fn canonical_work(&self) -> PathBuf {
        canonical_path(&self.work())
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

    /// Builds an isolated in-process [`pqvcs_cli::commands::RunContext`]
    /// pointing at [`Self::work`] and [`Self::key_dir`] with device-only
    /// signing.
    pub fn run_context(&self) -> pqvcs_cli::commands::RunContext {
        pqvcs_cli::commands::RunContext::resolve_from(&self.work(), &[], None)
            .unwrap()
            .with_key_store_dir(self.key_dir())
            .without_agent_credentials()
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
            .env_remove(DEVICE_KEY_DIR_VAR)
            .env(LEGACY_DEVICE_KEY_DIR_VAR, self.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", self.sign_key_dir())
            .env("ORD_CONFIG_HOME", self.dir().join("config-home"))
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

    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment (`PQVCS_KEY_DIR`, `PQVCS_SIGN_KEY_DIR`, `ORD_CONFIG_HOME`,
    /// removing `ORD_AGENT_RUN` and `ORD_AGENT_KEY`), without mutating the
    /// process working directory or process-wide environment.
    pub fn run_in_process_in<I, S>(&self, cwd: &Path, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_with_env(cwd, args, &[])
    }

    /// Runs `ord` in-process in the harness's working directory with isolated
    /// thread-local environment and captured stdout/stderr.
    pub fn run_in_process<I, S>(&self, args: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_in(&self.work(), args)
    }

    /// Runs `ord` in-process in the harness's working directory with isolated
    /// thread-local environment, injected in-memory standard input, and
    /// captured stdout/stderr.
    pub fn run_in_process_with_stdin<I, S>(&self, args: I, stdin: &[u8]) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_inner(&self.work(), args, &[], Some(stdin))
    }

    /// Runs `ord` in-process in `cwd` with the harness's isolated thread-local
    /// environment plus per-call `(key, Some(val) | None)` overrides.
    pub fn run_in_process_with_env<I, S>(
        &self,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.run_in_process_inner(cwd, args, extra_env, None)
    }

    fn run_in_process_inner<I, S>(
        &self,
        cwd: &Path,
        args: I,
        extra_env: &[(&str, Option<&OsStr>)],
        stdin: Option<&[u8]>,
    ) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut guard = pqvcs_cli::test_env::EnvGuard::new();
        guard.remove(DEVICE_KEY_DIR_VAR);
        guard.set(LEGACY_DEVICE_KEY_DIR_VAR, self.key_dir());
        guard.set("PQVCS_SIGN_KEY_DIR", self.sign_key_dir());
        guard.set("ORD_CONFIG_HOME", self.dir().join("config-home"));
        guard.remove("ORD_AGENT_RUN");
        guard.remove("ORD_AGENT_KEY");
        for (name, value) in extra_env {
            match value {
                Some(v) => guard.set(name, v),
                None => guard.remove(name),
            }
        }
        let result = match stdin {
            Some(bytes) => pqvcs_cli::run_in_process_with_stdin(cwd, args, bytes),
            None => pqvcs_cli::run_in_process(cwd, args),
        };
        drop(guard);
        in_process_to_output(result)
    }
}

/// Runs `ord` in-process in `cwd` with per-call thread-local [`EnvGuard`]
/// overrides (`(key, Some(val) | None)`) and captured stdout/stderr.
///
/// Suitable for [`TestDir`]-based tests (such as offline `proof verify`
/// invocations) that do not require an [`OrdHarness`].
pub fn run_in_process_with_env<I, S>(
    cwd: &Path,
    args: I,
    extra_env: &[(&str, Option<&OsStr>)],
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut guard = pqvcs_cli::test_env::EnvGuard::new();
    guard.remove("ORD_AGENT_RUN");
    guard.remove("ORD_AGENT_KEY");
    for (name, value) in extra_env {
        match value {
            Some(v) => guard.set(name, v),
            None => guard.remove(name),
        }
    }
    let result = pqvcs_cli::run_in_process(cwd, args);
    drop(guard);
    in_process_to_output(result)
}

/// Runs `ord` in-process in `cwd` with captured stdout/stderr and no extra
/// environment overrides.
pub fn run_in_process_in<I, S>(cwd: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    run_in_process_with_env(cwd, args, &[])
}

/// `path` with symlinks resolved and any Windows verbatim prefix stripped,
/// falling back to `path` when it cannot be canonicalized.
fn canonical_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path)
        .map(|canonical| {
            pqvcs_cli_core::helpers::strip_windows_verbatim_prefix(&canonical).into_owned()
        })
        .unwrap_or_else(|_| path.to_path_buf())
}

fn in_process_to_output(result: pqvcs_cli::InProcessOutput) -> Output {
    #[cfg(unix)]
    let status = {
        use std::os::unix::process::ExitStatusExt;
        std::process::ExitStatus::from_raw((result.exit_code & 0xff) << 8)
    };
    #[cfg(windows)]
    let status = {
        use std::os::windows::process::ExitStatusExt;
        std::process::ExitStatus::from_raw(result.exit_code as u32)
    };
    Output {
        status,
        stdout: result.stdout,
        stderr: result.stderr,
    }
}

/// Asserts that `output` succeeded for `program` with `args` and returns its
/// stdout bytes.
pub fn checked<S: std::fmt::Debug>(output: Output, program: &str, args: &[S]) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{program} {args:?}: {:?}; stdout: {}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

/// Asserts that `output` succeeded for `args` and returns its stdout bytes.
pub fn checked_args<S: std::fmt::Debug>(output: Output, args: &[S]) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{args:?} failed: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output.stdout
}

/// Asserts that `output` succeeded for `action` and returns its stdout bytes.
pub fn checked_action(output: Output, action: &str) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{action}: status {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Asserts that `output` succeeded for `action`.
pub fn assert_checked_action(output: &Output, action: &str) {
    assert!(
        output.status.success(),
        "{action}: status {:?}, stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Asserts that `out` exited with code 0 and returns `out`.
pub fn ok_output(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Asserts that `out` exited with code 0 for `command`, reporting stdout and stderr on failure.
pub fn run_ok(out: Output, command: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Lossily decodes `out.stdout` into an owned `String`.
pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Lossily decodes `out.stderr` into an owned `String`.
pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Lossily decodes `bytes` into an owned `String`.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decodes UTF-8 `bytes` and trims leading and trailing whitespace.
pub fn trimmed_text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_owned()
}

/// Loads and decodes a canonical object `T` from `repo`'s store.
pub fn load<T: Canonical>(repo: &Repo, id: &ObjectId) -> T {
    T::decode(&repo.store().get(id).unwrap()).unwrap()
}

/// Loads and decodes a [`View`] from `repo`'s store.
pub fn load_view(repo: &Repo, id: &ObjectId) -> View {
    load(repo, id)
}

/// Loads and decodes a [`Change`] from `repo`'s store.
pub fn load_change(repo: &Repo, id: &ObjectId) -> Change {
    load(repo, id)
}

/// Loads and decodes the current [`View`] from `idx`.
pub fn current_view(repo: &Repo, idx: &OpIndex) -> View {
    load_view(repo, idx.current_view().unwrap())
}

/// Reads `ord.work().join(name)` as raw bytes.
pub fn read_work(ord: &OrdHarness, name: &str) -> Vec<u8> {
    std::fs::read(ord.work().join(name)).unwrap()
}

/// Returns the sequence of `op_type` values recorded in `ord`'s Operation_Log.
pub fn op_types(ord: &OrdHarness) -> Vec<u64> {
    inspect_read_only(ord, |_, idx| {
        idx.ops().iter().map(|op| op.op_type).collect()
    })
}

/// Builds an [`Signer::Agent`] signed by `device` using a caller-supplied
/// `key`, `run`, and `workload`. When `publish` is `true`, publishes the
/// delegation to `repo` via [`publish_delegation`]; when `false`, leaves the
/// repository untouched.
pub fn agent_signer_with_key(
    repo: &Repo,
    device: &Signer,
    key: KeyPair,
    run: [u8; 16],
    workload: &[u8],
    publish: bool,
) -> Signer {
    let Signer::Device(device_key) = device else {
        panic!("expected device signer");
    };
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: key.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let delegation = SignedRecord::sign(&delegation, device_key, repo.config().profile).unwrap();
    if publish {
        publish_delegation(repo, &run, &delegation, device_key.public()).unwrap();
    }
    let delegation_id = delegation.entry_id(repo.config().hash);
    Signer::Agent {
        key,
        delegation,
        delegation_id,
        run,
    }
}

/// Generates a fresh agent key and builds an [`Signer::Agent`] signed by
/// `device` with explicit `workload` and `publish` parameters.
pub fn agent_signer(
    repo: &Repo,
    device: &Signer,
    run: [u8; 16],
    workload: &[u8],
    publish: bool,
) -> Signer {
    let key = KeyPair::generate(repo.config().profile).unwrap();
    agent_signer_with_key(repo, device, key, run, workload, publish)
}

/// Opens the isolated file [`KeyStore`] for `ord`, ensuring Unix `0o700` permissions.
pub fn key_store(ord: &OrdHarness) -> KeyStore {
    let dir = ord.key_dir();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    KeyStore::file(dir)
}

fn init_repo_inner(ord: &OrdHarness, take_snapshot: bool) {
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    let tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let revision = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(revision.clone(), Vec::new()).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::INIT,
        &view,
        std::slice::from_ref(&revision),
        None,
    )
    .unwrap();
    if take_snapshot {
        snapshot_with(&repo, &mut idx, &signer, &[]).unwrap();
    }
    drop(idx);
    drop(repo);
}

/// Initializes a repository in `ord.work()` and records its `INIT` Operation.
pub fn init_repo(ord: &OrdHarness) {
    init_repo_inner(ord, false);
}

/// Initializes a repository in `ord.work()`, records its `INIT` Operation, and
/// takes an initial snapshot.
pub fn init_repo_with_snapshot(ord: &OrdHarness) {
    init_repo_inner(ord, true);
}

/// Opens the repository under a write lock with its [`OpIndex`] and device
/// [`Signer`], passing all three to `f`.
pub fn with_write_repo<T>(
    ord: &OrdHarness,
    f: impl FnOnce(&Repo, &mut OpIndex, &Signer) -> T,
) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let keys = key_store(ord);
    let signer = device_signer(&repo, &keys, &mut Vec::new()).unwrap();
    f(&repo, &mut idx, &signer)
}

/// Writes `bytes` to `ord.work().join(name)`, creating any missing parent directories.
pub fn write_work(ord: &OrdHarness, name: &str, bytes: &[u8]) {
    let path = ord.work().join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
}

/// Toggles `case_insensitive` in `ord.work()/.ord/config`.
pub fn set_case_insensitive(ord: &OrdHarness, ci: bool) {
    let path = ord.work().join(".ord/config");
    let text = std::fs::read_to_string(&path).unwrap();
    let updated = if ci {
        text.replace("case_insensitive = false", "case_insensitive = true")
    } else {
        text.replace("case_insensitive = true", "case_insensitive = false")
    };
    std::fs::write(path, updated).unwrap();
}

/// Joins a byte-slice directory `prefix` and entry `name` with `/`.
pub fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if !prefix.is_empty() {
        out.extend_from_slice(prefix);
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

/// Opens the repository and its [`OpIndex`] (with normal recovery) under a read
/// lock and passes both to `f`.
pub fn inspect<T>(ord: &OrdHarness, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    f(&repo, &idx)
}

/// Opens the repository and its [`OpIndex`] in read-only mode under a read lock
/// and passes both to `f`.
pub fn inspect_read_only<T>(ord: &OrdHarness, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    f(&repo, &idx)
}

/// Opens the repository and its [`OpIndex`] in read-only mode under a read
/// lock, asserting there are no unrecovered tail bytes, and passes both to `f`.
pub fn inspect_read_only_clean<T>(ord: &OrdHarness, f: impl FnOnce(&Repo, &OpIndex) -> T) -> T {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(report.unrecovered_tail_bytes, 0);
    f(&repo, &idx)
}

/// Builds an in-process [`pqvcs_cli::commands::RunContext`] for `ord` pointing
/// at `ord.work()` and `ord.key_dir()` with device-only signing.
pub(crate) fn run_context(ord: &OrdHarness) -> pqvcs_cli::commands::RunContext {
    ord.run_context()
}

/// Builds an in-process [`pqvcs_cli::commands::RunContext`] for `ord` whose
/// `child_dir()` is `Some(ord.work())`, matching `ord -C <work>` for `ord agent`.
pub(crate) fn run_context_with_child_dir(ord: &OrdHarness) -> pqvcs_cli::commands::RunContext {
    pqvcs_cli::commands::RunContext::resolve_from(&ord.work(), &[PathBuf::from(".")], None)
        .unwrap()
        .with_key_store_dir(ord.key_dir())
        .without_agent_credentials()
}
