//! Low-level test helpers for `pqvcs-cli-fault-tests`.
//!
//! Keeps `fault_integration` decoupled from `pqvcs-cli`, `pqvcs-cli-engine`,
//! `pqvcs-cli-inspect`, and `pqvcs-cli-test-support` so Pass 2 Clippy only
//! checks `pqvcs-cli-wc`, `pqvcs-cli-git`, and this test target.

#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, OnceLock};

use pqvcs_cli_core::keys::Signer;
use pqvcs_cli_core::ops::{record, OpIndex};
use pqvcs_cli_core::repo::{LockMode, Repo};
use pqvcs_cli_core::test_tmp::{executable_root, temp_root};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

static COUNTER: AtomicU64 = AtomicU64::new(0);
static SHARED_KEYS: LazyLock<OrdHarness> = LazyLock::new(|| OrdHarness::key_holder("shared-keys"));
static RESOLVED_GIT: LazyLock<PathBuf> = LazyLock::new(|| {
    let path =
        pqvcs_cli_git::git::binary::find_on_path().expect("Git executable not found on PATH");
    if path.is_absolute() {
        path
    } else {
        std::path::absolute(&path).unwrap_or(path)
    }
});
static ORD_FAULT_BINARY: OnceLock<PathBuf> = OnceLock::new();

/// Deterministic SplitMix64 PRNG matching `pqvcs-cli-test-support`.
#[derive(Clone, Copy)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.below(den) < num
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

/// A unique temporary directory removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    fn alloc_path(root: PathBuf, name: &str) -> PathBuf {
        pqvcs_cli_git::register_bridge_provider();
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = root.join(format!("pqvcs-fault-{name}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    pub fn new(name: &str) -> Self {
        let p = Self::alloc_path(temp_root(), name);
        if fs::create_dir_all(&p).is_ok() {
            return Self(p);
        }
        let p = Self::alloc_path(executable_root(), name);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn shared_keys() -> &'static OrdHarness {
    &SHARED_KEYS
}

/// Isolated test environment for `ord-fault` and Git commands.
pub struct OrdHarness {
    dir: TestDir,
    keys: Option<(PathBuf, PathBuf)>,
}

impl OrdHarness {
    pub fn new(name: &str) -> Self {
        let dir = TestDir::new(name);
        for sub in ["device-keys", "sign-keys", "work"] {
            let path = dir.path().join(sub);
            fs::create_dir_all(&path).unwrap();
            #[cfg(unix)]
            if sub != "work" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self { dir, keys: None }
    }

    pub fn key_holder(name: &str) -> Self {
        let holder = Self::new(name);
        key_store(&holder)
            .load_or_create(
                device_entry_name(default_composite_algorithm()),
                Profile::Default,
            )
            .expect("create shared device key");
        holder
    }

    pub fn sharing_keys(name: &str, holder: &OrdHarness) -> Self {
        let dir = TestDir::new(name);
        fs::create_dir_all(dir.path().join("work")).unwrap();
        Self {
            dir,
            keys: Some((holder.key_dir(), holder.sign_key_dir())),
        }
    }

    pub fn shared(name: &str) -> Self {
        Self::sharing_keys(name, shared_keys())
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub fn work(&self) -> PathBuf {
        self.dir().join("work")
    }

    pub fn key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((device, _)) => device.clone(),
            None => self.dir().join("device-keys"),
        }
    }

    pub fn sign_key_dir(&self) -> PathBuf {
        match &self.keys {
            Some((_, sign)) => sign.clone(),
            None => self.dir().join("sign-keys"),
        }
    }

    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(ord_fault_binary());
        cmd.args(args)
            .current_dir(self.work())
            .env("PQVCS_KEY_DIR", self.key_dir())
            .env("PQVCS_SIGN_KEY_DIR", self.sign_key_dir())
            .env("ORD_CONFIG_HOME", self.dir().join("config-home"))
            .env_remove("ORD_AGENT_RUN")
            .env_remove("ORD_AGENT_KEY");
        cmd
    }
}

pub fn key_store(ord: &OrdHarness) -> KeyStore {
    KeyStore::file(ord.key_dir())
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn target_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    if let Some(deps_dir) = exe.parent()
        && deps_dir.file_name().is_some_and(|name| name == "deps")
        && let Some(profile_dir) = deps_dir.parent()
    {
        return profile_dir.to_path_buf();
    }
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.file_name().is_some_and(|name| name == "debug") {
            return ancestor.to_path_buf();
        }
    }
    workspace_root().join("target/debug")
}

/// Resolves the `ord-fault` binary for subprocess fault tests.
///
/// Honors `ORD_FAULT_BIN` when explicitly provided by CI or scripts, then
/// checks `<target-profile-dir>/ord-fault[.exe]` (populated by nextest
/// archives or prior builds), and finally builds `ord-fault` on demand so
/// direct `cargo test` / `cargo nextest run -p pqvcs-cli-fault-tests` works
/// out of the box.
pub fn ord_fault_binary() -> &'static Path {
    ORD_FAULT_BINARY
        .get_or_init(|| {
            if let Some(explicit) = std::env::var_os("ORD_FAULT_BIN")
                && !explicit.is_empty()
            {
                let path = PathBuf::from(explicit);
                assert!(
                    path.is_file(),
                    "ORD_FAULT_BIN does not point to a file: {}",
                    path.display()
                );
                return path;
            }
            let filename = if cfg!(windows) {
                "ord-fault.exe"
            } else {
                "ord-fault"
            };
            let candidate = target_profile_dir().join(filename);
            if candidate.is_file() {
                return candidate;
            }
            let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
            let status = Command::new(cargo)
                .args([
                    "build",
                    "--locked",
                    "-p",
                    "pqvcs-cli",
                    "--bin",
                    "ord-fault",
                    "--features",
                    "fault-injection",
                ])
                .current_dir(workspace_root())
                .status()
                .expect("invoke cargo build for ord-fault");
            assert!(
                status.success(),
                "cargo build --locked -p pqvcs-cli --bin ord-fault --features fault-injection failed"
            );
            assert!(
                candidate.is_file(),
                "ord-fault binary is missing at {}",
                candidate.display()
            );
            candidate
        })
        .as_path()
}

pub fn isolate_git(command: &mut Command, ord: &OrdHarness) {
    command
        .env("HOME", ord.dir())
        .env("USERPROFILE", ord.dir())
        .env("XDG_CONFIG_HOME", ord.dir().join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("LC_ALL", "C")
        .env("GIT_AUTHOR_NAME", "Ord Test Author")
        .env("GIT_AUTHOR_EMAIL", "author@ord.invalid")
        .env("GIT_COMMITTER_NAME", "Ord Test Committer")
        .env("GIT_COMMITTER_EMAIL", "committer@ord.invalid");
    for variable in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
        "GIT_REPLACE_REF_BASE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_DEFAULT_HASH",
        "GIT_DEFAULT_REF_FORMAT",
        "GIT_TEMPLATE_DIR",
        "ORD_AGENT_KEY",
        "ORD_AGENT_RUN",
        "ORD_TEST_INDEX_RETRY_MS",
    ] {
        command.env_remove(variable);
    }
}

pub fn git_executable() -> &'static Path {
    RESOLVED_GIT.as_path()
}

pub fn git(ord: &OrdHarness, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Output {
    let mut command = Command::new(git_executable());
    command.current_dir(ord.work()).args(args);
    isolate_git(&mut command, ord);
    command.output().expect("run Git in the scratch repository")
}

pub fn checked(out: Output, program: &str, args: &[&str]) -> Vec<u8> {
    assert!(
        out.status.success(),
        "{program} {args:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

pub fn git_ok(ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    checked(git(ord, args), "git", args)
}

pub fn git_text(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args))
        .unwrap()
        .trim()
        .to_owned()
}

pub fn ord_command(ord: &OrdHarness, args: &[&str]) -> Command {
    let mut command = ord.command(args);
    isolate_git(&mut command, ord);
    command.env_remove("ORD_GIT");
    command
}

pub fn ok(mut command: Command) -> Output {
    let out = command.output().unwrap();
    assert!(out.status.success(), "{command:?}: {out:?}");
    out
}

pub fn ord_ok(ord: &OrdHarness, args: &[&str]) {
    let mut command = ord_command(ord, args);
    checked(command.output().unwrap(), "ord-fault", args);
}

const DISABLE_AUTO_MAINTENANCE_AND_GC: &str = "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n";

pub fn init_git_on_branch(ord: &OrdHarness, branch: &str) {
    let args = ["init", "--quiet", "--template=", "-b", branch];
    let out = git(ord, args);
    assert!(out.status.success(), "git {args:?}: {out:?}");
    OpenOptions::new()
        .append(true)
        .open(ord.work().join(".git/config"))
        .expect("open scratch .git/config")
        .write_all(DISABLE_AUTO_MAINTENANCE_AND_GC.as_bytes())
        .expect("append scratch .git/config");
}

pub fn init_git(ord: &OrdHarness, autocrlf: &str) {
    init_git_on_branch(ord, "main");
    OpenOptions::new()
        .append(true)
        .open(ord.work().join(".git/config"))
        .expect("open scratch .git/config")
        .write_all(format!("\n[core]\n\tautocrlf = {autocrlf}\n").as_bytes())
        .expect("append autocrlf to scratch .git/config");
}

fn copy_dir_linking_objects(src: &Path, dst: &Path) {
    fn walk(src: &Path, dst: &Path, link_files: bool) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let from = entry.path();
            let to = dst.join(&name);
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                let child_link = link_files || name == "objects";
                walk(&from, &to, child_link);
            } else if ft.is_file() {
                if link_files && fs::hard_link(&from, &to).is_ok() {
                    continue;
                }
                fs::copy(&from, &to).unwrap();
            }
        }
    }
    walk(src, dst, false);
}

/// Pre-initialized repository directory copied per test case.
pub struct RepoTemplate {
    ord: OrdHarness,
}

impl RepoTemplate {
    pub fn new(name: &str, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::new(name);
        init(&ord);
        Self { ord }
    }

    pub fn sharing_keys(name: &str, keys: &OrdHarness, init: impl FnOnce(&OrdHarness)) -> Self {
        let ord = OrdHarness::sharing_keys(name, keys);
        init(&ord);
        Self { ord }
    }

    pub fn instantiate(&self, name: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, &self.ord);
        copy_dir_linking_objects(&self.ord.work(), &ord.work());
        ord
    }
}

pub fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if !prefix.is_empty() {
        out.extend_from_slice(prefix);
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

pub fn cases(default: u32) -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&count| count > 0)
        .map_or(default, |count| count.min(default))
}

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

pub fn shard_offset(module: &str) -> usize {
    match module {
        "backend_prop_git_crash" => 0,
        "prop_checkout_safety" => 4,
        other => panic!("unknown fault_integration sharded module: {other}"),
    }
}

fn workers() -> usize {
    if let Some(override_count) = std::env::var_os("ORD_TEST_WORKERS")
        .and_then(|raw| raw.to_str().map(str::to_owned))
        .and_then(|text| text.trim().parse::<usize>().ok())
        .filter(|&count| count > 0)
    {
        return override_count;
    }
    if std::env::var_os("NEXTEST").is_some_and(|value| !value.is_empty()) {
        return 1;
    }
    std::thread::available_parallelism()
        .map(|n| n.get().min(8))
        .unwrap_or(4)
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic".to_string())
}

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

/// Low-level `op_type::SAVE` helper using `pqvcs-cli-core::ops::record`.
///
/// Records a described save change on `main` and opens a fresh working-copy
/// change whose parent is the saved revision, matching `ord save` on the
/// single-branch repositories constructed by `backend_prop_git_crash`.
pub fn record_save_commit(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &Signer,
    view: &View,
    base_revision: &ObjectId,
    current: &Change,
    description: &[u8],
) {
    let now = SystemClock.now();
    let store = repo.store();
    let described_change = Change {
        id: current.id,
        parents: current.parents.clone(),
        predecessors: vec![base_revision.clone()],
        tree: current.tree.clone(),
        description: description.to_vec(),
        time: now,
    };
    let described = store.put(&described_change.encode().unwrap()).unwrap();
    let next_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![described.clone()],
        predecessors: Vec::new(),
        tree: current.tree.clone(),
        description: Vec::new(),
        time: now,
    };
    let next = store.put(&next_change.encode().unwrap()).unwrap();
    let mut branches: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .filter(|(name, _)| name.as_slice() != b"main")
        .cloned()
        .collect();
    branches.push((b"main".to_vec(), described.clone()));
    branches.sort_by(|a, b| a.0.cmp(&b.0));
    let next_view = View::new(next.clone(), branches).unwrap();
    record(
        repo,
        idx,
        signer,
        op_type::SAVE,
        &next_view,
        &[described, next],
        None,
    )
    .unwrap();
}

/// Verifies the repository's operation log tail, signed records, and reachable
/// change/tree objects in-process without depending on `pqvcs-cli-inspect`.
pub fn verify_repo_in_process(ord: &OrdHarness, seed: u64) {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, report) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(
        report.unrecovered_tail_bytes, 0,
        "seed {seed:#x}: unexpected unrecovered operation log tail"
    );
    let store = repo.store();
    for stored in idx.read_all_records().unwrap() {
        let op = stored
            .to_signed::<LocalOperationRecord>()
            .unwrap()
            .decode_record()
            .unwrap();
        let Some(view_id) = op.outputs.first() else {
            continue;
        };
        let view = View::decode(&store.get(view_id).unwrap()).unwrap();
        let wc = Change::decode(&store.get(&view.working_copy).unwrap()).unwrap();
        verify_tree_reachable(store, &wc.tree);
        for (_, branch_rev) in view.branches() {
            let ch = Change::decode(&store.get(branch_rev).unwrap()).unwrap();
            verify_tree_reachable(store, &ch.tree);
        }
    }
}

fn verify_tree_reachable(store: &dyn ObjectStore, tree_id: &ObjectId) {
    let tree = Tree::decode(&store.get(tree_id).unwrap()).unwrap();
    for entry in tree.entries() {
        match entry.kind {
            EntryKind::Directory => verify_tree_reachable(store, &entry.target),
            EntryKind::File | EntryKind::Executable | EntryKind::Symlink => {
                let _ = store.get(&entry.target).unwrap();
            }
            EntryKind::Conflict | EntryKind::Submodule => {}
        }
    }
}
