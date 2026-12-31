//! Property 10: Snapshot and checkout round trip.
//!
//! Requirements 8.2, 8.3, 8.4, 8.6, 8.7, 9.1, 9.9.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{OpIndex, PendingOp};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::wc::checkout::{execute_transaction, marker_path, CheckoutReport, CheckoutTx};
use pqvcs_cli::wc::portable::windows_name_problem;
use pqvcs_cli::wc::scan::snapshot_with;
use pqvcs_cli::wc::state;
use pqvcs_kernel::chunk::{read_file, CHUNK_THRESHOLD};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, View};
use pqvcs_kernel::object::{check_object, ObjectKind};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::RngSeed;

use pqvcs_cli_test_support::{fixture::copy_dir_linking_objects, git::RepoTemplate, TestDir};

/// A file entry without directories: its kind and bytes (a symlink's bytes are
/// its target). Paths are `/`-separated bytes, as in the Tree format.
type LogicalTree = BTreeMap<Vec<u8>, (EntryKind, Vec<u8>)>;

#[derive(Debug, Clone)]
enum DataSpec {
    File {
        size: usize,
        seed: u64,
        executable: bool,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone)]
struct GeneratedFile {
    path: String,
    data: DataSpec,
}

#[derive(Debug, Clone, Copy)]
enum MutationSpec {
    Edit { index: usize, seed: u64 },
    Remove { index: usize },
    Add { seed: u64 },
}

#[derive(Debug, Clone)]
struct RoundtripCase {
    files: Vec<GeneratedFile>,
    empty_dirs: Vec<String>,
    mutation: MutationSpec,
    /// Every generated file's bytes also carry their own seed. This one is in
    /// the case itself so a failing proptest value always prints a seed.
    seed: u64,
}

const NAME_BYTES: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
const BACKDATE_EPOCH_SECS: u64 = 1_600_000_000;

fn chunk_threshold() -> usize {
    usize::try_from(CHUNK_THRESHOLD).unwrap()
}

fn generated_component_is_portable(name: &str) -> bool {
    windows_name_problem(name.as_bytes()).is_none()
}

fn component() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(NAME_BYTES.to_vec()), 1..9)
        .prop_map(|bytes| format!("n{}", String::from_utf8(bytes).unwrap()))
        .prop_filter("Windows-invalid generated component", |name| {
            generated_component_is_portable(name)
        })
}

fn rel_path() -> impl Strategy<Value = String> {
    prop::collection::vec(component(), 1..5).prop_map(|parts| parts.join("/"))
}

fn file_spec(size: impl Strategy<Value = usize>) -> impl Strategy<Value = DataSpec> {
    (size, any::<u64>(), any::<bool>()).prop_map(|(size, seed, executable)| DataSpec::File {
        size,
        seed,
        executable,
    })
}

fn small_data() -> impl Strategy<Value = DataSpec> {
    prop_oneof![
        2 => file_spec(Just(0usize)),
        5 => file_spec(1usize..=8192),
        1 => file_spec(8193usize..=65536),
        2 => component().prop_map(|target| DataSpec::Symlink { target }),
    ]
}

fn large_data() -> impl Strategy<Value = DataSpec> {
    let mib = chunk_threshold();
    let varied = vec![mib + 4096, 2 * mib];
    file_spec(prop_oneof![
        6 => 1usize..=8192,
        1 => Just(mib - 1),
        2 => Just(mib),
        2 => Just(mib + 1),
        1 => prop::sample::select(varied),
    ])
}

fn mutation() -> impl Strategy<Value = MutationSpec> {
    prop_oneof![
        2 => (any::<usize>(), any::<u64>())
            .prop_map(|(index, seed)| MutationSpec::Edit { index, seed }),
        2 => any::<usize>().prop_map(|index| MutationSpec::Remove { index }),
        1 => any::<u64>().prop_map(|seed| MutationSpec::Add { seed }),
    ]
}

fn path_is_prefix(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn paths_conflict(a: &str, b: &str) -> bool {
    a == b || path_is_prefix(a, b) || path_is_prefix(b, a)
}

fn remove_conflicting(files: &mut BTreeMap<String, DataSpec>, path: &str) {
    let conflicting: Vec<String> = files
        .keys()
        .filter(|p| paths_conflict(p, path))
        .cloned()
        .collect();
    for p in conflicting {
        files.remove(&p);
    }
}

/// One tree: a boundary-crossing showcase file plus smaller files, with no
/// path both at and below another file.
fn roundtrip_case() -> impl Strategy<Value = RoundtripCase> {
    (
        prop::collection::vec((rel_path(), small_data()), 0..8),
        rel_path(),
        large_data(),
        prop::collection::vec(rel_path(), 0..4),
        mutation(),
        any::<u64>(),
    )
        .prop_map(
            |(small, showcase_path, showcase_data, empty_dirs, mutation, seed)| {
                let mut files = BTreeMap::<String, DataSpec>::new();
                for (path, data) in small {
                    if files.keys().any(|p| paths_conflict(p, &path)) {
                        continue;
                    }
                    files.insert(path, data);
                }
                // The showcase always survives, so every case has a large or
                // boundary-sized regular file to mutate or remove.
                remove_conflicting(&mut files, &showcase_path);
                files.insert(showcase_path, showcase_data);
                let empty_dirs = empty_dirs
                    .into_iter()
                    .filter(|dir| !files.keys().any(|path| paths_conflict(path, dir)))
                    .collect();
                RoundtripCase {
                    files: files
                        .into_iter()
                        .map(|(path, data)| GeneratedFile { path, data })
                        .collect(),
                    empty_dirs,
                    mutation,
                    seed,
                }
            },
        )
}

/// Expands a seed into bytes (xorshift64), so the proptest value stays small
/// even when the file is megabytes long.
fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    if x == 0 {
        x = 0x6a09_e667_f3bc_c909;
    }
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn disk_path(root: &Path, path: &str) -> PathBuf {
    path.split('/').fold(root.to_path_buf(), |p, c| p.join(c))
}

#[cfg(unix)]
fn make_symlink(target: &str, path: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, path)
}

#[cfg(windows)]
fn make_symlink(target: &str, path: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_file(target, path)
}

#[cfg(not(any(unix, windows)))]
fn make_symlink(_target: &str, _path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "symlinks unsupported",
    ))
}

fn symlink_unsupported(e: &io::Error) -> bool {
    if cfg!(windows) {
        // ERROR_ACCESS_DENIED or ERROR_PRIVILEGE_NOT_HELD.
        matches!(e.raw_os_error(), Some(5) | Some(1314))
    } else {
        cfg!(not(any(unix, windows)))
    }
}

#[cfg(unix)]
fn set_initial_mode(file: &fs::File, executable: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if executable { 0o755 } else { 0o644 };
    file.set_permissions(fs::Permissions::from_mode(mode))
        .unwrap();
}

#[cfg(not(unix))]
fn set_initial_mode(_file: &fs::File, _executable: bool) {}

#[cfg(unix)]
fn owner_execute(m: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn owner_execute(_m: &Metadata) -> bool {
    false
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().to_vec()
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Vec<u8> {
    s.to_string_lossy().as_bytes().to_vec()
}

fn backdate_file(file: &fs::File) {
    let times = fs::FileTimes::new().set_modified(
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(BACKDATE_EPOCH_SECS),
    );
    file.set_times(times).unwrap();
}

/// Backdates regular files written by Checkout and updates WC_State metadata so
/// subsequent scans exercise the WC_State fast path instead of rehashing.
fn backdate_checked_out_files(repo: &Repo, wc_state: Option<state::WcState>, written: &[Vec<u8>]) {
    if written.is_empty() {
        return;
    }
    let mut wc = wc_state.unwrap_or_else(|| state::WcState::load(repo).unwrap());
    let mut min_written_ns = 0u64;
    let mut updated = false;
    for path in written {
        let Some(rec) = wc.records.get_mut(path).filter(|r| {
            matches!(
                r.state,
                state::PathState::Normal(state::Entry {
                    kind: EntryKind::File | EntryKind::Executable,
                    ..
                }) | state::PathState::SymlinkAsFile { .. }
            )
        }) else {
            continue;
        };
        let text = std::str::from_utf8(path).unwrap();
        let abs = disk_path(repo.root(), text);
        let handle = fs::OpenOptions::new().write(true).open(&abs).unwrap();
        backdate_file(&handle);
        let meta = handle.metadata().unwrap();
        drop(handle);
        let mtime = state::mtime_ns(&meta);
        let fp = state::fingerprint_of_metadata(&meta).or_else(|| state::fingerprint_of_path(&abs));
        rec.mtime_ns = mtime;
        rec.fingerprint = fp;
        let mut needed = mtime.saturating_add(state::FAST_PATH_MARGIN_NS);
        if let Some(state::WcFingerprint::Unix { ctime_ns, .. }) = fp {
            needed = needed.max(ctime_ns.saturating_add(state::FINGERPRINT_FAST_PATH_MARGIN_NS));
        }
        min_written_ns = min_written_ns.max(needed);
        let candidate_ms = wc.written_ms.max(needed.div_ceil(1_000_000));
        assert!(
            state::WcState::is_fresh_at(candidate_ms, rec, meta.len(), mtime, fp),
            "backdated checkout record for {text} missed WC_State fast path"
        );
        updated = true;
    }
    if updated {
        wc.written_ms = wc.written_ms.max(min_written_ns.div_ceil(1_000_000));
        wc.save(repo).unwrap();
    }
}

/// Writes the generated working copy and returns the logical tree the scan
/// should record. On platforms without symlink privilege the symlink entries
/// are omitted: those symlinks are outside what the platform allows.
fn write_working_copy(root: &Path, case: &RoundtripCase) -> LogicalTree {
    let mut expected = LogicalTree::new();
    for file in &case.files {
        let abs = disk_path(root, &file.path);
        fs::create_dir_all(abs.parent().unwrap()).unwrap();
        match &file.data {
            DataSpec::File {
                size,
                seed,
                executable,
            } => {
                let bytes = content(*seed, *size);
                let mut handle = fs::File::create(&abs).unwrap();
                handle.write_all(&bytes).unwrap();
                set_initial_mode(&handle, *executable);
                // Keep input files outside WC_State's freshness margin.
                backdate_file(&handle);
                let kind = if cfg!(unix) && *executable {
                    EntryKind::Executable
                } else {
                    EntryKind::File
                };
                expected.insert(file.path.as_bytes().to_vec(), (kind, bytes));
            }
            DataSpec::Symlink { target } => match make_symlink(target, &abs) {
                Ok(()) => {
                    expected.insert(
                        file.path.as_bytes().to_vec(),
                        (EntryKind::Symlink, target.as_bytes().to_vec()),
                    );
                }
                Err(e) if symlink_unsupported(&e) => {}
                Err(e) => panic!("create symlink {}: {e}", file.path),
            },
        }
    }
    for dir in &case.empty_dirs {
        fs::create_dir_all(disk_path(root, dir)).unwrap();
    }
    expected
}

fn clear_working_copy(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() == OsStr::new(".ord") {
            continue;
        }
        let path = entry.path();
        let ft = fs::symlink_metadata(&path).unwrap().file_type();
        if ft.is_dir() && !ft.is_symlink() {
            fs::remove_dir_all(&path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
    }
}

struct Fixture<'a> {
    _dir: Option<TestDir>,
    repo: Repo,
    idx: OpIndex,
    device: &'a Signer,
}

fn commit_tx(
    f: &mut Fixture<'_>,
    (from, to): (&ObjectId, &ObjectId),
    init: Option<&[u8]>,
    skip_checkout: bool,
) -> (CheckoutReport, Option<state::WcState>) {
    let batch = f.repo.store().batch();
    let (op_type, predecessors) = if let Some(bytes) = init {
        batch.put(bytes).unwrap();
        (op_type::INIT, vec![])
    } else {
        let id = f.idx.current_view().unwrap();
        let wc = View::decode(&f.repo.store().get(id).unwrap()).unwrap();
        (op_type::RESTORE, vec![wc.working_copy])
    };
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors,
        tree: to.clone(),
        description: b"round-trip fixture".to_vec(),
        time: 0,
    };
    let rev = batch.put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    batch.put(&view.encode().unwrap()).unwrap();
    let op = PendingOp {
        op_type,
        view: &view,
        created: std::slice::from_ref(&rev),
        second_input: None,
    };
    let tx = CheckoutTx {
        from,
        to,
        ops: std::slice::from_ref(&op),
        batch: Some(batch),
        wc_state: None,
        cached_trees: None,
        head_transition: None,
        skip_checkout,
    };
    let result = execute_transaction(&f.repo, &mut f.idx, f.device, tx).unwrap();
    assert!(skip_checkout || !marker_path(&f.repo).exists());
    (result.report, result.wc_state)
}

fn open_fixture<'a>(_dir: Option<TestDir>, repo: Repo, device: &'a Signer) -> Fixture<'a> {
    let (idx, _) = OpIndex::open(&repo).unwrap();
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}

fn fixture<'a>(name: &str, template: &RepoTemplate, device: &'a Signer) -> Fixture<'a> {
    let dir = TestDir::new(name);
    copy_dir_linking_objects(&template.work().join(".ord"), &dir.path().join(".ord"));
    let repo = Repo::open(dir.path(), LockMode::Write).unwrap();
    open_fixture(Some(dir), repo, device)
}

fn current_tree(f: &Fixture<'_>) -> ObjectId {
    let id = f.idx.current_view().unwrap();
    let view = View::decode(&f.repo.store().get(id).unwrap()).unwrap();
    Change::decode(&f.repo.store().get(&view.working_copy).unwrap())
        .unwrap()
        .tree
}

#[derive(Debug, PartialEq, Eq)]
struct ObservedEntry {
    kind: EntryKind,
    target: ObjectId,
    bytes: Vec<u8>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ObservedTree {
    dirs: BTreeMap<Vec<u8>, ObjectId>,
    files: BTreeMap<Vec<u8>, ObservedEntry>,
}

fn walk_tree(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &mut Vec<u8>,
    visit: &mut impl FnMut(&[u8], EntryKind, &ObjectId),
) {
    for entry in tree.entries() {
        let old_len = prefix.len();
        if !prefix.is_empty() {
            prefix.push(b'/');
        }
        prefix.extend_from_slice(&entry.name);
        visit(prefix, entry.kind, &entry.target);
        if entry.kind == EntryKind::Directory {
            let sub = Tree::decode(&store.get(&entry.target).unwrap()).unwrap();
            walk_tree(store, &sub, prefix, visit);
        }
        prefix.truncate(old_len);
    }
}

fn flatten_tree(store: &dyn ObjectStore, root: &ObjectId) -> ObservedTree {
    let root_tree = Tree::decode(&store.get(root).unwrap()).unwrap();
    let mut out = ObservedTree::default();
    walk_tree(
        store,
        &root_tree,
        &mut Vec::new(),
        &mut |path, kind, target| {
            let target = target.clone();
            if kind == EntryKind::Directory {
                out.dirs.insert(path.to_vec(), target);
            } else {
                let bytes = read_file(store, &target).unwrap();
                let entry = ObservedEntry {
                    kind,
                    target,
                    bytes,
                };
                out.files.insert(path.to_vec(), entry);
            }
        },
    );
    out
}

fn expected_dirs(files: &LogicalTree) -> BTreeSet<Vec<u8>> {
    let mut dirs = BTreeSet::new();
    for path in files.keys() {
        for (i, b) in path.iter().enumerate() {
            if *b == b'/' {
                dirs.insert(path[..i].to_vec());
            }
        }
    }
    dirs
}

fn assert_tree_matches(observed: &ObservedTree, expected: &LogicalTree, empty_dirs: &[Vec<u8>]) {
    assert_eq!(observed.files.len(), expected.len(), "file entry count");
    for (path, entry) in &observed.files {
        let name = String::from_utf8_lossy(path);
        let (exp_kind, exp_bytes) = expected.get(path).unwrap_or_else(|| panic!("extra {name}"));
        assert_eq!(entry.kind, *exp_kind, "kind at {name}");
        assert_eq!(entry.bytes, *exp_bytes, "bytes at {name}");
    }
    let dirs: BTreeSet<Vec<u8>> = observed.dirs.keys().cloned().collect();
    assert_eq!(dirs, expected_dirs(expected), "directory entries");
    for dir in empty_dirs {
        let name = String::from_utf8_lossy(dir);
        assert!(!observed.dirs.contains_key(dir), "empty dir {name}");
    }
}

fn assert_large_files_read_back(store: &dyn ObjectStore, observed: &ObservedTree) -> usize {
    let mut count = 0;
    for (path, entry) in &observed.files {
        if entry.bytes.len() >= chunk_threshold() {
            count += 1;
            let encoded = store.get(&entry.target).unwrap();
            let kind = check_object(&encoded).unwrap();
            let name = String::from_utf8_lossy(path);
            assert_eq!(kind, ObjectKind::FileManifest, "{name} not manifest");
        }
    }
    count
}

fn assert_mutated_tree_matches(
    store: &dyn ObjectStore,
    root: &ObjectId,
    initial: &ObservedTree,
    expected: &LogicalTree,
    mutation_path: &[u8],
) {
    let root_tree = Tree::decode(&store.get(root).unwrap()).unwrap();
    let (mut seen, mut changed) = (BTreeSet::new(), BTreeSet::new());
    walk_tree(
        store,
        &root_tree,
        &mut Vec::new(),
        &mut |path, kind, target| {
            if kind == EntryKind::Directory {
                return;
            }
            let name = String::from_utf8_lossy(path);
            assert!(seen.insert(path.to_vec()), "duplicate path {name}");
            let (exp_kind, exp_bytes) =
                expected.get(path).unwrap_or_else(|| panic!("extra {name}"));
            assert_eq!(kind, *exp_kind, "kind at {name}");
            let prev = initial.files.get(path);
            if path != mutation_path && prev.is_some_and(|p| p.kind == kind && p.target == *target)
            {
                assert_eq!(prev.unwrap().bytes, *exp_bytes, "bytes at {name}");
                return;
            }
            let bytes = read_file(store, target).unwrap();
            assert_eq!(bytes, *exp_bytes, "bytes at {name}");
            if prev.is_none_or(|p| p.kind != kind || p.bytes != bytes) {
                changed.insert(path.to_vec());
            }
        },
    );
    assert_eq!(seen.len(), expected.len(), "mutated Tree missing paths");
    changed.extend(initial.files.keys().filter(|p| !seen.contains(*p)).cloned());
    assert_eq!(
        changed,
        BTreeSet::from([mutation_path.to_vec()]),
        "Snapshot changed more than the mutated path"
    );
}

fn assert_disk_matches(root: &Path, expected: &LogicalTree) {
    for (path, (kind, bytes)) in expected {
        let text = String::from_utf8(path.clone()).unwrap();
        let abs = disk_path(root, &text);
        let meta = fs::symlink_metadata(&abs).unwrap();
        match kind {
            EntryKind::File | EntryKind::Executable => {
                assert!(meta.file_type().is_file(), "{text} is not a file");
                assert_eq!(fs::read(&abs).unwrap(), *bytes, "{text} bytes differ");
                assert_eq!(
                    owner_execute(&meta),
                    *kind == EntryKind::Executable,
                    "{text} execute bit differs"
                );
            }
            EntryKind::Symlink => {
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&abs).unwrap();
                    assert_eq!(
                        os_bytes(target.as_os_str()),
                        *bytes,
                        "{text} target differs"
                    );
                } else {
                    #[cfg(windows)]
                    {
                        assert!(
                            meta.file_type().is_file(),
                            "{text} is neither link nor file"
                        );
                        assert_eq!(
                            fs::read(&abs).unwrap(),
                            *bytes,
                            "{text} fallback bytes differ"
                        );
                    }
                    #[cfg(not(windows))]
                    panic!("{text} is a plain file on a platform with symlinks");
                }
            }
            other => panic!("generated tree has unexpected kind {other:?}"),
        }
    }
}

fn assert_no_checkout_problems(report: &CheckoutReport) {
    assert!(report.rescued.is_empty(), "rescued: {:?}", report.rescued);
    assert!(report.rescues.is_empty(), "rescues: {:?}", report.rescues);
    let u = &report.unmaterialized;
    assert!(u.is_empty(), "unmaterialized: {u:?}");
    assert!(report.pending.is_empty(), "pending: {:?}", report.pending);
    assert!(report.left.is_empty(), "left: {:?}", report.left);
}

fn mutated_bytes(bytes: &[u8], seed: u64) -> Vec<u8> {
    let mut out = bytes.to_vec();
    if out.is_empty() {
        out.push(b'!');
    } else {
        let pos = (seed as usize) % out.len();
        out[pos] ^= (seed as u8).max(1);
    }
    out
}

fn unique_added_path(expected: &LogicalTree) -> String {
    for n in 0usize.. {
        let path = format!("zz-added-{n}");
        if !expected
            .keys()
            .any(|existing| paths_conflict(std::str::from_utf8(existing).unwrap(), &path))
        {
            return path;
        }
    }
    unreachable!()
}

fn apply_mutation(root: &Path, expected: &mut LogicalTree, spec: MutationSpec) -> Vec<u8> {
    let regular: Vec<Vec<u8>> = expected
        .iter()
        .filter(|(_, (kind, _))| matches!(kind, EntryKind::File | EntryKind::Executable))
        .map(|(p, _)| p.clone())
        .collect();
    assert!(!regular.is_empty(), "the showcase file is always regular");
    match spec {
        MutationSpec::Edit { index, seed } => {
            let path = regular[index % regular.len()].clone();
            let text = String::from_utf8(path.clone()).unwrap();
            let (kind, bytes) = expected.get(&path).unwrap().clone();
            let changed = mutated_bytes(&bytes, seed);
            fs::write(disk_path(root, &text), &changed).unwrap();
            expected.insert(path.clone(), (kind, changed));
            path
        }
        MutationSpec::Remove { index } => {
            let path = regular[index % regular.len()].clone();
            let text = String::from_utf8(path.clone()).unwrap();
            fs::remove_file(disk_path(root, &text)).unwrap();
            expected.remove(&path);
            path
        }
        MutationSpec::Add { seed } => {
            let text = unique_added_path(expected);
            let size = 1 + usize::try_from(seed % 4096).unwrap();
            let bytes = content(seed, size);
            let mut handle = fs::File::create(disk_path(root, &text)).unwrap();
            handle.write_all(&bytes).unwrap();
            set_initial_mode(&handle, false);
            let path = text.into_bytes();
            expected.insert(path.clone(), (EntryKind::File, bytes));
            path
        }
    }
}

#[derive(Default)]
struct Coverage {
    large: Cell<usize>,
    empty_file: Cell<usize>,
    executable: Cell<usize>,
    symlink: Cell<usize>,
    nested: Cell<usize>,
}

impl Coverage {
    fn note(&self, expected: &LogicalTree, large_count: usize) {
        let bump = |c: &Cell<usize>, hit| {
            if hit {
                c.set(c.get() + 1);
            }
        };
        let has_kind = |kind| expected.values().any(|(k, _)| *k == kind);
        bump(&self.large, large_count > 0);
        bump(
            &self.empty_file,
            expected.values().any(|(_, b)| b.is_empty()),
        );
        bump(&self.executable, has_kind(EntryKind::Executable));
        bump(&self.symlink, has_kind(EntryKind::Symlink));
        bump(&self.nested, expected.keys().any(|p| p.contains(&b'/')));
    }

    fn assert_shard_thresholds(&self, shard: usize) {
        let check = |n: usize, min: usize, what: &str| {
            assert!(n >= min, "shard {shard}: too few cases with {what} ({n})");
        };
        check(self.large.get(), 2, "a manifest file");
        check(self.empty_file.get(), 1, "an empty file");
        check(self.nested.get(), 2, "nested directories");
        #[cfg(unix)]
        {
            check(self.executable.get(), 1, "an executable file");
            check(self.symlink.get(), 1, "a symlink");
        }
    }
}

/// The full case count; the coverage checks below assume it.
const ROUNDTRIP_CASES: u32 = 100;
const ROUNDTRIP_SHARD_SEEDS: [u64; 8] = [
    0x61c8_8647_e5b3_a209,
    0x9f4d_20a8_7c15_e36b,
    0x37a2_c951_0e84_d6bf,
    0xc4e9_1730_8b26_5fa4,
    0x5a73_d21e_49c0_8b37,
    0xe128_64b9_f305_a7cd,
    0x0d94_f862_51be_3c71,
    0x83b6_4a0d_c7e2_9158,
];

fn shard_case_count(shard: usize) -> u32 {
    pqvcs_cli_test_support::shard_case_count(
        ROUNDTRIP_CASES,
        shard,
        ROUNDTRIP_SHARD_SEEDS.len(),
        pqvcs_cli_test_support::shard_offset("prop_roundtrip"),
    )
}

fn roundtrip_config(shard: usize) -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(shard_case_count(shard));
    config.rng_seed = RngSeed::Fixed(ROUNDTRIP_SHARD_SEEDS[shard]);
    config.source_file = Some(file!());
    config
}

fn run_roundtrip_case(case: RoundtripCase, tpl: &RepoTemplate, device: &Signer, cov: &Coverage) {
    let mut f = fixture(&format!("roundtrip-{:x}", case.seed), tpl, device);
    let root = f.repo.root().to_path_buf();
    let mut expected = write_working_copy(&root, &case);
    let empty_dirs: Vec<Vec<u8>> = case
        .empty_dirs
        .iter()
        .map(|p| p.as_bytes().to_vec())
        .collect();

    // Files over the new-file cap are part of the generated input, so include
    // them explicitly. Exactly 1 MiB is not over the cap; larger ones are.
    let include: Vec<Vec<u8>> = case
        .files
        .iter()
        .filter(|file| match &file.data {
            DataSpec::File { size, .. } => *size >= chunk_threshold(),
            DataSpec::Symlink { .. } => false,
        })
        .map(|file| file.path.as_bytes().to_vec())
        .collect();
    let no_warnings = |w: &[_]| assert!(w.is_empty(), "warnings: {w:?}");
    let first = snapshot_with(&f.repo, &mut f.idx, f.device, &include).unwrap();
    assert!(first.op.is_some(), "initial snapshot recorded no Operation");
    assert!(
        first.too_large.is_empty(),
        "too large: {:?}",
        first.too_large
    );
    no_warnings(&first.warnings);

    // Input regular files have an old mtime, so this second scan uses the
    // WC_State fast path and must still find no change (Requirement 8.7).
    let cached = snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap();
    assert_eq!(cached.op, None, "cached repeat scan recorded an Operation");
    no_warnings(&cached.warnings);

    let target_tree = current_tree(&f);
    let initial_observed = flatten_tree(f.repo.store(), &target_tree);
    assert_tree_matches(&initial_observed, &expected, &empty_dirs);
    let large_count = assert_large_files_read_back(f.repo.store(), &initial_observed);
    cov.note(&expected, large_count);

    // Make the working copy and WC_State fresh, while keeping the immutable
    // objects. The Operation history is put back at the empty Tree first so
    // the following restore has the same shape as a real command.
    clear_working_copy(&root);
    match fs::remove_file(state::path(&f.repo)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => panic!("remove wc-state: {e}"),
    }
    let empty_tree = ObjectId::of_encoded(HashAlgorithm::Sha384, &Tree::empty().encode().unwrap());
    commit_tx(&mut f, (&target_tree, &empty_tree), None, true);

    let (report, wc_state) = commit_tx(&mut f, (&empty_tree, &target_tree), None, false);
    backdate_checked_out_files(&f.repo, wc_state, &report.written);
    assert_no_checkout_problems(&report);
    assert!(report.removed.is_empty(), "removed: {:?}", report.removed);
    let written: BTreeSet<Vec<u8>> = report.written.into_iter().collect();
    let wanted: BTreeSet<Vec<u8>> = expected.keys().cloned().collect();
    assert_eq!(written, wanted, "checkout wrote the wrong path set");
    assert_disk_matches(&root, &expected);
    for dir in &empty_dirs {
        let text = String::from_utf8(dir.clone()).unwrap();
        assert!(
            !disk_path(&root, &text).exists(),
            "empty directory {text} was materialized"
        );
    }

    // Taking a Snapshot of the checked-out Tree records no Operation.
    let ops_before = f.idx.ops().len();
    let second = snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap();
    assert_eq!(second.op, None, "round-trip snapshot recorded an Operation");
    assert_eq!(f.idx.ops().len(), ops_before);
    no_warnings(&second.warnings);
    assert_eq!(current_tree(&f), target_tree);

    // A no-op Checkout touches no path at all.
    let (report, _) = commit_tx(&mut f, (&target_tree, &target_tree), None, false);
    assert_no_checkout_problems(&report);
    assert!(report.written.is_empty(), "written: {:?}", report.written);
    assert!(report.removed.is_empty(), "removed: {:?}", report.removed);

    // Change, add or remove exactly one file. The Snapshot is exactly one
    // Operation and the logical Tree differs only at that path.
    let mutation_path = apply_mutation(&root, &mut expected, case.mutation);
    let ops_before = f.idx.ops().len();
    let changed = snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap();
    assert!(changed.op.is_some(), "one-file change recorded no Snapshot");
    no_warnings(&changed.warnings);
    assert_eq!(
        f.idx.ops().len(),
        ops_before + 1,
        "Snapshot is not exactly one Operation"
    );
    assert_eq!(f.idx.ops().last().unwrap().op_type, op_type::SNAPSHOT);
    let mutated_tree = current_tree(&f);
    assert_mutated_tree_matches(
        f.repo.store(),
        &mutated_tree,
        &initial_observed,
        &expected,
        &mutation_path,
    );

    // Checking the original Tree back out changes only that same path.
    let (report, _) = commit_tx(&mut f, (&mutated_tree, &target_tree), None, false);
    assert_no_checkout_problems(&report);
    let touched: BTreeSet<Vec<u8>> = report.written.into_iter().chain(report.removed).collect();
    assert_eq!(
        touched,
        BTreeSet::from([mutation_path]),
        "checkout changed more than the differing path"
    );
    let final_scan = snapshot_with(&f.repo, &mut f.idx, f.device, &[]).unwrap();
    assert_eq!(final_scan.op, None);
    assert_eq!(current_tree(&f), target_tree);
}

#[test]
fn generated_paths_reject_windows_device_names() {
    for bad in ["nul", "con.txt", "aux", "com1"] {
        assert!(
            !generated_component_is_portable(bad),
            "generator filter accepts {bad}"
        );
    }

    let mut runner = prop::test_runner::TestRunner::deterministic();
    let components = component();
    for _ in 0..256 {
        let name = components.new_tree(&mut runner).unwrap().current();
        assert!(
            generated_component_is_portable(&name),
            "generated Windows-invalid component {name:?}"
        );
        assert!(
            !["nul", "con.txt", "aux", "com1"].contains(&name.as_str()),
            "generated reserved component {name:?}"
        );
    }
}

fn snapshot_and_checkout_round_trip_shard(shard: usize) {
    if shard_case_count(shard) == 0 {
        return;
    }
    let device = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
    let template = RepoTemplate::new("roundtrip-template", |ord| {
        let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
        let empty_bytes = Tree::empty().encode().unwrap();
        let empty = ObjectId::of_encoded(HashAlgorithm::Sha384, &empty_bytes);
        let mut f = open_fixture(None, repo, &device);
        commit_tx(&mut f, (&empty, &empty), Some(&empty_bytes), true);
    });
    let coverage = Coverage::default();
    prop::test_runner::TestRunner::new(roundtrip_config(shard))
        .run(&roundtrip_case(), |case| {
            run_roundtrip_case(case, &template, &device, &coverage);
            Ok(())
        })
        .unwrap();

    // The generator really reaches the important input classes, rather than
    // passing because they vanished from the distribution. The thresholds
    // assume the full count, so a quick run (PROPTEST_CASES below it) skips
    // them; CI and checkpoint runs use the full count.
    if pqvcs_cli_test_support::cases(ROUNDTRIP_CASES) == ROUNDTRIP_CASES {
        coverage.assert_shard_thresholds(shard);
    }
}

macro_rules! roundtrip_shards {
    ($($name:ident => $shard:expr),+ $(,)?) => {
        $(
            #[test]
            fn $name() {
                snapshot_and_checkout_round_trip_shard($shard);
            }
        )+
    };
}

// Feature: m2-local-daily-driver, Property 10: Snapshot and checkout round trip
roundtrip_shards!(
    snapshot_and_checkout_round_trip_shard_0 => 0,
    snapshot_and_checkout_round_trip_shard_1 => 1,
    snapshot_and_checkout_round_trip_shard_2 => 2,
    snapshot_and_checkout_round_trip_shard_3 => 3,
    snapshot_and_checkout_round_trip_shard_4 => 4,
    snapshot_and_checkout_round_trip_shard_5 => 5,
    snapshot_and_checkout_round_trip_shard_6 => 6,
    snapshot_and_checkout_round_trip_shard_7 => 7,
);
