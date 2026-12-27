#![allow(unused_imports)]
use crate::test_support::{
    assert_no_temp_files, blob, current_tree, file, go, read, record_restore, root, setup,
    snap_changed as snap, write,
};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::{NameFolding, Problem};
use pqvcs_cli_core::wc::state::{
    self, Entry, PathState, WcFingerprint, WcRecord, WcRecords, WcState,
};
use pqvcs_cli_core::wc::tree::{build_tree, EmptyDirs, TreeCache};
use pqvcs_cli_wc::wc::checkout::dir_cache::probe::checkout_probe;
use pqvcs_cli_wc::wc::checkout::dir_cache::{self, DirCache};
use pqvcs_cli_wc::wc::checkout::fault::{self, Point};
use pqvcs_cli_wc::wc::checkout::plan::{name_problem_for_platform, plan_and_diff_trees, Plan};
use pqvcs_cli_wc::wc::checkout::sync::{self, PendingSync, SyncPool, SYNC_WORKERS};
use pqvcs_cli_wc::wc::checkout::{
    abs_path, checkout, checkout_with_state, clash_losers, conflict_render_probe, drop_probe,
    drop_records, drop_records_keeping, format_marker, is_real_dir, legacy_drop,
    listing_has_folded_name, load_flat, marker_path, os_bytes, os_name_for_unix, parse_marker,
    put_path, reason, rescue_parent, resume_report, retry_pending_report, same_entry, temp_path,
    Action, CheckoutReport, Ctx, Listing, Marker, MarkerDirty, PreparedWrite, Staged,
};
use pqvcs_cli_wc::wc::portable::Normalization;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{cell::Cell, rc::Rc};

pub(super) fn current_flat(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    load_flat(f.repo.store(), &current_tree(f)).unwrap().1
}

pub(super) fn tree_of(f: &Fixture, map: &BTreeMap<Vec<u8>, Entry>) -> ObjectId {
    build_tree(f.repo.store(), map).unwrap()
}

pub(super) fn with(
    mut map: BTreeMap<Vec<u8>, Entry>,
    path: &str,
    e: Option<Entry>,
) -> BTreeMap<Vec<u8>, Entry> {
    match e {
        Some(e) => put_path(&mut map, path.as_bytes().to_vec(), e),
        None => {
            map.remove(path.as_bytes());
        }
    }
    map
}

/// The content of `path` in the Revision `rev`'s Tree.
pub(super) fn content_in(f: &Fixture, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev).unwrap()).unwrap();
    let flat = load_flat(store, &change.tree).unwrap().1;
    flat.get(path.as_bytes())
        .map(|e| read_file(store, &e.target).unwrap())
}

/// Each path with the reason WC_State records for it.
pub(super) fn with_reasons(f: &Fixture, paths: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = WcState::load(&f.repo).unwrap();
    paths
        .iter()
        .map(|p| {
            let why = match &s.records[p].state {
                PathState::Unmaterialized { reason, .. } | PathState::Pending { reason, .. } => {
                    reason.clone()
                }
                other => panic!("{other:?}"),
            };
            (p.clone(), why)
        })
        .collect()
}

pub(super) struct LegacyDropGuard;

impl LegacyDropGuard {
    pub(super) fn new(enabled: bool) -> Self {
        legacy_drop::set(enabled);
        Self
    }
}

impl Drop for LegacyDropGuard {
    fn drop(&mut self) {
        legacy_drop::set(false);
    }
}

pub(super) fn assert_checkout_differential(
    folding: Option<NameFolding>,
    scenario: impl Fn(&mut Fixture) -> Vec<CheckoutReport>,
) {
    let legacy = run_checkout_once(true, folding, &scenario);
    let optimized = run_checkout_once(false, folding, &scenario);
    assert_eq!(legacy.0, optimized.0);
    assert_eq!(legacy.1, optimized.1);
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(super) fn write_byte_path_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "a/b", b"old");
    write(f, "ab", b"neighbor");
    for (rel, bytes) in [
        (b"raw/\xff".as_slice(), b"raw-old".as_slice()),
        (b"raw/\x01control".as_slice(), b"control".as_slice()),
    ] {
        let p = abs_path(&root(f), rel).unwrap();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
    assert!(snap(f));
    let original = current_flat(f);
    let target = with(original.clone(), "a/b", None);
    let mut target = with(target, "a", Some(file(f, b"replacement")));
    let entry = file(f, b"raw-new");
    put_path(&mut target, b"raw/\xff".to_vec(), entry);
    let first = go(f, &tree_of(f, &target));
    let second = go(f, &tree_of(f, &original));
    vec![first, second]
}

#[allow(clippy::permissions_set_readonly_false)]
pub(super) fn pending_obstructed_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "config/sub/settings.toml", b"old");
    assert!(snap(f));
    let path = root(f).join("config/sub/settings.toml");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();

    let to = tree_of(f, &with(BTreeMap::new(), "config", Some(file(f, b"new"))));
    let first = go(f, &to);
    let second = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();
    vec![first, second]
}

pub(super) fn resume_left_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "config", b"v1");
    assert!(snap(f));
    let to = tree_of(
        f,
        &with(BTreeMap::new(), "config/defaults", Some(file(f, b"d1"))),
    );
    let from = record_restore(f, &to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    write(f, "config", b"user edit");
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    vec![resumed]
}

pub(super) fn case_transition_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    let lower = file(f, b"lower");
    let map = with(BTreeMap::new(), "README", Some(file(f, b"upper")));
    let map = with(map, "readme", Some(lower.clone()));
    let clash = tree_of(f, &map);
    let first = go(f, &clash);

    let resolved = tree_of(f, &with(BTreeMap::new(), "readme", Some(lower)));
    let second = go(f, &resolved);

    let upper = tree_of(
        f,
        &with(BTreeMap::new(), "README", Some(file(f, b"upper again"))),
    );
    let third = go(f, &upper);
    vec![first, second, third]
}

pub(super) fn fixed_wc_records(f: &Fixture) -> WcRecords {
    let normal = WcRecord {
        state: PathState::Normal(file(f, b"normal")),
        size: 6,
        mtime_ns: 7,
        fingerprint: None,
    };
    let unmaterialized = WcRecord {
        state: PathState::Unmaterialized {
            entry: file(f, b"unmaterialized"),
            reason: b"blocked".to_vec(),
        },
        size: 0,
        mtime_ns: 0,
        fingerprint: None,
    };
    let pending_removal = WcRecord {
        state: PathState::Pending {
            wanted: None,
            disk: blob(f, b"pending"),
            reason: state::reason::READ_ONLY.to_vec(),
        },
        size: 7,
        mtime_ns: 9,
        fingerprint: None,
    };
    let pending_write = WcRecord {
        state: PathState::Pending {
            wanted: Some(file(f, b"wanted")),
            disk: blob(f, b"disk"),
            reason: state::reason::IN_USE.to_vec(),
        },
        size: 4,
        mtime_ns: 11,
        fingerprint: None,
    };
    let states = [normal, unmaterialized, pending_removal, pending_write];
    let keys: Vec<&[u8]> = vec![
        b"a",
        b"a/b",
        b"a/b/c",
        b"a/-first",
        b"a/z",
        b"a/\x01low",
        b"a/\xffhigh",
        b"a0",
        b"ab",
        b"x",
        b"x/y",
        b"x/y/z",
        b"\xff/nested",
    ];
    keys.into_iter()
        .enumerate()
        .map(|(i, k)| (k.to_vec(), states.get(i % states.len()).unwrap().clone()))
        .collect()
}

pub(super) fn serialized_records(records: &WcRecords) -> Vec<u8> {
    WcState::from_parts(42, records.clone()).encode().unwrap()
}

pub(super) fn scaling_records(record: &WcRecord, n: usize) -> WcRecords {
    let subtree = n / 10;
    let mut out = WcRecords::with_capacity(n);
    for i in 0..subtree {
        out.insert(format!("large/leaf{i:06}").into_bytes(), record.clone());
    }
    for i in subtree..n {
        out.insert(format!("other/leaf{i:06}").into_bytes(), record.clone());
    }
    out
}

pub(super) fn measure_drop(records: &mut WcRecords, path: &[u8]) -> ((u64, u64), Duration) {
    drop_probe::reset();
    let start = std::time::Instant::now();
    drop_records(records, path);
    let elapsed = start.elapsed();
    (drop_probe::counts(), elapsed)
}

pub(super) fn measure_one_leaf(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
    let mut best = Duration::MAX;
    let mut counts = (0, 0);
    for _ in 0..7 {
        let mut records = scaling_records(record, n);
        let (c, elapsed) = measure_replacement(&mut records, b"large/leaf000000", record);
        counts = c;
        best = best.min(elapsed);
        std::hint::black_box(&records);
    }
    (counts, best)
}

pub(super) fn measure_subtree_leaves(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
    let paths: Vec<Vec<u8>> = (0..n / 10)
        .map(|i| format!("large/leaf{i:06}").into_bytes())
        .collect();
    let repetitions = if legacy_drop::enabled() && n >= 100_000 {
        1
    } else {
        3
    };
    let mut best = Duration::MAX;
    let mut counts = (0, 0);
    for _ in 0..repetitions {
        let mut records = scaling_records(record, n);
        drop_probe::reset();
        let start = std::time::Instant::now();
        for path in &paths {
            drop_records(&mut records, path);
            drop_probe::note_probe();
            records.insert(path.clone(), record.clone());
        }
        best = best.min(start.elapsed());
        counts = drop_probe::counts();
        std::hint::black_box(&records);
    }
    (counts, best)
}

pub(super) fn measure_subtree_root(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
    let mut best = Duration::MAX;
    let mut counts = (0, 0);
    for _ in 0..7 {
        let mut records = scaling_records(record, n);
        let (c, elapsed) = measure_replacement(&mut records, b"large", record);
        counts = c;
        best = best.min(elapsed);
        std::hint::black_box(&records);
    }
    (counts, best)
}

pub(super) fn print_scaling_measurement(
    n: usize,
    mode: &str,
    workload: &str,
    counts: (u64, u64),
    elapsed: Duration,
) {
    println!(
        "n={n} {mode} {workload} scanned={} probes={} total={} time={elapsed:?}",
        counts.0,
        counts.1,
        counts.0.saturating_add(counts.1)
    );
}

pub(super) const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

pub(super) const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};

pub(super) fn dir_entries(dir: impl AsRef<Path>) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            (name != ".ord").then_some(name)
        })
        .collect();
    out.sort();
    out
}

/// Crashes a Checkout to `to` before it changes anything.
pub(super) fn crash_before_changes(f: &mut Fixture, to: &ObjectId) {
    let from = record_restore(f, to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
}

/// Makes `dir` unlistable (`false`) or listable again (`true`).
pub(super) fn set_listable(dir: &Path, listable: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if listable { 0o755 } else { 0o000 };
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(windows)]
    {
        // Everyone: deny "list folder" (RD), or drop that deny again.
        let args: &[&str] = if listable {
            &["/remove:d", "*S-1-1-0"]
        } else {
            &["/deny", "*S-1-1-0:(RD)"]
        };
        let ok = std::process::Command::new("icacls")
            .arg(dir)
            .args(args)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "icacls failed on {}", dir.display());
    }
    #[cfg(not(any(unix, windows)))]
    let _ = (dir, listable);
}

pub(super) fn run_checkout_once(
    legacy: bool,
    folding: Option<NameFolding>,
    scenario: &dyn Fn(&mut Fixture) -> Vec<CheckoutReport>,
) -> (Vec<CheckoutReport>, Vec<u8>) {
    let _guard = LegacyDropGuard::new(legacy);
    let mut f = setup();
    if let Some(folding) = folding {
        f = with_folding(f, folding);
    }
    let reports = scenario(&mut f);
    for r in &reports {
        assert!(r.rescued.is_empty() && r.rescues.is_empty(), "{r:?}");
    }
    let state = canonical_wc_state(&f);
    (reports, state)
}

pub(super) fn measure_replacement(
    records: &mut WcRecords,
    path: &[u8],
    record: &WcRecord,
) -> ((u64, u64), Duration) {
    drop_probe::reset();
    let start = std::time::Instant::now();
    drop_records(records, path);
    drop_probe::note_probe();
    records.insert(path.to_vec(), record.clone());
    let elapsed = start.elapsed();
    (drop_probe::counts(), elapsed)
}

pub(super) fn canonical_wc_state(f: &Fixture) -> Vec<u8> {
    let mut s = WcState::load(&f.repo).unwrap();
    s.written_ms = 0;
    for r in s.records.values_mut() {
        r.mtime_ns = 0;
        match &mut r.fingerprint {
            Some(WcFingerprint::Unix { ino, ctime_ns, .. }) => {
                *ino = 0;
                *ctime_ns = 0;
            }
            Some(WcFingerprint::Windows {
                file_index,
                creation_time_ns,
                ..
            }) => {
                *file_index = 0;
                *creation_time_ns = 0;
            }
            None => {}
        }
    }
    s.encode().unwrap()
}

/// Reopens the fixture's repository with `folding` in its config, as if
/// the probes had found a disk that compares names that way.
pub(super) fn with_folding(f: Fixture, folding: NameFolding) -> Fixture {
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".ord/config");
    let text = fs::read_to_string(&config_path).unwrap();
    let text: String = text
        .lines()
        .map(|l| match l.split_once(" = ") {
            Some(("case_insensitive", _)) => format!("case_insensitive = {}\n", folding.case),
            Some(("normalization", _)) => {
                format!("normalization = {}\n", folding.normalization.as_str())
            }
            _ => format!("{l}\n"),
        })
        .collect();
    fs::write(&config_path, text).unwrap();
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    assert_eq!(repo.config().name_folding(), folding);
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}
