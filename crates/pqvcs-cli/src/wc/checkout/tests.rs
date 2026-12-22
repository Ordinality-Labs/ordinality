use std::cell::Cell;
use std::rc::Rc;

use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide};

use super::*;
use crate::ops::test_support::{fixture, init, Fixture};
use crate::wc::portable::Normalization;
use crate::wc::scan::snapshot_with;

fn setup() -> Fixture {
    let mut f = fixture();
    init(&mut f);
    f
}

fn root(f: &Fixture) -> PathBuf {
    f.repo.root().to_path_buf()
}

fn write(f: &Fixture, path: &str, bytes: &[u8]) {
    let p = root(f).join(path);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

fn write_with_stale_mtime(f: &Fixture, path: &str, bytes: &[u8]) {
    write(f, path, bytes);
    let p = root(f).join(path);
    let stale = std::time::SystemTime::now() - Duration::from_secs(10);
    File::options()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(stale)
        .unwrap();
}

fn rewrite_same_len_keeping_mtime(f: &Fixture, path: &str, bytes: &[u8]) {
    let p = root(f).join(path);
    let m = fs::metadata(&p).unwrap();
    assert_eq!(m.len(), bytes.len() as u64);
    let time = m.modified().unwrap();
    fs::write(&p, bytes).unwrap();
    File::options()
        .write(true)
        .open(&p)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

fn read(f: &Fixture, path: &str) -> Option<Vec<u8>> {
    fs::read(root(f).join(path)).ok()
}

/// Snapshots and returns whether it recorded an Operation.
fn snap(f: &mut Fixture) -> bool {
    snapshot_with(&f.repo, &mut f.idx, &f.device, &[])
        .unwrap()
        .op
        .is_some()
}

fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
    store_file(
        f.repo.store(),
        f.repo.config().hash,
        bytes,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn file(f: &Fixture, bytes: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: blob(f, bytes),
    }
}

fn current_tree(f: &Fixture) -> ObjectId {
    working_copy_tree(f.repo.store(), f.idx.current_view().unwrap()).unwrap()
}

fn current_flat(f: &Fixture) -> BTreeMap<Vec<u8>, Entry> {
    load_flat(f.repo.store(), &current_tree(f)).unwrap().1
}

fn tree_of(f: &Fixture, map: &BTreeMap<Vec<u8>, Entry>) -> ObjectId {
    build_tree(f.repo.store(), map).unwrap()
}

fn with(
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

/// What a restore command does before Checkout: the marker, then a
/// restore Operation whose Working_Copy_Change has the Tree `to`.
fn record_restore(f: &mut Fixture, to: &ObjectId) -> ObjectId {
    let from = current_tree(f);
    begin(&f.repo, &from, to).unwrap();
    let store = f.repo.store();
    let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![view.working_copy.clone()],
        tree: to.clone(),
        description: vec![],
        time: 0,
    };
    let rev = store.put(&change.encode().unwrap()).unwrap();
    let v = View::new(rev.clone(), vec![]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::RESTORE,
        &v,
        &[rev],
        None,
    )
    .unwrap();
    from
}

fn go(f: &mut Fixture, to: &ObjectId) -> CheckoutReport {
    let from = record_restore(f, to);
    let report = checkout(&f.repo, &mut f.idx, &f.device, &from, to).unwrap();
    assert!(!marker_path(&f.repo).exists());
    assert_no_temp_files(&root(f));
    report
}

fn assert_no_temp_files(dir: &Path) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        assert!(!name.contains(".sor-tmp-"), "temporary file left: {name}");
        let ft = e.file_type().unwrap();
        if ft.is_dir() && !ft.is_symlink() && name != ".sor" {
            assert_no_temp_files(&e.path());
        }
    }
}

/// The content of `path` in the Revision `rev`'s Tree.
fn content_in(f: &Fixture, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev).unwrap()).unwrap();
    let flat = load_flat(store, &change.tree).unwrap().1;
    flat.get(path.as_bytes())
        .map(|e| read_file(store, &e.target).unwrap())
}

fn record_of(f: &Fixture, path: &str) -> Option<PathState> {
    WcState::load(&f.repo)
        .unwrap()
        .records
        .get(path.as_bytes())
        .map(|r| r.state.clone())
}

/// Each path with the reason WC_State records for it.
fn with_reasons(f: &Fixture, paths: &[Vec<u8>]) -> Vec<(Vec<u8>, Vec<u8>)> {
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

#[cfg(unix)]
fn with_bytes(
    mut map: BTreeMap<Vec<u8>, Entry>,
    path: &[u8],
    e: Option<Entry>,
) -> BTreeMap<Vec<u8>, Entry> {
    match e {
        Some(e) => put_path(&mut map, path.to_vec(), e),
        None => {
            map.remove(path);
        }
    }
    map
}

#[cfg(unix)]
fn write_bytes(f: &Fixture, path: &[u8], bytes: &[u8]) {
    let p = abs_path(&root(f), path).unwrap();
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

struct LegacyDropGuard;

impl LegacyDropGuard {
    fn new(enabled: bool) -> Self {
        legacy_drop::set(enabled);
        Self
    }
}

impl Drop for LegacyDropGuard {
    fn drop(&mut self) {
        legacy_drop::set(false);
    }
}

fn canonical_wc_state(f: &Fixture) -> Vec<u8> {
    let mut s = WcState::load(&f.repo).unwrap();
    s.written_ms = 0;
    for r in s.records.values_mut() {
        r.mtime_ns = 0;
    }
    s.encode().unwrap()
}

fn run_checkout_once(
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

fn assert_checkout_differential(
    folding: Option<NameFolding>,
    scenario: impl Fn(&mut Fixture) -> Vec<CheckoutReport>,
) {
    let legacy = run_checkout_once(true, folding, &scenario);
    let optimized = run_checkout_once(false, folding, &scenario);
    assert_eq!(legacy.0, optimized.0);
    assert_eq!(legacy.1, optimized.1);
}

#[cfg(unix)]
fn write_byte_path_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
    write(f, "a/b", b"old");
    write(f, "ab", b"neighbor");
    write_bytes(f, b"raw/\xff", b"raw-old");
    write_bytes(f, b"raw/\x01control", b"control");
    assert!(snap(f));
    let original = current_flat(f);
    let target = with(original.clone(), "a/b", None);
    let target = with(target, "a", Some(file(f, b"replacement")));
    let target = with_bytes(target, b"raw/\xff", Some(file(f, b"raw-new")));
    let first = go(f, &tree_of(f, &target));
    let second = go(f, &tree_of(f, &original));
    vec![first, second]
}

#[allow(clippy::permissions_set_readonly_false)]
fn pending_obstructed_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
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

fn resume_left_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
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

fn case_transition_scenario(f: &mut Fixture) -> Vec<CheckoutReport> {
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

fn fixed_wc_records(f: &Fixture) -> BTreeMap<Vec<u8>, WcRecord> {
    let normal = WcRecord {
        state: PathState::Normal(file(f, b"normal")),
        size: 6,
        mtime_ns: 7,
    };
    let unmaterialized = WcRecord {
        state: PathState::Unmaterialized {
            entry: file(f, b"unmaterialized"),
            reason: b"blocked".to_vec(),
        },
        size: 0,
        mtime_ns: 0,
    };
    let pending_removal = WcRecord {
        state: PathState::Pending {
            wanted: None,
            disk: blob(f, b"pending"),
            reason: state::reason::READ_ONLY.to_vec(),
        },
        size: 7,
        mtime_ns: 9,
    };
    let pending_write = WcRecord {
        state: PathState::Pending {
            wanted: Some(file(f, b"wanted")),
            disk: blob(f, b"disk"),
            reason: state::reason::IN_USE.to_vec(),
        },
        size: 4,
        mtime_ns: 11,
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

fn serialized_records(records: &BTreeMap<Vec<u8>, WcRecord>) -> Vec<u8> {
    WcState {
        written_ms: 42,
        records: records.clone(),
    }
    .encode()
    .unwrap()
}

fn scaling_records(record: &WcRecord, n: usize) -> BTreeMap<Vec<u8>, WcRecord> {
    let subtree = n / 10;
    let mut out = BTreeMap::new();
    for i in 0..subtree {
        out.insert(format!("large/leaf{i:06}").into_bytes(), record.clone());
    }
    for i in subtree..n {
        out.insert(format!("other/leaf{i:06}").into_bytes(), record.clone());
    }
    out
}

fn measure_drop(records: &mut BTreeMap<Vec<u8>, WcRecord>, path: &[u8]) -> ((u64, u64), Duration) {
    drop_probe::reset();
    let start = std::time::Instant::now();
    drop_records(records, path);
    let elapsed = start.elapsed();
    (drop_probe::counts(), elapsed)
}

fn measure_replacement(
    records: &mut BTreeMap<Vec<u8>, WcRecord>,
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

#[test]
fn drop_records_scan_only_descendants_and_exact_ancestors() {
    let f = setup();
    let record = WcRecord {
        state: PathState::Normal(file(&f, b"scaling")),
        size: 7,
        mtime_ns: 8,
    };

    let mut one = scaling_records(&record, 10_000);
    let ((scanned, probes), _) = measure_drop(&mut one, b"large/leaf000000");
    assert_eq!((scanned, probes), (0, 2));

    let mut root = scaling_records(&record, 10_000);
    let ((scanned, probes), _) = measure_drop(&mut root, b"large");
    assert_eq!((scanned, probes), (1_000, 1_001));
}

fn measure_one_leaf(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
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

fn measure_subtree_leaves(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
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

fn measure_subtree_root(record: &WcRecord, n: usize) -> ((u64, u64), Duration) {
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

fn print_scaling_measurement(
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

#[test]
#[ignore]
fn drop_record_scaling_measurement() {
    let f = setup();
    let record = WcRecord {
        state: PathState::Normal(file(&f, b"scaling")),
        size: 7,
        mtime_ns: 8,
    };
    for n in [1_000, 10_000, 100_000] {
        for legacy in [true, false] {
            let _guard = LegacyDropGuard::new(legacy);
            let mode = if legacy { "before" } else { "after" };
            let (counts, elapsed) = measure_one_leaf(&record, n);
            print_scaling_measurement(n, mode, "one-leaf", counts, elapsed);
            let (counts, elapsed) = measure_subtree_leaves(&record, n);
            print_scaling_measurement(n, mode, "subtree-leaves(10%)", counts, elapsed);
            let (counts, elapsed) = measure_subtree_root(&record, n);
            print_scaling_measurement(n, mode, "subtree-root(10%)", counts, elapsed);
        }
    }
}

#[test]
fn drop_records_match_legacy_on_prefix_neighbors_and_arbitrary_bytes() {
    let f = setup();
    let base = fixed_wc_records(&f);
    let targets: Vec<&[u8]> = vec![b"a", b"a/b", b"ab", b"x/y", b"missing", b"a/\xffhigh"];
    for path in targets {
        let mut actual = base.clone();
        drop_records(&mut actual, path);
        let mut reference = base.clone();
        legacy_drop::drop_records(&mut reference, path);
        assert_eq!(actual, reference, "drop {path:?}");
        assert_eq!(
            serialized_records(&actual),
            serialized_records(&reference),
            "serialized drop {path:?}"
        );

        let keeps: [fn(&WcRecord) -> bool; 2] = [
            |r| matches!(r.state, PathState::Pending { wanted: None, .. }),
            |r| matches!(r.state, PathState::Unmaterialized { .. }),
        ];
        for keep in keeps {
            let mut actual = base.clone();
            drop_records_keeping(&mut actual, path, keep);
            let mut reference = base.clone();
            legacy_drop::drop_records_keeping(&mut reference, path, keep);
            assert_eq!(actual, reference, "keeping drop {path:?}");
            assert_eq!(
                serialized_records(&actual),
                serialized_records(&reference),
                "serialized keeping drop {path:?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn checkout_reports_and_state_match_legacy_for_prefixes_and_byte_names() {
    assert_checkout_differential(None, write_byte_path_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_pending_and_obstructed_paths() {
    assert_checkout_differential(None, pending_obstructed_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_resume_left_paths() {
    assert_checkout_differential(None, resume_left_scenario);
}

#[test]
fn checkout_reports_and_state_match_legacy_for_case_transitions() {
    assert_checkout_differential(Some(NTFS), case_transition_scenario);
}

#[test]
fn hfs_repository_aliases_are_not_materialized() {
    let mut f = setup();
    let mut entries = BTreeMap::new();
    let aliases = [
        ".g\u{200c}it",
        ".s\u{feff}or",
        "d/\u{200e}.GIT",
        ".g\u{206f}i\u{202a}t",
    ];
    for alias in aliases {
        let path = format!("{alias}/file");
        entries.insert(path.into_bytes(), file(&f, b"aliased"));
        assert!(abs_path(&root(&f), alias.as_bytes()).is_none());
    }
    let ordinary = ".g\u{200c}itignore";
    entries.insert(ordinary.as_bytes().to_vec(), file(&f, b"ordinary"));
    let to = tree_of(&f, &entries);
    let report = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &report.unmaterialized),
        aliases
            .into_iter()
            .map(|alias| (alias.as_bytes().to_vec(), REPOSITORY_ALIAS.to_vec()))
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(report.written, [ordinary.as_bytes()]);
    assert_eq!(read(&f, ordinary).as_deref(), Some(b"ordinary".as_slice()));
}

#[test]
fn writes_and_removes_only_changed_paths_and_round_trips() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    write(&f, "keep.txt", b"same");
    write(&f, "d/e/b.txt", b"two");
    assert!(snap(&mut f));
    let to = current_flat(&f);
    let to = with(to, "a.txt", Some(file(&f, b"ONE")));
    let to = with(to, "d/e/b.txt", None);
    let to = with(to, "n/m/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &to);
    let keep_meta = fs::metadata(root(&f).join("keep.txt"))
        .unwrap()
        .modified()
        .unwrap();
    let r = go(&mut f, &to);
    assert!(r.rescues.is_empty() && r.rescued.is_empty(), "{r:?}");
    assert_eq!(read(&f, "a.txt").unwrap(), b"ONE");
    assert_eq!(read(&f, "n/m/new.txt").unwrap(), b"new");
    assert!(
        !root(&f).join("d").exists(),
        "emptied directories are removed"
    );
    assert_eq!(
        fs::metadata(root(&f).join("keep.txt"))
            .unwrap()
            .modified()
            .unwrap(),
        keep_meta,
        "an unchanged path is not rewritten"
    );
    assert_eq!(r.removed, vec![b"d/e/b.txt".to_vec()]);
    // The disk now reads back as the target Tree: nothing to record.
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_file_replaces_a_directory_and_back() {
    let mut f = setup();
    write(&f, "x/y", b"in a directory");
    assert!(snap(&mut f));
    let before = current_tree(&f);
    let to = tree_of(&f, &with(BTreeMap::new(), "x", Some(file(&f, b"a file"))));
    go(&mut f, &to);
    assert_eq!(read(&f, "x").unwrap(), b"a file");
    assert!(!snap(&mut f));
    go(&mut f, &before);
    assert_eq!(read(&f, "x/y").unwrap(), b"in a directory");
    assert!(!snap(&mut f));
}

#[test]
fn a_directory_with_untracked_files_stays() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.log\n");
    write(&f, "d/x", b"tracked");
    write(&f, "d/junk.log", b"ignored");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "d/x", None));
    let r = go(&mut f, &to);
    assert!(read(&f, "d/x").is_none());
    assert_eq!(read(&f, "d/junk.log").unwrap(), b"ignored");
    assert!(r.rescues.is_empty());
}

#[test]
fn unrecorded_content_is_rescued_before_it_is_replaced() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let wc_before = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .working_copy;
    write(&f, "a.txt", b"edited, never snapshotted");
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1);
    let rescue = &r.rescues[0];
    assert_eq!(r.rescued, vec![rescue.revision.clone()]);
    assert_eq!(rescue.paths, vec![b"a.txt".to_vec()]);
    assert_eq!(
        content_in(&f, &rescue.revision, "a.txt").unwrap(),
        b"edited, never snapshotted"
    );
    let change = Change::decode(&f.repo.store().get(&rescue.revision).unwrap()).unwrap();
    assert_eq!(change.parents, vec![wc_before]);
    assert_eq!(change.description, RESCUE_DESCRIPTION);
    // The rescue Operation keeps the View and names the Revision.
    let last = f.idx.ops().last().unwrap();
    assert_eq!(last.op_type, op_type::RESCUE);
    assert_eq!(last.created, vec![rescue.revision.clone()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn an_ignored_file_where_a_directory_goes_is_rescued() {
    let mut f = setup();
    write(&f, ".gitignore", b"p\n");
    write(&f, "p", b"mine");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "p/q", Some(file(&f, b"tracked"))),
    );
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1);
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "p").unwrap(),
        b"mine"
    );
    assert_eq!(read(&f, "p/q").unwrap(), b"tracked");
}

#[test]
fn a_change_after_the_prepass_gets_its_own_rescue() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    write(&f, "b.txt", b"other");
    assert!(snap(&mut f));
    let to = with(current_flat(&f), "a.txt", Some(file(&f, b"two")));
    let to = tree_of(&f, &with(to, "b.txt", None));
    let target = root(&f).join("a.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a.txt".to_vec()) {
            fs::write(&target, b"a late edit, longer").unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"a late edit, longer"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn a_rewrite_keeping_size_and_time_after_the_prepass_is_rescued() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let target = root(&f).join("a.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a.txt".to_vec()) {
            let time = fs::metadata(&target).unwrap().modified().unwrap();
            fs::write(&target, b"six").unwrap();
            File::options()
                .write(true)
                .open(&target)
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"six"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn a_same_length_rewrite_keeping_time_is_rescued_before_removal() {
    let mut f = setup();
    write_with_stale_mtime(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    rewrite_same_len_keeping_mtime(&f, "a.txt", b"new");
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", None));
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"new"
    );
    assert!(read(&f, "a.txt").is_none());
}

#[test]
fn a_same_length_rewrite_keeping_time_is_rescued_before_replacement() {
    let mut f = setup();
    write_with_stale_mtime(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    rewrite_same_len_keeping_mtime(&f, "a.txt", b"new");
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let r = go(&mut f, &to);
    assert_eq!(r.rescues.len(), 1, "{r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"new"
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn targets_that_cant_be_written_are_unmaterialized_and_kept() {
    let mut f = setup();
    write(&f, "ok.txt", b"fine");
    assert!(snap(&mut f));
    let store = f.repo.store();
    // A later object kind, stored as its bytes.
    let sealed = b"pqvcs/sealed/v1\0\0\0\0\x05bytes".to_vec();
    let sealed_id = ObjectId::of_encoded(f.repo.config().hash, &sealed);
    let obj = store.object_path(&sealed_id);
    fs::create_dir_all(obj.parent().unwrap()).unwrap();
    fs::write(&obj, &sealed).unwrap();
    let empty = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let map = with(
        current_flat(&f),
        "secret",
        Some(Entry {
            kind: EntryKind::File,
            target: sealed_id,
        }),
    );
    let map = with(
        map,
        "wrong",
        Some(Entry {
            kind: EntryKind::File,
            target: empty,
        }),
    );
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![
            (b"secret".to_vec(), b"unsupported object kind".to_vec()),
            (b"wrong".to_vec(), b"kind mismatch".to_vec()),
        ]
    );
    assert!(read(&f, "secret").is_none() && read(&f, "wrong").is_none());
    assert!(matches!(
        record_of(&f, "secret"),
        Some(PathState::Unmaterialized { .. })
    ));
    // Snapshot keeps them: never recorded as deleted.
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_case_clash_writes_the_first_name_only() {
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    let map = with(BTreeMap::new(), "README", Some(file(&f, b"upper")));
    let map = with(map, "readme", Some(file(&f, b"lower")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(b"readme".to_vec(), b"case clash".to_vec())]
    );
    assert_eq!(read(&f, "README").unwrap(), b"upper");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

const NTFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};
const APFS: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::Canonical,
};
const HFSX: NameFolding = NameFolding {
    case: false,
    normalization: Normalization::Hfs,
};

/// Reopens the fixture's repository with `folding` in its config, as if
/// the probes had found a disk that compares names that way.
fn with_folding(f: Fixture, folding: NameFolding) -> Fixture {
    let Fixture {
        _dir,
        repo,
        idx,
        device,
    } = f;
    let root_path = repo.root().to_path_buf();
    drop(repo);
    let config_path = root_path.join(".sor/config");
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
    let repo = Repo::open(&root_path, crate::repo::LockMode::Write).unwrap();
    assert_eq!(repo.config().name_folding(), folding);
    Fixture {
        _dir,
        repo,
        idx,
        device,
    }
}

/// Whether this disk keeps `a` and `b` apart, so a test can hold both.
fn disk_keeps_apart(f: &Fixture, a: &str, b: &str) -> bool {
    let dir = root(f).join("keeps-apart-probe");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(a), b"a").unwrap();
    fs::write(dir.join(b), b"b").unwrap();
    let apart = fs::read_dir(&dir).unwrap().count() == 2;
    fs::remove_dir_all(&dir).unwrap();
    apart
}

#[test]
fn clash_losers_follow_the_volume_folding() {
    let nfc = "caf\u{e9}".as_bytes();
    let nfd = "cafe\u{301}".as_bytes();
    let nfc_upper = "CAF\u{c9}".as_bytes();
    let nfd_mixed = "Cafe\u{301}".as_bytes();
    // NTFS keeps canonically equivalent spellings apart.
    assert!(clash_losers(&[nfc, nfd], NTFS).is_empty());
    // `cafe\u{301}` (`e` = 0x65) sorts before `caf\u{e9}` (0xc3), so NFC loses.
    assert_eq!(clash_losers(&[nfc, nfd], APFS), BTreeSet::from([0]));
    // `CAF\u{c9}` (`A` = 0x41) sorts before `Caf...` (`a` = 0x61) and `caf...`.
    assert_eq!(
        clash_losers(&[nfc, nfc_upper, nfd_mixed, b"other"], APFS),
        BTreeSet::from([0, 2])
    );
    assert_eq!(
        clash_losers(&[nfc, nfc_upper, nfd_mixed, b"other"], NTFS),
        BTreeSet::from([0])
    );

    // `j\u{30c}` composes to `\u{1f0}`, whose uppercase expands; the
    // decomposed case pair still clashes, and `J` (0x4a) wins.
    let j_upper = "J\u{30c}".as_bytes();
    let j_lower = "j\u{30c}".as_bytes();
    let j_composed = "\u{1f0}".as_bytes();
    for folding in [NTFS, APFS] {
        assert_eq!(
            clash_losers(&[j_lower, j_upper], folding),
            BTreeSet::from([0]),
            "{folding:?}"
        );
    }
    assert_eq!(
        clash_losers(&[j_lower, j_upper, j_composed], NTFS),
        BTreeSet::from([0])
    );
    assert_eq!(
        clash_losers(&[j_lower, j_upper, j_composed], APFS),
        BTreeSet::from([0, 2])
    );
}

#[test]
fn same_entry_tells_one_entry_from_two() {
    let f = setup();
    write(&f, "a", b"same");
    write(&f, "b", b"same");
    let (a, b) = (root(&f).join("a"), root(&f).join("b"));
    assert!(same_entry(&a, &a).unwrap());
    assert!(!same_entry(&a, &root(&f).join("missing")).unwrap());
    #[cfg(unix)]
    assert!(!same_entry(&a, &b).unwrap());
    let _ = b;
}

#[test]
fn ntfs_writes_both_normalization_equivalent_names() {
    let f = setup();
    let nfc = "caf\u{e9}.txt";
    let nfd = "cafe\u{301}.txt";
    if !disk_keeps_apart(&f, nfc, nfd) {
        return;
    }
    let mut f = with_folding(f, NTFS);
    let map = with(BTreeMap::new(), nfc, Some(file(&f, b"nfc")));
    let map = with(map, nfd, Some(file(&f, b"nfd")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert_eq!(read(&f, nfc).unwrap(), b"nfc");
    assert_eq!(read(&f, nfd).unwrap(), b"nfd");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn hfs_restores_tn1150_excluded_names_side_by_side() {
    let f = setup();
    let compatibility = "\u{f900}.txt";
    let unified = "\u{8c48}.txt";
    if !disk_keeps_apart(&f, compatibility, unified) {
        return;
    }
    let mut f = with_folding(f, HFSX);
    write(&f, compatibility, b"compat-before");
    write(&f, unified, b"unified-before");
    assert!(snap(&mut f));
    let before = current_tree(&f);
    write(&f, unified, b"unified-after");
    assert!(snap(&mut f));

    let r = go(&mut f, &before);

    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert_eq!(read(&f, compatibility).unwrap(), b"compat-before");
    assert_eq!(read(&f, unified).unwrap(), b"unified-before");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), before);
}

#[test]
fn a_restore_beside_an_ignored_normalization_equivalent_name_keeps_it() {
    for folding in [NTFS, APFS] {
        let f = setup();
        let nfc = "caf\u{e9}.txt";
        let nfd = "cafe\u{301}.txt";
        if !disk_keeps_apart(&f, nfc, nfd) {
            return;
        }
        let mut f = with_folding(f, folding);
        write(&f, ".gitignore", format!("{nfd}\n").as_bytes());
        write(&f, nfc, b"saved");
        assert!(snap(&mut f));
        write(&f, nfd, b"ignored");
        assert!(!snap(&mut f), "the NFD spelling is ignored");
        write(&f, nfc, b"edited");
        assert!(snap(&mut f));

        let to = tree_of(&f, &with(current_flat(&f), nfc, Some(file(&f, b"saved"))));
        let r = go(&mut f, &to);
        assert!(r.unmaterialized.is_empty(), "{folding:?}: {r:?}");
        assert!(r.rescues.is_empty(), "{folding:?}: {r:?}");
        assert_eq!(read(&f, nfc).unwrap(), b"saved", "{folding:?}");
        assert_eq!(read(&f, nfd).unwrap(), b"ignored", "{folding:?}");
    }
}

#[test]
fn a_decomposed_case_clash_writes_the_first_name_only() {
    for folding in [NTFS, APFS] {
        let mut f = with_folding(setup(), folding);
        let map = with(BTreeMap::new(), "J\u{30c}", Some(file(&f, b"upper")));
        let map = with(map, "j\u{30c}", Some(file(&f, b"lower")));
        let to = tree_of(&f, &map);
        let r = go(&mut f, &to);
        assert_eq!(
            with_reasons(&f, &r.unmaterialized),
            vec![("j\u{30c}".as_bytes().to_vec(), b"case clash".to_vec())],
            "{folding:?}"
        );
        assert_eq!(read(&f, "J\u{30c}").unwrap(), b"upper", "{folding:?}");
        assert!(r.rescues.is_empty(), "{r:?}");
        assert!(!snap(&mut f));
        assert_eq!(current_tree(&f), to);
    }
}

#[test]
fn a_unicode_normalization_clash_writes_the_first_name_only() {
    let mut f = with_folding(setup(), APFS);
    let map = with(BTreeMap::new(), "caf\u{00e9}", Some(file(&f, b"nfc")));
    let map = with(map, "cafe\u{0301}", Some(file(&f, b"nfd")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![("caf\u{00e9}".as_bytes().to_vec(), b"case clash".to_vec())]
    );
    assert_eq!(read(&f, "cafe\u{0301}").unwrap(), b"nfd");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Case + normalization combination: `CAF\u{00c9}` wins over `cafe\u{0301}`.
    let map = with(BTreeMap::new(), "CAF\u{00c9}", Some(file(&f, b"upper-nfc")));
    let map = with(map, "cafe\u{0301}", Some(file(&f, b"lower-nfd")));
    let to2 = tree_of(&f, &map);
    let r2 = go(&mut f, &to2);
    assert_eq!(
        with_reasons(&f, &r2.unmaterialized),
        vec![("cafe\u{0301}".as_bytes().to_vec(), b"case clash".to_vec())]
    );
    assert_eq!(read(&f, "CAF\u{00c9}").unwrap(), b"upper-nfc");
    assert!(r2.rescues.is_empty(), "{r2:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to2);
}

#[cfg(windows)]
#[test]
fn windows_names_are_unmaterialized() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "nul.txt", Some(file(&f, b"x")));
    let map = with(map, "a.", Some(file(&f, b"y")));
    let map = with(map, "fine", Some(file(&f, b"z")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![
            (b"a.".to_vec(), b"trailing dot or space".to_vec()),
            (b"nul.txt".to_vec(), b"reserved name".to_vec()),
        ]
    );
    assert_eq!(read(&f, "fine").unwrap(), b"z");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_read_only_file_is_pending_until_retried() {
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let path = root(&f).join("a.txt");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(b"a.txt".to_vec(), b"read-only file".to_vec())]
    );
    assert_eq!(read(&f, "a.txt").unwrap(), b"one");
    // The wanted entry stays wanted across a Snapshot (Requirement 8.12).
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();
    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
    assert!(matches!(record_of(&f, "a.txt"), Some(PathState::Normal(_))));
    assert!(!snap(&mut f));
}

#[cfg(windows)]
#[test]
fn a_file_held_open_is_pending_until_retried() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut f = setup();
    write(&f, "a.txt", b"one");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"two"))));
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(b"a.txt".to_vec(), b"file in use".to_vec())]
    );
    drop(held);
    assert_eq!(read(&f, "a.txt").unwrap(), b"one");
    assert!(!snap(&mut f));
    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"two");
}

#[test]
fn conflict_entries_write_markers_and_read_back() {
    let mut f = setup();
    write(&f, "c.txt", b"mine\n");
    assert!(snap(&mut f));
    let store = f.repo.store();
    let conflict = Conflict {
        origin: ConflictOrigin::UndoRun,
        base: ConflictSide::entry(EntryKind::File, blob(&f, b"agent\n")),
        current: ConflictSide::entry(EntryKind::File, blob(&f, b"mine\n")),
        other: ConflictSide::entry(EntryKind::File, blob(&f, b"old\n")),
    };
    let cid = store.put(&conflict.encode().unwrap()).unwrap();
    let to = tree_of(
        &f,
        &with(
            current_flat(&f),
            "c.txt",
            Some(Entry {
                kind: EntryKind::Conflict,
                target: cid,
            }),
        ),
    );
    let r = go(&mut f, &to);
    assert!(r.rescues.is_empty());
    let text = read(&f, "c.txt").unwrap();
    assert!(text.starts_with(b"<<<<<<< current\nmine\n||||||| after agent run\nagent\n"));
    assert!(matches!(
        record_of(&f, "c.txt"),
        Some(PathState::ConflictWritten {
            written: Some(_),
            ..
        })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn resume_reuses_the_rescue_recorded_before_a_crash() {
    let mut f = setup();
    write(&f, "a.txt", b"tracked");
    assert!(snap(&mut f));
    write(&f, "a.txt", b"local bytes");
    let to = tree_of(
        &f,
        &with(current_flat(&f), "a.txt", Some(file(&f, b"checkout"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::RescueRecorded);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &to).is_err());
    fault::clear();
    let rescue_ops_before = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    assert_eq!(rescue_ops_before, 1);
    let recorded = f
        .idx
        .ops()
        .iter()
        .find(|op| op.op_type == op_type::RESCUE)
        .and_then(|op| op.created.first())
        .cloned()
        .unwrap();

    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();

    let rescue_ops_after = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .count();
    assert_eq!(
        rescue_ops_after, rescue_ops_before,
        "recovery must not append a duplicate rescue operation"
    );
    assert_eq!(content_in(&f, &recorded, "a.txt").unwrap(), b"local bytes");
    // Resume is conservative for content that is neither side: it leaves
    // the file for the following snapshot instead of rewriting or
    // duplicating the rescue. The bytes remain reachable in the recorded
    // rescue above.
    assert!(report.rescues.is_empty(), "{report:?}");
    assert!(report.left.contains(&b"a.txt".to_vec()), "{report:?}");
    assert_eq!(read(&f, "a.txt").unwrap(), b"local bytes");
    assert!(!marker_path(&f.repo).exists());
}

#[test]
fn repeating_a_rescue_for_the_same_tree_reuses_its_operation() {
    let mut f = setup();
    write(&f, "a.txt", b"tracked");
    assert!(snap(&mut f));
    let state = WcState::load(&f.repo).unwrap();
    let from = current_tree(&f);
    let parent = rescue_parent(f.repo.store(), &f.idx).unwrap();
    let entry = file(&f, b"local bytes");
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        state,
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        true,
        None,
    )
    .unwrap();
    let items = vec![(b"a.txt".to_vec(), entry)];

    ctx.rescue(items.clone()).unwrap();
    ctx.rescue(items).unwrap();
    let report = ctx.report.clone();
    drop(ctx);

    let rescues: Vec<_> = f
        .idx
        .ops()
        .iter()
        .filter(|op| op.op_type == op_type::RESCUE)
        .collect();
    assert_eq!(rescues.len(), 1, "duplicate rescue operation appended");
    assert_eq!(report.rescues.len(), 2);
    assert_eq!(report.rescues[0].op, report.rescues[1].op);
    assert_eq!(report.rescues[0].revision, report.rescues[1].revision);
}

#[test]
fn checkout_flushes_changed_working_tree_directories_before_committing() {
    let mut f = setup();
    write(&f, "dir/old.txt", b"old");
    assert!(snap(&mut f));
    // An untracked sibling keeps `dir` present, so its changed directory
    // entry must itself be flushed rather than only its parent.
    write(&f, "dir/.keep", b"keep");
    let mut map = current_flat(&f);
    map.remove(b"dir/old.txt".as_slice());
    let map = with(map, "new/nested.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);
    crate::repo::dir_flush_log::take();

    checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();

    let flushed = crate::repo::dir_flush_log::take();
    let sor_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        sor_flushes.len() >= 2,
        "WC_State and marker removal must flush .sor: {flushed:?}"
    );
    let state_flush = sor_flushes[sor_flushes.len() - 2];
    for expected in [root(&f), root(&f).join("dir"), root(&f).join("new")] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State: {flushed:?}"
        );
    }
}

#[test]
fn resumed_checkout_flushes_directories_of_already_visible_writes_and_removals() {
    let mut f = setup();
    write(&f, "keep_dir/old.txt", b"old");
    write(&f, "gone/sub/removed.txt", b"bye");
    assert!(snap(&mut f));
    // An untracked sibling keeps `keep_dir` present while `gone/sub` and
    // `gone` will be pruned as empty directories.
    write(&f, "keep_dir/.keep", b"keep");

    let mut map = current_flat(&f);
    map.remove(b"keep_dir/old.txt".as_slice());
    map.remove(b"gone/sub/removed.txt".as_slice());
    let map = with(map, "docs/nested/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // Stop right after the last planned path finishes, before Step 5's
    // directory flush, WC_State save, and marker removal.
    fault::set(|p| *p == Point::PathDone(3));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert!(root(&f).join("docs/nested/new.txt").exists());
    assert!(!root(&f).join("keep_dir/old.txt").exists());
    assert!(!root(&f).join("gone").exists());

    crate::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = crate::repo::dir_flush_log::take();
    let sor_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        sor_flushes.len() >= 3,
        "resume must flush .sor for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let marker_flush = sor_flushes[0];
    let state_flush = sor_flushes[sor_flushes.len() - 2];
    for expected in [
        root(&f),
        root(&f).join("keep_dir"),
        root(&f).join("docs"),
        root(&f).join("docs/nested"),
    ] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| marker_flush < position && position < state_flush),
            "{expected:?} was not flushed between marker barrier and WC_State on resume: {flushed:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn resumed_checkout_succeeds_beneath_unchanged_search_only_ancestor() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "private/docs/notes.txt", b"old");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/docs/notes.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    let docs = private.join("docs");
    fs::set_permissions(&docs, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o100)).unwrap();
    if File::open(&private).is_ok() {
        // Running as root: permissions don't block opening `private`.
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    // Stop right after replacing `private/docs/notes.txt`, before Step 5's
    // directory flush, WC_State save, and marker removal.
    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(read(&f, "private/docs/notes.txt").unwrap(), b"new");

    crate::repo::dir_flush_log::take();
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    let report = resumed.unwrap().unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = crate::repo::dir_flush_log::take();
    let sor_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        sor_flushes.len() >= 3,
        "resume must flush .sor for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = sor_flushes[sor_flushes.len() - 2];
    let docs_flush = flushed.iter().position(|dir| dir == &docs);
    assert!(
        docs_flush.is_some_and(|position| position < state_flush),
        "{docs:?} was not flushed before WC_State on resume: {flushed:?}"
    );
    assert!(
        !flushed.contains(&private),
        "unchanged search-only ancestor {private:?} should not be flushed: {flushed:?}"
    );
}

#[cfg(unix)]
#[test]
fn resumed_checkout_fails_closed_when_changed_parent_is_unreadable() {
    use std::os::unix::fs::PermissionsExt;

    let mut f = setup();
    write(&f, "private/keep.txt", b"keep");
    assert!(snap(&mut f));

    let map = with(
        current_flat(&f),
        "private/sub/new.txt",
        Some(file(&f, b"new")),
    );
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    let private = root(&f).join("private");
    // Write+execute without read: creating `private/sub` mutates `private`,
    // so `flush_dir(&private)` must fail closed until read access returns.
    fs::set_permissions(&private, fs::Permissions::from_mode(0o300)).unwrap();
    if File::open(&private).is_ok() {
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }

    fault::set(|p| *p == Point::PathDone(1));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(read(&f, "private/sub/new.txt").unwrap(), b"new");

    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    let still_marked = marker_path(&f.repo).exists();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(
            blocked,
            Err(CliError::Io { ref path, ref source })
                if path == &private && source.kind() == io::ErrorKind::PermissionDenied
        ),
        "expected PermissionDenied flushing changed parent {private:?}, got {blocked:?}"
    );
    assert!(still_marked, "marker must remain when barrier fails");

    crate::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(!marker_path(&f.repo).exists());
    let flushed = crate::repo::dir_flush_log::take();
    let sor_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, dir)| (dir == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        sor_flushes.len() >= 3,
        "resume must flush .sor for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = sor_flushes[sor_flushes.len() - 2];
    for expected in [private.clone(), private.join("sub")] {
        let position = flushed.iter().position(|dir| *dir == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on retry: {flushed:?}"
        );
    }
}

#[test]
fn resumed_checkout_flushes_parent_of_directory_recreated_after_plan() {
    let mut f = setup();
    write(&f, "first.txt", b"old");
    write(&f, "dir/keep.txt", b"keep");
    assert!(snap(&mut f));
    // `dir/sub` already exists when `planned_dirty_dirs` runs, so `dir` is
    // not initially planned as dirty.
    let dir = root(&f).join("dir");
    let sub = dir.join("sub");
    fs::create_dir(&sub).unwrap();

    let map = with(current_flat(&f), "first.txt", Some(file(&f, b"new")));
    let map = with(map, "dir/sub/new.txt", Some(file(&f, b"child")));
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);

    // After the first write finishes (so `planned_dirty_dirs` already ran),
    // remove the empty `dir/sub` so `make_parents` must recreate it, then
    // stop after `dir/sub/new.txt` is written and before Step 5 flushes.
    let sub_for_hook = sub.clone();
    fault::set(move |p| match p {
        Point::PathDone(1) => {
            fs::remove_dir(&sub_for_hook).unwrap();
            false
        }
        Point::PathDone(2) => true,
        _ => false,
    });
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    assert_eq!(read(&f, "dir/sub/new.txt").unwrap(), b"child");

    crate::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(report.written.is_empty());
    assert!(report.removed.is_empty());
    assert!(!marker_path(&f.repo).exists());

    let flushed = crate::repo::dir_flush_log::take();
    let sor_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (d == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        sor_flushes.len() >= 3,
        "resume must flush .sor for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = sor_flushes[sor_flushes.len() - 2];
    for expected in [root(&f), dir, sub] {
        let position = flushed.iter().position(|d| *d == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on resume: {flushed:?}"
        );
    }
}

#[test]
fn resume_finishes_a_checkout_a_crash_stopped() {
    let mut f = setup();
    write(&f, "a", b"1");
    write(&f, "b", b"2");
    write(&f, "c", b"3");
    assert!(snap(&mut f));
    let map = with(current_flat(&f), "a", Some(file(&f, b"10")));
    let map = with(map, "b", Some(file(&f, b"20")));
    let map = with(map, "c", None);
    let to = tree_of(&f, &map);
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::PathDone(2));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
    // A path the user changed meanwhile is left for the Snapshot.
    write(&f, "b", b"the user's");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.left, vec![b"b".to_vec()]);
    assert!(r.rescues.is_empty());
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "a").unwrap(), b"10");
    assert!(read(&f, "c").is_none());
    assert_eq!(read(&f, "b").unwrap(), b"the user's");
    assert!(snap(&mut f));
    assert_eq!(
        content_in(
            &f,
            &View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
                .unwrap()
                .working_copy,
            "b"
        )
        .unwrap(),
        b"the user's"
    );
}

#[test]
fn resume_removes_a_marker_whose_operation_was_never_recorded() {
    let mut f = setup();
    write(&f, "a", b"1");
    assert!(snap(&mut f));
    let from = current_tree(&f);
    let to = tree_of(&f, &with(current_flat(&f), "a", Some(file(&f, b"2"))));
    begin(&f.repo, &from, &to).unwrap();
    assert!(resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .is_none());
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "a").unwrap(), b"1");
    // No marker: nothing to do.
    assert!(resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .is_none());
}

#[test]
fn fault_points_fire_in_order() {
    let mut f = setup();
    write(&f, "a", b"1");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a", Some(file(&f, b"2"))));
    let seen = Rc::new(Cell::new(0u32));
    let s = Rc::clone(&seen);
    fault::set(move |p| {
        let bit = match p {
            Point::MarkerWritten => 1,
            Point::Started => 2,
            Point::BeforeReplace(_) => 4,
            Point::PathDone(_) => 8,
            Point::RescueRecorded => 16,
            Point::TempCreated(_) => 32,
            Point::RetryWait(_) => 0,
        };
        s.set(s.get() | bit);
        false
    });
    go(&mut f, &to);
    fault::clear();
    assert_eq!(seen.get(), 1 | 2 | 4 | 8 | 32);
}

#[cfg(unix)]
#[test]
fn a_symlinked_parent_is_replaced_never_written_through() {
    let mut f = setup();
    let outside = root(&f).with_extension("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root(&f).join("link")).unwrap();
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "link/x", Some(file(&f, b"inside"))),
    );
    let r = go(&mut f, &to);
    assert!(!outside.join("x").exists(), "wrote through a link");
    let meta = fs::symlink_metadata(root(&f).join("link")).unwrap();
    assert!(is_real_dir(&meta));
    assert_eq!(read(&f, "link/x").unwrap(), b"inside");
    assert!(r.rescues.is_empty(), "the link was recorded: {r:?}");
    fs::remove_dir_all(&outside).unwrap();
}

#[cfg(unix)]
#[test]
fn the_execute_bit_is_set_and_cleared() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = setup();
    write(&f, "run", b"#!/bin/sh\n");
    assert!(snap(&mut f));
    let exec = Entry {
        kind: EntryKind::Executable,
        target: blob(&f, b"#!/bin/sh\n"),
    };
    let to = tree_of(&f, &with(current_flat(&f), "run", Some(exec)));
    let back = current_tree(&f);
    go(&mut f, &to);
    let mode = fs::metadata(root(&f).join("run"))
        .unwrap()
        .permissions()
        .mode();
    assert_ne!(mode & 0o100, 0);
    assert!(!snap(&mut f));
    go(&mut f, &back);
    let mode = fs::metadata(root(&f).join("run"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0);
}

#[test]
fn symlinks_round_trip_or_fall_back_to_a_file() {
    let mut f = setup();
    let link = Entry {
        kind: EntryKind::Symlink,
        target: blob(&f, b"target.txt"),
    };
    let map = with(BTreeMap::new(), "l", Some(link));
    let map = with(map, "target.txt", Some(file(&f, b"t")));
    let to = tree_of(&f, &map);
    go(&mut f, &to);
    match record_of(&f, "l") {
        Some(PathState::Normal(_)) => {
            let t = fs::read_link(root(&f).join("l")).unwrap();
            assert_eq!(t, Path::new("target.txt"));
        }
        Some(PathState::SymlinkAsFile { .. }) => {
            #[cfg(unix)]
            panic!("unix makes real links");
            #[cfg(not(unix))]
            assert_eq!(read(&f, "l").unwrap(), b"target.txt");
        }
        other => panic!("{other:?}"),
    }
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn marker_text_round_trips() {
    let a = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"a");
    let b = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"b");
    let text = format!("from = {}\nto = {}\n", a.render(), b.render());
    assert_eq!(
        parse_marker(text.as_bytes()),
        Some(Marker {
            from: a.clone(),
            to: b.clone(),
            nonce: None,
            dirty: MarkerDirty::Legacy,
        })
    );
    let with_nonce = format!(
        "from = {}\nto = {}\nnonce = 0123456789abcdef\n",
        a.render(),
        b.render()
    );
    assert_eq!(
        parse_marker(with_nonce.as_bytes()),
        Some(Marker {
            from: a.clone(),
            to: b.clone(),
            nonce: Some("0123456789abcdef".to_string()),
            dirty: MarkerDirty::Legacy,
        })
    );
    let pending = Marker {
        from: a.clone(),
        to: b.clone(),
        nonce: Some("0123456789abcdef".to_string()),
        dirty: MarkerDirty::Pending,
    };
    assert_eq!(
        parse_marker(format_marker(&pending).as_bytes()),
        Some(pending)
    );
    let planned = Marker {
        from: a.clone(),
        to: b.clone(),
        nonce: Some("0123456789abcdef".to_string()),
        dirty: MarkerDirty::Planned(BTreeSet::from([
            Vec::new(),
            b"private/docs".to_vec(),
            b"nonutf8/\xff/dir".to_vec(),
        ])),
    };
    assert_eq!(
        parse_marker(format_marker(&planned).as_bytes()),
        Some(planned)
    );
    let escape_dir = format!(
        "from = {}\nto = {}\ndirty = planned\ndir = {}\n",
        a.render(),
        b.render(),
        hex::encode(b"../escape")
    );
    assert_eq!(parse_marker(escape_dir.as_bytes()), None);
    assert_eq!(parse_marker(b"from = x\nto = y\n"), None);
    let no_newline = format!("from = {}\nto = {}", a.render(), b.render());
    assert_eq!(parse_marker(no_newline.as_bytes()), None);
}

#[test]
fn link_targets_naming_tree_directories() {
    let mut f = setup();
    let map = with(BTreeMap::new(), "d/e/f", Some(file(&f, b"x")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let old = WcState::default();
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        parent,
        &from,
        &to,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    assert!(ctx.link_names_dir(b"x/l", b"../d"));
    assert!(ctx.link_names_dir(b"l", b"d/e"));
    assert!(ctx.link_names_dir(b"d/l", b"e\\"));
    assert!(!ctx.link_names_dir(b"l", b"../d"));
    assert!(!ctx.link_names_dir(b"l", b"/d"));
    assert!(!ctx.link_names_dir(b"l", b"d/e/f"));
    assert!(!ctx.link_names_dir(b"l", b"C:\\d"));
    assert!(ctx.link_names_dir(b"l", b"."));
    assert!(ctx.link_names_dir(b"d/l", b".."));
    assert_eq!(
        ctx.link_names_dir(b"l", b"D/E"),
        f.repo.config().case_insensitive
    );
}

#[test]
fn temp_names_bound_multibyte_names_by_bytes() {
    let name = "\u{1F600}".repeat(62);
    assert_eq!(name.len(), 248);
    let temp = temp_path(&Path::new("dir").join(&name)).unwrap();
    let temp = temp.file_name().unwrap().to_str().unwrap();
    let prefix = temp
        .strip_prefix('.')
        .unwrap()
        .split(".sor-tmp-")
        .next()
        .unwrap();
    assert!(prefix.len() <= 64);
    assert_eq!(prefix, "\u{1F600}".repeat(16));
}

#[test]
fn removals_go_deepest_first_and_writes_shallowest_first() {
    let mut f = setup();
    write(&f, "a/b/c", b"1");
    write(&f, "a/z", b"2");
    assert!(snap(&mut f));
    let map = with(BTreeMap::new(), "a", Some(file(&f, b"file now")));
    let map = with(map, "q/r/s", Some(file(&f, b"deep")));
    let map = with(map, "q/t", Some(file(&f, b"shallow")));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(
        r.removed,
        vec![b"a/z".to_vec(), b"a/b/c".to_vec()]
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
    );
    assert_eq!(
        r.written,
        vec![b"a".to_vec(), b"q/t".to_vec(), b"q/r/s".to_vec()]
    );
    assert!(!snap(&mut f));
}

#[cfg(windows)]
#[test]
fn retry_rescues_edits_saved_while_file_was_held_open() {
    use std::cell::RefCell;
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ (1) | FILE_SHARE_WRITE (2), without FILE_SHARE_DELETE (4).
    const SHARE_RW: u32 = 1 | 2;

    let mut f = setup();
    write(&f, "a.txt", b"draft 1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "a.txt", Some(file(&f, b"target"))),
    );

    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(SHARE_RW)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let held = RefCell::new(Some(handle));
    fault::set(move |p| {
        if matches!(p, Point::RetryWait(path) if path == b"a.txt") {
            if let Some(mut file) = held.borrow_mut().take() {
                file.seek(SeekFrom::Start(0)).unwrap();
                file.set_len(0).unwrap();
                file.write_all(b"draft 2").unwrap();
                file.sync_all().unwrap();
                // Handle drops here, releasing the lock before the next retry attempt.
            }
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();

    assert!(r.pending.is_empty(), "expected retry to succeed: {r:?}");
    assert_eq!(r.written, vec![b"a.txt".to_vec()]);
    assert_eq!(read(&f, "a.txt").unwrap(), b"target");
    assert_eq!(r.rescues.len(), 1, "draft 2 must be rescued: {r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"draft 2"
    );
    assert!(!snap(&mut f));
}

#[cfg(windows)]
#[test]
fn retry_remove_rescues_edits_saved_while_file_was_held_open() {
    use std::cell::RefCell;
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_RW: u32 = 1 | 2;

    let mut f = setup();
    write(&f, "a.txt", b"draft 1");
    assert!(snap(&mut f));
    let to = tree_of(&f, &with(current_flat(&f), "a.txt", None));

    let handle = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(SHARE_RW)
        .open(root(&f).join("a.txt"))
        .unwrap();
    let held = RefCell::new(Some(handle));
    fault::set(move |p| {
        if matches!(p, Point::RetryWait(path) if path == b"a.txt") {
            if let Some(mut file) = held.borrow_mut().take() {
                file.seek(SeekFrom::Start(0)).unwrap();
                file.set_len(0).unwrap();
                file.write_all(b"draft 2").unwrap();
                file.sync_all().unwrap();
            }
        }
        false
    });
    let r = go(&mut f, &to);
    fault::clear();

    assert!(r.pending.is_empty(), "expected retry to succeed: {r:?}");
    assert_eq!(r.removed, vec![b"a.txt".to_vec()]);
    assert!(read(&f, "a.txt").is_none());
    assert_eq!(r.rescues.len(), 1, "draft 2 must be rescued: {r:?}");
    assert_eq!(
        content_in(&f, &r.rescues[0].revision, "a.txt").unwrap(),
        b"draft 2"
    );
    assert!(!snap(&mut f));
}

fn dir_entries(dir: impl AsRef<Path>) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().to_string_lossy().into_owned();
            (name != ".sor").then_some(name)
        })
        .collect();
    out.sort();
    out
}

#[test]
fn case_only_rename_writes_new_spelling_both_directions() {
    let mut f = setup();
    write(&f, "readme.txt", b"hello");
    assert!(snap(&mut f));

    let upper = tree_of(
        &f,
        &with(BTreeMap::new(), "README.txt", Some(file(&f, b"hello"))),
    );
    let r = go(&mut f, &upper);
    assert!(r.rescues.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["README.txt"]);
    assert_eq!(read(&f, "README.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), upper);

    let lower = tree_of(
        &f,
        &with(BTreeMap::new(), "readme.txt", Some(file(&f, b"hello"))),
    );
    let r = go(&mut f, &lower);
    assert!(r.rescues.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    assert_eq!(read(&f, "readme.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), lower);
}

#[test]
fn case_only_rename_survives_crash_and_resume() {
    // Crash before removal, unedited -> resume completes the rename.
    let mut f = setup();
    write(&f, "readme.txt", b"hello");
    assert!(snap(&mut f));
    let upper = tree_of(
        &f,
        &with(BTreeMap::new(), "README.txt", Some(file(&f, b"hello"))),
    );
    let from = record_restore(&mut f, &upper);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &upper).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["README.txt"]);
    assert_eq!(read(&f, "README.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));

    // Crash after removal (PathDone(1)) -> resume writes the new spelling.
    let lower = tree_of(
        &f,
        &with(BTreeMap::new(), "readme.txt", Some(file(&f, b"hello"))),
    );
    let from = record_restore(&mut f, &lower);
    fault::set(|p| *p == Point::PathDone(1));
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &lower).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty());
    assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    assert_eq!(read(&f, "readme.txt").unwrap(), b"hello");
    assert!(!snap(&mut f));

    // Crash before removal, user edits source spelling -> resume leaves edit intact.
    let from = record_restore(&mut f, &upper);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &upper).is_err());
    fault::clear();
    write(&f, "readme.txt", b"edited");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.contains(&b"readme.txt".to_vec()));
    if f.repo.config().case_insensitive {
        assert_eq!(dir_entries(root(&f)), vec!["readme.txt"]);
    }
    assert_eq!(read(&f, "readme.txt").unwrap(), b"edited");
}

#[test]
fn blocked_file_to_directory_replacement_resumes_after_clearing_readonly() {
    let mut f = setup();
    write(&f, "config", b"old");
    assert!(snap(&mut f));
    let path = root(&f).join("config");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();

    let to = tree_of(
        &f,
        &with(
            BTreeMap::new(),
            "config/settings.toml",
            Some(file(&f, b"new")),
        ),
    );
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(b"config".to_vec(), b"read-only file".to_vec())]
    );
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(
            b"config/settings.toml".to_vec(),
            reason::PATH_IN_THE_WAY.to_vec()
        )]
    );
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Pending { wanted: None, .. })
    ));
    assert!(matches!(
        record_of(&f, "config/settings.toml"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Retrying while still read-only must keep both the pending removal and
    // the blocked replacement record intact.
    let r_still_blocked = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(
        with_reasons(&f, &r_still_blocked.pending),
        vec![(b"config".to_vec(), b"read-only file".to_vec())]
    );
    assert!(matches!(
        record_of(&f, "config/settings.toml"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();

    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.removed, vec![b"config".to_vec()]);
    assert_eq!(r.written, vec![b"config/settings.toml".to_vec()]);
    assert_eq!(read(&f, "config/settings.toml").unwrap(), b"new");
    assert!(record_of(&f, "config").is_none());
    assert!(matches!(
        record_of(&f, "config/settings.toml"),
        Some(PathState::Normal(_))
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn blocked_directory_to_file_replacement_resumes_after_clearing_readonly() {
    let mut f = setup();
    write(&f, "config/sub/settings.toml", b"old");
    assert!(snap(&mut f));
    let path = root(&f).join("config/sub/settings.toml");
    let mut perm = fs::metadata(&path).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&path, perm.clone()).unwrap();

    let to = tree_of(&f, &with(BTreeMap::new(), "config", Some(file(&f, b"new"))));
    let r = go(&mut f, &to);
    assert_eq!(
        with_reasons(&f, &r.pending),
        vec![(
            b"config/sub/settings.toml".to_vec(),
            b"read-only file".to_vec()
        )]
    );
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(b"config".to_vec(), reason::DIRECTORY_IN_THE_WAY.to_vec())]
    );
    assert!(matches!(
        record_of(&f, "config/sub/settings.toml"),
        Some(PathState::Pending { wanted: None, .. })
    ));
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Retrying while still read-only must keep the blocked parent target.
    let r_still_blocked = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(
        with_reasons(&f, &r_still_blocked.pending),
        vec![(
            b"config/sub/settings.toml".to_vec(),
            b"read-only file".to_vec()
        )]
    );
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Unmaterialized { .. })
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    fs::set_permissions(&path, perm).unwrap();

    let r = retry_pending_report(&f.repo, &mut f.idx, &f.device).unwrap();
    assert_eq!(r.removed, vec![b"config/sub/settings.toml".to_vec()]);
    assert_eq!(r.written, vec![b"config".to_vec()]);
    assert_eq!(read(&f, "config").unwrap(), b"new");
    assert!(record_of(&f, "config/sub/settings.toml").is_none());
    assert!(matches!(
        record_of(&f, "config"),
        Some(PathState::Normal(_))
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn resolving_case_clash_materializes_surviving_entry() {
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    let readme_entry = file(&f, b"lower");
    let map = with(BTreeMap::new(), "README", Some(file(&f, b"upper")));
    let map = with(map, "readme", Some(readme_entry.clone()));
    let clash = tree_of(&f, &map);
    let r = go(&mut f, &clash);
    assert_eq!(r.written, vec![b"README".to_vec()]);
    assert!(matches!(
        record_of(&f, "readme"),
        Some(PathState::Unmaterialized { .. })
    ));

    // Drop README while keeping the exact same readme entry.
    let resolved = tree_of(&f, &with(BTreeMap::new(), "readme", Some(readme_entry)));
    let r = go(&mut f, &resolved);
    assert_eq!(r.removed, vec![b"README".to_vec()]);
    assert_eq!(r.written, vec![b"readme".to_vec()]);
    assert_eq!(dir_entries(root(&f)), vec!["readme"]);
    assert_eq!(read(&f, "readme").unwrap(), b"lower");
    assert!(matches!(
        record_of(&f, "readme"),
        Some(PathState::Normal(_))
    ));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), resolved);

    // Also test a previously unmaterialized directory subtree becoming legal.
    let map = with(BTreeMap::new(), "DIR", Some(file(&f, b"blocker")));
    let map = with(map, "dir/nested.txt", Some(file(&f, b"nested")));
    let dir_clash = tree_of(&f, &map);
    let r = go(&mut f, &dir_clash);
    assert_eq!(r.written, vec![b"DIR".to_vec()]);
    assert!(matches!(
        record_of(&f, "dir"),
        Some(PathState::Unmaterialized { .. })
    ));

    let dir_resolved = tree_of(
        &f,
        &with(BTreeMap::new(), "dir/nested.txt", Some(file(&f, b"nested"))),
    );
    let r = go(&mut f, &dir_resolved);
    assert_eq!(r.removed, vec![b"DIR".to_vec()]);
    assert_eq!(r.written, vec![b"dir/nested.txt".to_vec()]);
    assert_eq!(read(&f, "dir/nested.txt").unwrap(), b"nested");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), dir_resolved);
}

#[test]
fn resume_leaves_edited_parent_file_blocking_target_directory() {
    let mut f = setup();
    write(&f, "config", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    // User edits the blocking parent file while checkout is interrupted.
    write(&f, "config", b"user edit");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(
        r.rescues.is_empty(),
        "edited parent must not be rescued: {r:?}"
    );
    assert!(r.left.contains(&b"config".to_vec()));
    assert!(r.left.contains(&b"config/defaults".to_vec()));
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "config").unwrap(), b"user edit");
    assert!(snap(&mut f));
    assert_eq!(
        content_in(
            &f,
            &View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
                .unwrap()
                .working_copy,
            "config"
        )
        .unwrap(),
        b"user edit"
    );
}

#[test]
fn resume_cleans_abandoned_temp_file_without_touching_unrelated_files() {
    let mut f = setup();
    write(&f, "config.toml", b"old");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "config.toml", Some(file(&f, b"new"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"config.toml"));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    let temps_before: Vec<String> = dir_entries(root(&f))
        .into_iter()
        .filter(|n| n.contains(".sor-tmp-"))
        .collect();
    assert_eq!(
        temps_before.len(),
        1,
        "expected abandoned temp file: {temps_before:?}"
    );

    // An unrelated file with a different nonce and a user backup that adds
    // a suffix to our own temp name must both be preserved by recovery.
    write(&f, ".other.sor-tmp-0000000000000000-1", b"keep");
    let backup = format!("{}.bak", temps_before[0]);
    write(&f, &backup, b"user backup");

    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"config.toml".to_vec()]);
    assert_eq!(read(&f, "config.toml").unwrap(), b"new");
    assert_eq!(
        read(&f, ".other.sor-tmp-0000000000000000-1").unwrap(),
        b"keep"
    );
    assert_eq!(read(&f, &backup).unwrap(), b"user backup");
    assert!(
        !root(&f).join(&temps_before[0]).exists(),
        "abandoned temp file {} was not cleaned up",
        temps_before[0]
    );
    fs::remove_file(root(&f).join(".other.sor-tmp-0000000000000000-1")).unwrap();
    fs::remove_file(root(&f).join(&backup)).unwrap();
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Nested file-to-directory replacement must not fail temp cleanup when
    // the source file still blocks the nested target directory.
    write(&f, "nest", b"file");
    assert!(snap(&mut f));
    let nested = tree_of(
        &f,
        &with(BTreeMap::new(), "nest/sub/leaf.txt", Some(file(&f, b"ok"))),
    );
    let from = record_restore(&mut f, &nested);
    fault::set(|p| *p == Point::Started);
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &nested).is_err());
    fault::clear();
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"nest/sub/leaf.txt".to_vec()]);
    assert_eq!(read(&f, "nest/sub/leaf.txt").unwrap(), b"ok");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), nested);
}

/// Crashes a Checkout to `to` before it changes anything.
fn crash_before_changes(f: &mut Fixture, to: &ObjectId) {
    let from = record_restore(f, to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, to);
    fault::clear();
    assert!(crashed.is_err());
    assert!(marker_path(&f.repo).exists());
}

#[test]
fn resume_replaces_case_renamed_parent_file_with_directory() {
    // Unchanged blocker: recovery removes `CONFIG` and writes
    // `config/defaults`.
    let mut f = setup();
    if !f.repo.config().case_insensitive {
        return;
    }
    write(&f, "CONFIG", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    crash_before_changes(&mut f, &to);
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.left.is_empty(), "{r:?}");
    assert!(r.rescues.is_empty(), "{r:?}");
    assert_eq!(r.removed, vec![b"CONFIG".to_vec()]);
    assert_eq!(r.written, vec![b"config/defaults".to_vec()]);
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(dir_entries(root(&f)), vec!["config"]);
    assert_eq!(read(&f, "config/defaults").unwrap(), b"d1");
    assert_no_temp_files(&root(&f));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // Edited blocker: recovery leaves both the edit and the write.
    let mut f = setup();
    write(&f, "CONFIG", b"v1");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(BTreeMap::new(), "config/defaults", Some(file(&f, b"d1"))),
    );
    crash_before_changes(&mut f, &to);
    write(&f, "CONFIG", b"user edit");
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(r.removed.is_empty(), "{r:?}");
    assert!(r.written.is_empty(), "{r:?}");
    assert!(r.left.contains(&b"CONFIG".to_vec()));
    assert!(r.left.contains(&b"config/defaults".to_vec()));
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(dir_entries(root(&f)), vec!["CONFIG"]);
    assert_eq!(read(&f, "CONFIG").unwrap(), b"user edit");
    assert!(snap(&mut f));
    let wc = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap())
        .unwrap()
        .working_copy;
    assert_eq!(content_in(&f, &wc, "CONFIG").unwrap(), b"user edit");
}

/// Makes `dir` unlistable (`false`) or listable again (`true`).
fn set_listable(dir: &Path, listable: bool) {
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

#[test]
fn resume_skips_an_unlistable_directory_it_never_stages_into() {
    let mut f = setup();
    write(&f, "private/a", b"a");
    write(&f, "notes.txt", b"old");
    assert!(snap(&mut f));
    let to = tree_of(
        &f,
        &with(current_flat(&f), "notes.txt", Some(file(&f, b"new"))),
    );
    let from = record_restore(&mut f, &to);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"notes.txt"));
    assert!(checkout(&f.repo, &mut f.idx, &f.device, &from, &to).is_err());
    fault::clear();
    let private = root(&f).join("private");
    set_listable(&private, false);
    if fs::read_dir(&private).is_ok() {
        // Running as root: permissions don't stop listing, nothing to test.
        set_listable(&private, true);
        return;
    }
    let r = resume_report(&f.repo, &mut f.idx, &f.device);
    set_listable(&private, true);
    let r = r.unwrap().unwrap();
    assert_eq!(r.written, vec![b"notes.txt".to_vec()]);
    assert!(r.left.is_empty(), "{r:?}");
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "notes.txt").unwrap(), b"new");
    assert_eq!(read(&f, "private/a").unwrap(), b"a");
    assert_no_temp_files(&root(&f));
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);

    // A directory the write plan stages into must be listed: recovery
    // stops until it can check it for abandoned temp files.
    let to = tree_of(
        &f,
        &with(current_flat(&f), "private/a", Some(file(&f, b"a2"))),
    );
    crash_before_changes(&mut f, &to);
    set_listable(&private, false);
    let blocked = resume_report(&f.repo, &mut f.idx, &f.device);
    set_listable(&private, true);
    assert!(blocked.is_err(), "{blocked:?}");
    assert!(marker_path(&f.repo).exists());
    let r = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(r.written, vec![b"private/a".to_vec()]);
    assert!(!marker_path(&f.repo).exists());
    assert_eq!(read(&f, "private/a").unwrap(), b"a2");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn link_names_dir_ignores_case_clash_loser_directories() {
    let mut f = setup();
    // Winning file `Docs` clashes with losing directory `docs/index`.
    let map = with(BTreeMap::new(), "Docs", Some(file(&f, b"file")));
    let map = with(map, "docs/index", Some(file(&f, b"dir leaf")));
    let to = tree_of(&f, &map);
    let from = current_tree(&f);
    let mut cache = TreeCache::new(f.repo.store());
    let to_root = cache.load(&to).unwrap();
    let mut plan = Plan::default();
    plan_tree(
        &mut cache,
        &to_root,
        None,
        b"",
        NTFS,
        &BTreeSet::new(),
        false,
        &mut plan,
    )
    .unwrap();
    let parent = f.idx.ops()[0].output_view.clone();
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        &to,
        plan.unmat.keys().cloned().collect(),
        cache,
        false,
        None,
    )
    .unwrap();
    assert!(plan.unmat.contains_key(b"docs".as_slice()));
    assert!(!ctx.link_names_dir(b"l", b"DOCS"));
    assert!(!ctx.link_names_dir(b"l", b"docs"));
    drop(ctx);

    // Reverse: winning directory `Docs/index` clashes with losing file `docs`.
    let map = with(BTreeMap::new(), "Docs/index", Some(file(&f, b"dir leaf")));
    let map = with(map, "docs", Some(file(&f, b"file")));
    let to2 = tree_of(&f, &map);
    let mut cache2 = TreeCache::new(f.repo.store());
    let to_root2 = cache2.load(&to2).unwrap();
    let mut plan2 = Plan::default();
    plan_tree(
        &mut cache2,
        &to_root2,
        None,
        b"",
        NTFS,
        &BTreeSet::new(),
        false,
        &mut plan2,
    )
    .unwrap();
    let parent2 = f.idx.ops()[0].output_view.clone();
    let mut ctx2 = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent2,
        &from,
        &to2,
        plan2.unmat.keys().cloned().collect(),
        cache2,
        false,
        None,
    )
    .unwrap();
    assert!(plan2.unmat.contains_key(b"docs".as_slice()));
    assert_eq!(
        ctx2.link_names_dir(b"l", b"DOCS"),
        f.repo.config().case_insensitive
    );
    assert!(ctx2.link_names_dir(b"l", b"Docs"));
}

#[test]
fn plan_tree_reads_each_changed_directory_once_and_skips_unchanged_subtrees() {
    use std::cell::RefCell;

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
    }
    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    let store = pqvcs_kernel::store::MemoryStore::new(pqvcs_kernel::hash::HashAlgorithm::Sha384);
    let mk_file = |content: &[u8]| {
        let blob = pqvcs_kernel::object::Blob {
            content: content.to_vec(),
        };
        Entry {
            kind: EntryKind::File,
            target: store.put(&blob.encode().unwrap()).unwrap(),
        }
    };

    let mut from_map = BTreeMap::new();
    for d in 0..20 {
        for f in 0..5 {
            let p = format!("pkg_{d:02}/sub/f_{f:02}.txt").into_bytes();
            from_map.insert(p.clone(), mk_file(&p));
        }
    }
    let from_id = build_tree(&store, &from_map).unwrap();

    let mut to_map = from_map.clone();
    to_map.insert(b"pkg_00/sub/f_00.txt".to_vec(), mk_file(b"edited"));
    let to_id = build_tree(&store, &to_map).unwrap();

    let counting = CountingStore {
        inner: &store,
        gets: RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&counting);
    let to_root = cache.load(&to_id).unwrap();
    let from_root = cache.load(&from_id).unwrap();
    let mut plan = Plan::default();
    plan_tree(
        &mut cache,
        &to_root,
        Some(&from_root),
        b"",
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        &mut plan,
    )
    .unwrap();
    let diff = cache
        .diff_trees_with(&from_id, &to_id, EmptyDirs::Omit)
        .unwrap();
    assert_eq!(plan.wanted.len(), 1);
    assert_eq!(diff.len(), 1);

    let gets = counting.gets.borrow();
    let unique: HashSet<ObjectId> = gets.iter().cloned().collect();
    assert_eq!(
        gets.len(),
        unique.len(),
        "no object should be read more than once across plan_tree and diff_trees_with"
    );
    // At most: to_root, from_root, to pkg_00, from pkg_00, to pkg_00/sub, from pkg_00/sub, edited blob (7 reads).
    assert!(
        gets.len() <= 7,
        "unchanged sibling subtrees must not be read (got {} reads)",
        gets.len()
    );
}

#[test]
fn put_path_removes_descendants_and_ancestors_without_touching_neighbors() {
    let mk = |tag: &[u8]| Entry {
        kind: EntryKind::File,
        target: ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, tag),
    };
    let mut map = BTreeMap::new();
    map.insert(b"a-1".to_vec(), mk(b"a-1"));
    map.insert(b"a.txt".to_vec(), mk(b"a.txt"));
    map.insert(b"a/x".to_vec(), mk(b"ax"));
    map.insert(b"a/y/z".to_vec(), mk(b"ayz"));
    map.insert(b"a0".to_vec(), mk(b"a0"));

    put_path(&mut map, b"a".to_vec(), mk(b"file-a"));
    assert_eq!(map.get(b"a".as_slice()), Some(&mk(b"file-a")));
    assert!(!map.contains_key(b"a/x".as_slice()));
    assert!(!map.contains_key(b"a/y/z".as_slice()));
    assert!(map.contains_key(b"a-1".as_slice()));
    assert!(map.contains_key(b"a.txt".as_slice()));
    assert!(map.contains_key(b"a0".as_slice()));

    put_path(&mut map, b"a/new".to_vec(), mk(b"anew"));
    assert!(!map.contains_key(b"a".as_slice()));
    assert_eq!(map.get(b"a/new".as_slice()), Some(&mk(b"anew")));
}

#[test]
fn batched_checkout_cleans_up_unused_temps_on_mid_batch_fault_and_flushes_dirty_dirs() {
    let mut f = setup();
    let paths = [
        "d1/a.txt", "d1/b.txt", "d2/c.txt", "d2/d.txt", "d3/e.txt", "d3/f.txt",
    ];
    for p in paths {
        write(&f, p, b"v1");
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to_v2 = tree_of(&f, &map);
    let from = record_restore(&mut f, &to_v2);

    // Mid-batch fault at BeforeReplace on the 3rd file of a 6-file same-depth batch:
    // its own temp and all remaining unused staged temps must be cleaned up immediately.
    fault::set(|p| matches!(p, Point::BeforeReplace(path) if path == b"d2/c.txt"));
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to_v2);
    fault::clear();
    assert!(crashed.is_err());
    assert_no_temp_files(&root(&f));
    assert_eq!(read(&f, "d1/a.txt").unwrap(), b"v2-d1/a.txt");
    assert_eq!(read(&f, "d1/b.txt").unwrap(), b"v2-d1/b.txt");
    assert_eq!(read(&f, "d2/c.txt").unwrap(), b"v1");

    // Resuming finishes the remaining files and flushes all dirty directories before WC_State.
    crate::repo::dir_flush_log::take();
    let report = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(
        report.written,
        vec![
            b"d2/c.txt".to_vec(),
            b"d2/d.txt".to_vec(),
            b"d3/e.txt".to_vec(),
            b"d3/f.txt".to_vec(),
        ]
    );
    assert_no_temp_files(&root(&f));
    for p in paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
    let flushed = crate::repo::dir_flush_log::take();
    let sor_flushes: Vec<usize> = flushed
        .iter()
        .enumerate()
        .filter_map(|(idx, d)| (d == f.repo.dir()).then_some(idx))
        .collect();
    assert!(
        sor_flushes.len() >= 3,
        "resume must flush .sor for marker durability, WC_State, and marker removal: {flushed:?}"
    );
    let state_flush = sor_flushes[sor_flushes.len() - 2];
    for expected in [
        root(&f).join("d1"),
        root(&f).join("d2"),
        root(&f).join("d3"),
    ] {
        let position = flushed.iter().position(|d| *d == expected);
        assert!(
            position.is_some_and(|position| position < state_flush),
            "{expected:?} was not flushed before WC_State on resume: {flushed:?}"
        );
    }

    // Mid-batch fault at TempCreated on the 3rd file: only that file's abandoned temp
    // remains for recovery, while unused staged temps for later files are cleaned up.
    let mut map3 = current_flat(&f);
    for p in paths {
        map3 = with(map3, p, Some(file(&f, format!("v3-{p}").as_bytes())));
    }
    let to_v3 = tree_of(&f, &map3);
    let from3 = record_restore(&mut f, &to_v3);
    fault::set(|p| matches!(p, Point::TempCreated(path) if path == b"d2/c.txt"));
    let crashed3 = checkout(&f.repo, &mut f.idx, &f.device, &from3, &to_v3);
    fault::clear();
    assert!(crashed3.is_err());

    let d2_temps: Vec<String> = dir_entries(root(&f).join("d2"))
        .into_iter()
        .filter(|n| n.contains(".sor-tmp-"))
        .collect();
    let d3_temps: Vec<String> = dir_entries(root(&f).join("d3"))
        .into_iter()
        .filter(|n| n.contains(".sor-tmp-"))
        .collect();
    assert_eq!(
        d2_temps.len(),
        1,
        "expected only d2/c.txt abandoned temp in d2: {d2_temps:?}"
    );
    assert!(
        d2_temps[0].starts_with(".c.txt.sor-tmp-"),
        "unexpected temp in d2: {d2_temps:?}"
    );
    assert!(
        d3_temps.is_empty(),
        "unused temps in d3 should be cleaned up on mid-batch fault: {d3_temps:?}"
    );

    let report3 = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    assert_eq!(report3.written.len(), 4);
    assert_no_temp_files(&root(&f));
    for p in paths {
        assert_eq!(read(&f, p).unwrap(), format!("v3-{p}").as_bytes());
    }
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to_v3);
}

/// Signature-dependent tests for the M3 submodule checkout rules: they
/// record restore Operations, so the backend filter includes them.
#[cfg(test)]
#[path = "git_tests.rs"]
mod git_tests;

#[test]
fn ancestor_lookups_scale_with_unique_directories() {
    let mut f = setup();
    let mut paths = Vec::new();
    // 40 depth-3 files across 8 unique ancestor directories:
    // d0, d0/s0, d0/s0/t0, d0/s0/t1, d1, d1/s0, d1/s0/t0, d1/s0/t1.
    for d in 0..2 {
        for t in 0..2 {
            for i in 0..10 {
                let p = format!("d{d}/s0/t{t}/file_{i}.txt");
                write(&f, &p, format!("v1-{p}").as_bytes());
                paths.push(p);
            }
        }
    }
    assert!(snap(&mut f));

    let mut map = current_flat(&f);
    for p in &paths {
        map = with(map, p, Some(file(&f, format!("v2-{p}").as_bytes())));
    }
    let to = tree_of(&f, &map);

    checkout_probe::reset();
    let r = go(&mut f, &to);
    let counts = checkout_probe::counts();

    assert_eq!(r.written.len(), 40);
    // Uncached checkout walks 4 * W * d = 4 * 40 * 3 = 480 ancestors.
    // With DirFdCache / DirCache, each of the 8 unique ancestor directories
    // is verified once.
    assert_eq!(
        counts.ancestor_lookups, 8,
        "expected 1 lookup per unique ancestor dir (8), got {counts:?}"
    );
    for p in &paths {
        assert_eq!(read(&f, p).unwrap(), format!("v2-{p}").as_bytes());
    }
}

#[cfg(unix)]
#[test]
fn non_racy_recheck_reuses_step3_read_while_racy_and_edited_files_reread() {
    let mut f = setup();
    let paths = [
        "a/b/c/f0.txt",
        "a/b/c/f1.txt",
        "a/b/c/f2.txt",
        "a/b/c/f3.txt",
    ];
    for p in paths {
        write(&f, p, b"v1-data");
    }
    assert!(snap(&mut f));

    // Part 1: files just created are inside the racy-clean window, so Step 4
    // must re-read every file instead of reusing Step 3.
    let mut map_v2 = current_flat(&f);
    for p in paths {
        map_v2 = with(map_v2, p, Some(file(&f, b"v2-data")));
    }
    let to_v2 = tree_of(&f, &map_v2);
    checkout_probe::reset();
    let r1 = go(&mut f, &to_v2);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 4);
    assert_eq!(
        c1.recheck_hits, 0,
        "racy files must not skip Step 4 re-read: {c1:?}"
    );
    assert_eq!(
        c1.file_reads, 8,
        "racy files must be read in both Step 3 and Step 4: {c1:?}"
    );

    // Part 2: once ctime is strictly older than FAST_PATH_MARGIN_NS (2s),
    // Step 4 verifies the fstat fingerprint via statat and reuses Step 3.
    std::thread::sleep(Duration::from_millis(2200));
    let mut map_v3 = current_flat(&f);
    for p in paths {
        map_v3 = with(map_v3, p, Some(file(&f, b"v3-data")));
    }
    let to_v3 = tree_of(&f, &map_v3);
    checkout_probe::reset();
    let r2 = go(&mut f, &to_v3);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 4);
    assert_eq!(
        c2.recheck_hits, 4,
        "non-racy files should reuse Step 3 reads: {c2:?}"
    );
    assert_eq!(
        c2.file_reads, 4,
        "non-racy files should be read only once (Step 3): {c2:?}"
    );

    // Part 3: even outside the racy-clean window, a same-size same-mtime
    // rewrite at BeforeReplace updates ctime, forcing a re-read and rescue.
    std::thread::sleep(Duration::from_millis(2200));
    let mut map_v4 = current_flat(&f);
    for p in paths {
        map_v4 = with(map_v4, p, Some(file(&f, b"v4-data")));
    }
    let to_v4 = tree_of(&f, &map_v4);
    let target = root(&f).join("a/b/c/f1.txt");
    fault::set(move |p| {
        if *p == Point::BeforeReplace(b"a/b/c/f1.txt".to_vec()) {
            let time = fs::metadata(&target).unwrap().modified().unwrap();
            fs::write(&target, b"late-ed").unwrap();
            File::options()
                .write(true)
                .open(&target)
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        false
    });
    checkout_probe::reset();
    let r3 = go(&mut f, &to_v4);
    fault::clear();
    let c3 = checkout_probe::counts();
    assert_eq!(r3.written.len(), 4);
    assert_eq!(r3.rescues.len(), 1, "late edit must be rescued: {r3:?}");
    assert_eq!(
        content_in(&f, &r3.rescues[0].revision, "a/b/c/f1.txt").unwrap(),
        b"late-ed"
    );
    assert_eq!(
        c3.recheck_hits, 3,
        "unchanged siblings reuse Step 3 while edited file forces re-read: {c3:?}"
    );
    assert_eq!(
        c3.file_reads, 5,
        "4 Step 3 reads + 1 forced Step 4 re-read for the edited file: {c3:?}"
    );
}

#[cfg(unix)]
#[test]
fn dir_fd_cache_eviction_and_invalidation_preserve_safety_and_symlink_rejection() {
    struct CapReset;
    impl Drop for CapReset {
        fn drop(&mut self) {
            checkout_probe::set_dir_fd_cache_cap(None);
        }
    }
    let _reset = CapReset;
    checkout_probe::set_dir_fd_cache_cap(Some(2));

    let mut f = setup();
    let mut map = BTreeMap::new();
    for i in 0..6 {
        let p = format!("a{i}/b{i}/c{i}/file.txt");
        map = with(map, &p, Some(file(&f, format!("v1-{i}").as_bytes())));
    }
    let to_v1 = tree_of(&f, &map);

    checkout_probe::reset();
    let r1 = go(&mut f, &to_v1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 6);
    assert!(
        c1.dir_fd_evictions > 0,
        "cap=2 across 6 depth-3 trees must trigger LRU evictions: {c1:?}"
    );
    for i in 0..6 {
        assert_eq!(
            read(&f, &format!("a{i}/b{i}/c{i}/file.txt")).unwrap(),
            format!("v1-{i}").as_bytes()
        );
    }

    // Remove `a0/b0/c0/file.txt` so empty-dir pruning deletes `a0/b0/c0`,
    // `a0/b0`, and `a0`, invalidating cached FDs for that subtree.
    let map_removed = with(current_flat(&f), "a0/b0/c0/file.txt", None);
    let to_removed = tree_of(&f, &map_removed);
    let r2 = go(&mut f, &to_removed);
    assert_eq!(r2.removed, vec![b"a0/b0/c0/file.txt".to_vec()]);
    assert!(!root(&f).join("a0").exists());

    // Plant a symlink at `a0` pointing outside the working copy, then check
    // out `a0/b0/c0/new.txt`. The symlink must be replaced, never followed.
    let outside = f._dir.0.join("outside-eviction-target");
    fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root(&f).join("a0")).unwrap();

    let map_recreated = with(
        current_flat(&f),
        "a0/b0/c0/new.txt",
        Some(file(&f, b"safe-inside")),
    );
    let to_recreated = tree_of(&f, &map_recreated);
    let r3 = go(&mut f, &to_recreated);
    assert_eq!(r3.written, vec![b"a0/b0/c0/new.txt".to_vec()]);
    assert!(!fs::symlink_metadata(root(&f).join("a0"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(read(&f, "a0/b0/c0/new.txt").unwrap(), b"safe-inside");
    assert!(
        fs::read_dir(&outside).unwrap().next().is_none(),
        "checkout must never write through a symlinked ancestor"
    );
}
