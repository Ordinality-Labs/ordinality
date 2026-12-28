use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::time::Duration;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitLink, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ConflictOrigin, ConflictSide, EntryKind, MultiConflict};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

#[cfg(unix)]
use super::dir_cache::checkout_probe;
use super::plan::{plan_and_diff_trees, Plan};
use super::tests::{current_flat, tree_of, with};
use super::{checkout_with_state, conflict_render_probe, Ctx};
use crate::wc::state::{self, Entry, PathState, WcRecord, WcState};
use crate::wc::test_support::{
    blob, current_tree, file, go, read, record_restore, root, setup, snap_changed as snap, write,
};
use crate::wc::tree::{build_tree, TreeCache};

#[test]
fn conflict_entry_renders_at_most_once_per_checkout() {
    let mut f = setup();
    write(&f, "c.txt", b"base\n");
    assert!(snap(&mut f));

    let base_id = blob(&f, b"base\n");
    let left_id = blob(&f, b"left\n");
    let right_id = blob(&f, b"right\n");
    let conflict = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![ConflictSide {
            kind: Some(EntryKind::File),
            target: Some(base_id),
        }],
        adds: vec![
            ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(left_id),
            },
            ConflictSide {
                kind: Some(EntryKind::File),
                target: Some(right_id),
            },
        ],
    };
    let conflict_id = f
        .repo
        .store()
        .put(&conflict.encode_minimal().unwrap())
        .unwrap();
    let conflict_entry = Entry {
        kind: EntryKind::Conflict,
        target: conflict_id,
    };

    // First checkout: Step 3 pre-pass (holds_with_store) + Step 4 staging.
    let to_conflict = tree_of(
        &f,
        &with(current_flat(&f), "c.txt", Some(conflict_entry.clone())),
    );
    conflict_render_probe::reset();
    let r1 = go(&mut f, &to_conflict);
    assert_eq!(r1.written, vec![b"c.txt".to_vec()]);
    assert_eq!(
        conflict_render_probe::count(),
        1,
        "conflict must render at most once across pre-pass and Step 4 staging"
    );

    // Second checkout: disk already holds the rendered conflict (different
    // from tree -> exercises Step 3 holds_with_store + done_state).
    let rendered_bytes = read(&f, "c.txt").unwrap();
    let other_to = tree_of(
        &f,
        &with(current_flat(&f), "c.txt", Some(file(&f, b"tmp\n"))),
    );
    let _ = go(&mut f, &other_to);
    write(&f, "c.txt", &rendered_bytes);
    conflict_render_probe::reset();
    let r2 = go(&mut f, &to_conflict);
    assert!(r2.written.is_empty(), "{r2:?}");
    assert_eq!(
        conflict_render_probe::count(),
        1,
        "conflict already on disk must render at most once across holds_with_store and done_state"
    );
}

#[test]
fn case_folding_ctx_defers_folded_map_until_needed() {
    let f = setup();
    let config_path = f.repo.dir().join("config");
    let text = fs::read_to_string(&config_path).unwrap();
    let updated: String = text
        .lines()
        .map(|l| match l.split_once(" = ") {
            Some(("case_insensitive", _)) => "case_insensitive = true\n".to_owned(),
            _ => format!("{l}\n"),
        })
        .collect();
    fs::write(&config_path, updated).unwrap();
    let root_path = f.repo.root().to_path_buf();
    let id = blob(&f, b"hello");
    let root_tree = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let pqvcs_cli_core::ops::test_support::Fixture {
        _dir,
        repo,
        mut idx,
        device,
        ..
    } = f;
    drop(repo);
    let repo = Repo::open(&root_path, pqvcs_cli_core::repo::LockMode::Write).unwrap();
    assert!(repo.config().name_folding().any());

    let mut state = WcState::default();
    state.records.insert(
        b"readme.txt".to_vec(),
        WcRecord {
            state: PathState::Normal(Entry {
                kind: EntryKind::File,
                target: id.clone(),
            }),
            size: 5,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    let cache = TreeCache::new(repo.store());
    let mut ctx = Ctx::new(
        &repo,
        &mut idx,
        &device,
        state,
        parent,
        &root_tree,
        &root_tree,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    // Ctx::new must not scan old.records eagerly on case-folding volumes.
    assert!(ctx.folded.is_none());
    // Exact-path match must not trigger folded map construction.
    assert!(ctx.is_stored(b"readme.txt", &id));
    assert!(ctx.folded.is_none());
    // Differently-cased lookup lazily populates folded map and matches.
    assert!(ctx.is_stored(b"README.TXT", &id));
    assert!(ctx.folded.is_some());
}

#[test]
fn submodule_exclusion_in_merged_plan_and_diff() {
    let mut f = setup();
    let git_id = GitId::new(ObjectFormat::Sha1, &[9; 20]).unwrap();
    let git_link_id = f
        .repo
        .store()
        .put(&GitLink { id: git_id }.encode().unwrap())
        .unwrap();
    let sub_entry = Entry {
        kind: EntryKind::Submodule,
        target: git_link_id,
    };

    // Direction 1: `from` has directory `sub/a.txt`, `to` has `sub` as Submodule.
    write(&f, "sub/a.txt", b"keep me");
    assert!(snap(&mut f));
    let to_sub = tree_of(&f, &with(BTreeMap::new(), "sub", Some(sub_entry.clone())));
    let r1 = go(&mut f, &to_sub);
    assert!(r1.removed.is_empty(), "{r1:?}");
    assert!(r1.written.is_empty(), "{r1:?}");
    assert_eq!(read(&f, "sub/a.txt").unwrap(), b"keep me");

    // Direction 2: `from` has `sub` as Submodule, `to` has directory `sub/b.txt`.
    let to_dir = tree_of(
        &f,
        &with(
            BTreeMap::new(),
            "sub/b.txt",
            Some(file(&f, b"should not write")),
        ),
    );
    let r2 = go(&mut f, &to_dir);
    assert!(r2.removed.is_empty(), "{r2:?}");
    assert!(r2.written.is_empty(), "{r2:?}");
    assert!(!root(&f).join("sub/b.txt").exists());
}

#[test]
fn checkout_with_state_reuses_preloaded_state_without_reloading() {
    let mut f = setup();
    write(&f, "a.txt", b"v1");
    assert!(snap(&mut f));

    let to = tree_of(&f, &with(current_flat(&f), "a.txt", Some(file(&f, b"v2"))));
    let from = record_restore(&mut f, &to);

    state::reset_load_count();
    let preloaded = WcState::load(&f.repo).unwrap();
    assert_eq!(state::load_count(), 1);

    let (report, updated, cached_trees) = checkout_with_state(
        &f.repo,
        &mut f.idx,
        &f.device,
        &from,
        &to,
        Some(preloaded),
        None,
    )
    .unwrap();
    assert_eq!(
        state::load_count(),
        1,
        "checkout_with_state must reuse preloaded WcState without reloading from disk"
    );
    assert_eq!(report.written, vec![b"a.txt".to_vec()]);
    assert!(updated.records.contains_key(b"a.txt".as_slice()));
    assert!(!cached_trees.is_empty());
    assert_eq!(read(&f, "a.txt").unwrap(), b"v2");
}

#[test]
fn plan_and_diff_trees_prefetches_uncached_targets_via_get_batch_with_deterministic_errors() {
    use std::cell::RefCell;

    struct BatchTrackingStore<'a> {
        inner: &'a dyn ObjectStore,
        single_gets: RefCell<Vec<ObjectId>>,
        batch_calls: RefCell<Vec<usize>>,
    }
    impl ObjectStore for BatchTrackingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.single_gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.batch_calls.borrow_mut().push(ids.len());
            self.inner.get_batch(ids)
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

    let mut to_map = BTreeMap::new();
    for i in 0..80 {
        let p = format!("file_{i:03}.txt").into_bytes();
        to_map.insert(p.clone(), mk_file(&p));
    }
    let to_id = build_tree(&store, &to_map).unwrap();

    let tracking = BatchTrackingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_calls: RefCell::new(Vec::new()),
    };
    let mut cache = TreeCache::new(&tracking);
    let to_root = cache.load(&to_id).unwrap();
    tracking.single_gets.borrow_mut().clear();

    let mut plan = Plan::default();
    plan_and_diff_trees(
        &mut cache,
        None,
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut plan,
    )
    .unwrap();

    assert_eq!(plan.wanted.len(), 80);
    assert!(
        tracking.single_gets.borrow().is_empty(),
        "planning should not issue per-file get() calls when get_batch succeeds: {:?}",
        tracking.single_gets.borrow().len()
    );
    let batches = tracking.batch_calls.borrow();
    assert_eq!(
        batches.as_slice(),
        &[64, 16],
        "expected bounded 64-entry prefetch windows: {batches:?}"
    );

    // Deterministic error precedence: when a batch contains multiple missing
    // targets, planning must still report the first missing entry in traversal order.
    let missing_a = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"missing-a");
    let missing_z = ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"missing-z");
    let mut err_map = BTreeMap::new();
    err_map.insert(b"00_ok.txt".to_vec(), mk_file(b"ok"));
    err_map.insert(
        b"01_first_missing.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: missing_a.clone(),
        },
    );
    err_map.insert(
        b"02_second_missing.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: missing_z,
        },
    );
    let err_tree_id = build_tree(&store, &err_map).unwrap();
    let mut err_cache = TreeCache::new(&store);
    let err_root = err_cache.load(&err_tree_id).unwrap();
    let mut err_plan = Plan::default();
    let err = plan_and_diff_trees(
        &mut err_cache,
        None,
        &err_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut err_plan,
    )
    .unwrap_err();
    match err {
        CliError::Kernel(KernelError::NotFound(id)) => assert_eq!(id, missing_a),
        other => panic!("expected NotFound(missing_a), got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn settled_prepass_reuses_one_pack_index_snapshot_for_packed_files() {
    let mut f = setup();
    let file_count = 32usize;
    for i in 0..file_count {
        let name = format!("f_{i:02}.txt");
        let data = format!("packed-settled-v1-{i:02}");
        write(&f, &name, data.as_bytes());
    }
    std::thread::sleep(Duration::from_millis(2200));
    assert!(snap(&mut f));

    // Pack all recorded file objects and remove their loose copies.
    let wc = WcState::load(&f.repo).unwrap();
    let packed_ids: Vec<ObjectId> = wc
        .records
        .values()
        .filter_map(|r| r.state.disk_content().cloned())
        .collect();
    assert_eq!(packed_ids.len(), file_count);
    f.repo.store().pack_objects(&packed_ids).unwrap();
    f.repo.store().remove_loose_objects(&packed_ids).unwrap();

    // Build target tree changing all 32 files and pack those target objects too.
    let mut next_map = current_flat(&f);
    let mut target_ids = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let name = format!("f_{i:02}.txt");
        let data = format!("packed-settled-v2-{i:02}");
        let entry = file(&f, data.as_bytes());
        target_ids.push(entry.target.clone());
        next_map = with(next_map, &name, Some(entry));
    }
    let to = tree_of(&f, &next_map);
    f.repo.store().pack_objects(&target_ids).unwrap();
    f.repo.store().remove_loose_objects(&target_ids).unwrap();

    // Warm the pack cache once, then measure packs-dir stats across checkout itself
    // (excluding record_restore's loose metadata reads, which probe pack_cache first).
    let from = record_restore(&mut f, &to);
    let _ = f.repo.store().pack_index_snapshot().unwrap();
    let dir_stats_before = f.repo.store().pack_cache().dir_stat_count();
    checkout_probe::reset();
    let report = super::checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
    let counts = checkout_probe::counts();
    let dir_stats_delta = f
        .repo
        .store()
        .pack_cache()
        .dir_stat_count()
        .saturating_sub(dir_stats_before);

    assert_eq!(report.written.len(), file_count);
    assert!(report.rescues.is_empty());
    assert_eq!(
        counts.settled_prepass_hits,
        u64::try_from(file_count).unwrap(),
        "all packed settled files must hit Step 3 fast path: {counts:?}"
    );
    assert_eq!(
        counts.file_reads, 0,
        "settled packed files must not be read from disk: {counts:?}"
    );
    // At most a small constant number of packs-dir stats (setup/tree loads +
    // prefetch snapshot + single Step 3 PackIndexSnapshot), never O(file_count)
    // per-file stats.
    assert!(
        dir_stats_delta <= 6,
        "expected O(1) packs-dir stats across {file_count} settled packed files, got {dir_stats_delta}"
    );
}

#[cfg(unix)]
#[test]
fn settled_prepass_checks_loose_objects_without_per_file_pack_dir_stats() {
    use std::ffi::OsStr;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    let mut f = setup();
    let file_count = 32usize;
    let mut needs_coarse_sleep = false;
    for i in 0..file_count {
        let name = format!("loose_{i:02}.txt");
        let data = format!("loose-settled-v1-{i:02}");
        write(&f, &name, data.as_bytes());
        let meta = fs::metadata(root(&f).join(&name)).unwrap();
        if meta.mtime_nsec() == 0 && meta.ctime_nsec() == 0 {
            needs_coarse_sleep = true;
        }
    }
    if needs_coarse_sleep {
        std::thread::sleep(Duration::from_millis(2200));
    } else {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(snap(&mut f));

    // Publish one unrelated pack so `.ord/objects/packs` exists and is warm,
    // while all 32 working-copy files remain loose objects.
    let dummy_id = blob(&f, b"unrelated-packed-blob");
    f.repo
        .store()
        .pack_objects(std::slice::from_ref(&dummy_id))
        .unwrap();
    f.repo
        .store()
        .remove_loose_objects(std::slice::from_ref(&dummy_id))
        .unwrap();

    // Build target tree changing all 32 files (target blobs also loose).
    let mut next_map = current_flat(&f);
    for i in 0..file_count {
        let name = format!("loose_{i:02}.txt");
        let data = format!("loose-settled-v2-{i:02}");
        next_map = with(next_map, &name, Some(file(&f, data.as_bytes())));
    }
    let to = tree_of(&f, &next_map);

    let from = record_restore(&mut f, &to);
    let _ = f.repo.store().pack_index_snapshot().unwrap();
    let dir_stats_before = f.repo.store().pack_cache().dir_stat_count();
    checkout_probe::reset();
    let report = super::checkout(&f.repo, &mut f.idx, &f.device, &from, &to).unwrap();
    let counts = checkout_probe::counts();
    let dir_stats_delta = f
        .repo
        .store()
        .pack_cache()
        .dir_stat_count()
        .saturating_sub(dir_stats_before);

    assert_eq!(report.written.len(), file_count);
    assert!(report.rescues.is_empty());
    assert_eq!(
        counts.settled_prepass_hits,
        u64::try_from(file_count).unwrap(),
        "all loose settled files must hit Step 3 fast path: {counts:?}"
    );
    assert_eq!(
        counts.file_reads, 0,
        "settled loose files must not be read from disk: {counts:?}"
    );
    assert!(
        dir_stats_delta <= 6,
        "expected O(1) packs-dir stats across {file_count} settled loose files, got {dir_stats_delta}"
    );

    // Verify fallback recovery when another process packs and unlinks a loose
    // object after `pack_index_snapshot()` was captured.
    let wc = WcState::load(&f.repo).unwrap();
    let target_name = "loose_00.txt";
    let target_id = wc
        .records
        .get(target_name.as_bytes())
        .unwrap()
        .state
        .disk_content()
        .unwrap()
        .clone();
    let stale_snapshot = f.repo.store().pack_index_snapshot().unwrap();
    assert!(!stale_snapshot.contains(&target_id).unwrap());

    let external = pqvcs_kernel::store::FsStore::new(f.repo.dir(), f.repo.store().alg());
    external
        .pack_objects(std::slice::from_ref(&target_id))
        .unwrap();
    external
        .remove_loose_objects(std::slice::from_ref(&target_id))
        .unwrap();

    if needs_coarse_sleep {
        std::thread::sleep(Duration::from_millis(2200));
    } else {
        std::thread::sleep(Duration::from_millis(25));
    }
    let mut old = WcState::load(&f.repo).unwrap();
    let now_ns = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap();
    old.written_ms = now_ns / 1_000_000;
    let root_dir = fs::File::open(root(&f)).unwrap();
    let mut prepass_files = std::collections::HashMap::new();
    let disk = Ctx::try_settled_prepass(
        &f.repo,
        Some(&stale_snapshot),
        &old,
        now_ns.saturating_add(5_000_000_000),
        &mut prepass_files,
        root_dir.as_fd(),
        OsStr::new(target_name),
        target_name.as_bytes(),
    )
    .unwrap();
    assert!(
        disk.is_some(),
        "try_settled_prepass must recover externally repacked object via pack_contains fallback"
    );
}

#[test]
fn plan_and_diff_trees_reuses_warm_source_cached_trees_and_batches_cold_source_dirs() {
    use std::cell::RefCell;

    struct TrackingStore<'a> {
        inner: &'a dyn ObjectStore,
        single_gets: RefCell<Vec<ObjectId>>,
        batch_ids: RefCell<Vec<Vec<ObjectId>>>,
    }
    impl ObjectStore for TrackingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            self.inner.put(encoded)
        }
        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.single_gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }
        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
        fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
            self.batch_ids
                .borrow_mut()
                .push(ids.iter().map(|id| (*id).clone()).collect());
            self.inner.get_batch(ids)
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

    // Build nested `from` tree with:
    // - `a_removed/sub/r1.txt` (Ordering::Less removed dir with nested child dir)
    // - `m_modified/sub/f.txt` (modified matched dir)
    // - `m_file.txt` (modified source file: source blob must NOT be prefetched)
    // - `z_trailing/sub/t1.txt` (trailing `from_iter` removed dir)
    let mut from_map = BTreeMap::new();
    let src_only_file = mk_file(b"source-file-blob-must-not-enter-blob-cache");
    from_map.insert(b"a_removed/sub/r1.txt".to_vec(), mk_file(b"rem1"));
    from_map.insert(b"m_file.txt".to_vec(), src_only_file.clone());
    from_map.insert(b"m_modified/sub/f.txt".to_vec(), mk_file(b"old"));
    from_map.insert(b"z_trailing/sub/t1.txt".to_vec(), mk_file(b"trail1"));
    let from_id = build_tree(&store, &from_map).unwrap();

    let mut to_map = BTreeMap::new();
    to_map.insert(b"m_file.txt".to_vec(), mk_file(b"new-file"));
    to_map.insert(b"m_modified/sub/f.txt".to_vec(), mk_file(b"new"));
    let to_id = build_tree(&store, &to_map).unwrap();

    // Part 1: Cold cache — modified, removed, and trailing source directories
    // must be prefetched via get_batch with zero single get() calls.
    let cold_tracking = TrackingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_ids: RefCell::new(Vec::new()),
    };
    let mut cold_cache = TreeCache::with_blob_budget(&cold_tracking, 1024 * 1024, 1024 * 1024);
    let from_root = cold_cache.load(&from_id).unwrap();
    let to_root = cold_cache.load(&to_id).unwrap();
    cold_tracking.single_gets.borrow_mut().clear();

    let mut cold_plan = Plan::default();
    plan_and_diff_trees(
        &mut cold_cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut cold_plan,
    )
    .unwrap();

    assert!(
        cold_tracking.single_gets.borrow().is_empty(),
        "cold checkout planning must batch all source and target directory reads via get_batch, got single gets: {:?}",
        cold_tracking.single_gets.borrow().len()
    );
    assert!(
        !cold_tracking.batch_ids.borrow().is_empty(),
        "expected get_batch calls during cold planning"
    );
    assert!(
        cold_cache.get_blob(&src_only_file.target).is_none(),
        "source file blob must not be prefetched into target blob_budget"
    );
    assert!(cold_plan
        .removal_candidates
        .contains(b"a_removed/sub/r1.txt".as_slice()));
    assert!(cold_plan
        .removal_candidates
        .contains(b"z_trailing/sub/t1.txt".as_slice()));

    // Part 2: Warm CachedTrees seeded from `from` — zero store reads for any
    // source tree object!
    let mut prewarm = TreeCache::new(&store);
    let mut flat = crate::wc::state::FlatEntries::new();
    prewarm
        .flatten_entries(&from_id, &mut flat, None, crate::wc::tree::EmptyDirs::Keep)
        .unwrap();
    let warm_from_trees = prewarm.into_cached_trees();
    let warm_source_ids: std::collections::HashSet<ObjectId> = {
        let mut ids = std::collections::HashSet::new();
        ids.insert(from_id.clone());
        let mut probe = TreeCache::with_cached_trees(&store, warm_from_trees.clone());
        let root = probe.load(&from_id).unwrap();
        for e in root.entries() {
            if e.kind == EntryKind::Directory {
                ids.insert(e.target.clone());
                if let Some(sub) = probe.try_load(&e.target).unwrap() {
                    for ce in sub.entries() {
                        if ce.kind == EntryKind::Directory {
                            ids.insert(ce.target.clone());
                        }
                    }
                }
            }
        }
        ids
    };

    let warm_tracking = TrackingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_ids: RefCell::new(Vec::new()),
    };
    let mut warm_cache = TreeCache::with_cached_trees_and_blob_budget(
        &warm_tracking,
        warm_from_trees,
        1024 * 1024,
        1024 * 1024,
    );
    let from_root = warm_cache.load(&from_id).unwrap();
    let to_root = warm_cache.load(&to_id).unwrap();
    assert!(
        !warm_tracking.single_gets.borrow().contains(&from_id),
        "warm CachedTrees must satisfy from_root without store read"
    );
    warm_tracking.single_gets.borrow_mut().clear();

    let mut warm_plan = Plan::default();
    plan_and_diff_trees(
        &mut warm_cache,
        Some(&from_root),
        &to_root,
        b"",
        0,
        NameFolding::default(),
        &BTreeSet::new(),
        false,
        false,
        false,
        &mut warm_plan,
    )
    .unwrap();

    assert!(warm_tracking.single_gets.borrow().is_empty());
    for batch in warm_tracking.batch_ids.borrow().iter() {
        for id in batch {
            assert!(
                !warm_source_ids.contains(id),
                "warm source tree {id:?} must not be re-fetched from store"
            );
        }
    }
    assert_eq!(warm_plan.wanted, cold_plan.wanted);
    assert_eq!(warm_plan.removal_candidates, cold_plan.removal_candidates);
    assert_eq!(warm_plan.diff, cold_plan.diff);
}

#[test]
fn stat_of_maps_fs_entry_kinds_including_reparse_point_to_other() {
    use pqvcs_cli_core::helpers::FsEntryKind;

    let f = setup();
    write(&f, "sample.txt", b"hello");
    let meta = fs::symlink_metadata(root(&f).join("sample.txt")).unwrap();

    assert_eq!(super::Stat::of(&meta, FsEntryKind::RealFile).kind, 1);
    assert_eq!(super::Stat::of(&meta, FsEntryKind::Symlink).kind, 2);
    assert_eq!(super::Stat::of(&meta, FsEntryKind::RealDir).kind, 3);
    assert_eq!(super::Stat::of(&meta, FsEntryKind::ReparsePoint).kind, 4);
    assert_eq!(super::Stat::of(&meta, FsEntryKind::Other).kind, 4);
}

fn put_raw_tree(
    store: &pqvcs_kernel::store::MemoryStore,
    entries: Vec<pqvcs_kernel::history::TreeEntry>,
) -> ObjectId {
    let tree = pqvcs_kernel::history::Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn build_shared_dag_tree(
    store: &pqvcs_kernel::store::MemoryStore,
    leaf_id: ObjectId,
    levels: usize,
    name_prefix: &[u8],
) -> ObjectId {
    let mut cur = leaf_id;
    for _ in 0..levels {
        let mut left = name_prefix.to_vec();
        left.push(b'a');
        let mut right = name_prefix.to_vec();
        right.push(b'b');
        cur = put_raw_tree(
            store,
            vec![
                pqvcs_kernel::history::TreeEntry {
                    name: left,
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                pqvcs_kernel::history::TreeEntry {
                    name: right,
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }
    cur
}

fn assert_budget_error(res: Result<(), CliError>, expected_field: &'static str, label: &str) {
    assert!(
        matches!(
            res,
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue { field }
            ))) if field == expected_field
        ),
        "{label}: expected {expected_field}, got {res:?}"
    );
}

#[test]
fn plan_and_diff_trees_enforces_entry_budget_on_removed_source_trees_and_replacements() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_raw_tree(&store, Vec::new());
    let file_blob = store
        .put(
            &Blob {
                content: b"file".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // 20-level binary DAG: 2^21 - 2 = 2,097,150 entries > MAX_ENTRIES (1,000,000), depth 21 < 256.
    let bomb_dir = build_shared_dag_tree(&store, empty_tree.clone(), 20, b"");

    let run_plan = |from_id: &ObjectId, to_id: &ObjectId, folding: NameFolding| {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(from_id).unwrap();
        let to_root = cache.load(to_id).unwrap();
        let mut plan = Plan::default();
        plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            folding,
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        )
    };

    // 1. DAG-compressed source removal via Ordering::Less (`a_bomb` < `z_keep`).
    let from_less = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"a_bomb".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir.clone(),
        }],
    );
    let to_keep_z = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_keep".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    assert_budget_error(
        run_plan(&from_less, &to_keep_z, NameFolding::default()),
        "working-copy tree entry limit",
        "DAG removal (Ordering::Less)",
    );

    // 2. DAG-compressed source removal via trailing `(Some(&from_e), None)` branch.
    let from_trailing = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_bomb".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir.clone(),
        }],
    );
    assert_budget_error(
        run_plan(&from_trailing, &empty_tree, NameFolding::default()),
        "working-copy tree entry limit",
        "DAG removal (trailing from)",
    );

    // 3. Directory-to-file replacement (`from` dir -> `to` file at same name).
    let from_dir = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"target".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir.clone(),
        }],
    );
    let to_file = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"target".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    assert_budget_error(
        run_plan(&from_dir, &to_file, NameFolding::default()),
        "working-copy tree entry limit",
        "directory-to-file replacement",
    );

    // 4. Unmaterializable case-clash: `FOO` wins over `foo`, forcing `from`'s `foo` dir removal.
    let from_clash = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Directory,
            target: bomb_dir,
        }],
    );
    let to_clash = put_raw_tree(
        &store,
        vec![
            TreeEntry {
                name: b"FOO".to_vec(),
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
            TreeEntry {
                name: b"foo".to_vec(),
                kind: EntryKind::File,
                target: file_blob,
            },
        ],
    );
    let case_fold = NameFolding {
        case: true,
        ..NameFolding::default()
    };
    assert_budget_error(
        run_plan(&from_clash, &to_clash, case_fold),
        "working-copy tree entry limit",
        "unmaterializable clash",
    );
}

#[test]
fn plan_and_diff_trees_enforces_path_byte_budget_and_from_only_leaf_entries() {
    use crate::wc::tree::{TreeBudget, TreeStats};
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;
    use pqvcs_kernel::object::Blob;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty_tree = put_raw_tree(&store, Vec::new());
    let file_blob = store
        .put(
            &Blob {
                content: b"x".to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();

    // 16-level binary DAG with 201-byte names: ~131k entries (< 1,000,000), > 128 MiB path bytes.
    let long_prefix = vec![b'x'; 200];
    let bytes_bomb = build_shared_dag_tree(&store, empty_tree.clone(), 16, &long_prefix);

    let from_bytes = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::Directory,
            target: bytes_bomb,
        }],
    );
    let to_file = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"foo".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    let to_clash = put_raw_tree(
        &store,
        vec![
            TreeEntry {
                name: b"FOO".to_vec(),
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
            TreeEntry {
                name: b"foo".to_vec(),
                kind: EntryKind::File,
                target: file_blob.clone(),
            },
        ],
    );

    for (to_id, folding, label) in [
        (&empty_tree, NameFolding::default(), "path-byte removal"),
        (
            &to_file,
            NameFolding::default(),
            "path-byte dir-to-file replacement",
        ),
        (
            &to_clash,
            NameFolding {
                case: true,
                ..NameFolding::default()
            },
            "path-byte unmaterializable clash",
        ),
    ] {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(&from_bytes).unwrap();
        let to_root = cache.load(to_id).unwrap();
        let mut plan = Plan::default();
        let res = plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            folding,
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        );
        assert_budget_error(res, "working-copy tree path byte limit", label);
    }

    // Verify `from`-only leaf entries (without child trees) charge TreeBudget in both
    // `Ordering::Less` and trailing `(Some(&from_e), None)` branches.
    let (max_entries, _, _) = TreeBudget::limits();
    let from_less_leaf = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"a_only".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    let to_keep_z = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_keep".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );
    let from_trailing_leaf = put_raw_tree(
        &store,
        vec![TreeEntry {
            name: b"z_only".to_vec(),
            kind: EntryKind::File,
            target: file_blob,
        }],
    );

    for (from_id, to_id, precharge, label) in [
        (
            &from_less_leaf,
            &to_keep_z,
            max_entries - 1,
            "from-only leaf (Ordering::Less)",
        ),
        (
            &from_trailing_leaf,
            &empty_tree,
            max_entries,
            "from-only leaf (trailing from)",
        ),
    ] {
        let mut cache = TreeCache::new(&store);
        let from_root = cache.load(from_id).unwrap();
        let to_root = cache.load(to_id).unwrap();
        let mut plan = Plan::default();
        plan.budget
            .charge_stats(TreeStats::from_parts(precharge, 0, 0), 0, 0)
            .unwrap();
        let res = plan_and_diff_trees(
            &mut cache,
            Some(&from_root),
            &to_root,
            b"",
            0,
            NameFolding::default(),
            &BTreeSet::new(),
            false,
            false,
            false,
            &mut plan,
        );
        assert_budget_error(res, "working-copy tree entry limit", label);
    }
}

mod left_base_tree_tests;
