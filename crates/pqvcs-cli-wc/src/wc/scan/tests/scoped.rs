use super::*;

fn scanned_entries(store: &dyn ObjectStore, scan: &RevisionScan) -> FlatEntries {
    let (_, rev_id) = scan.changed.as_ref().expect("changed revision");
    let change = Change::decode(&store.get(rev_id).unwrap()).unwrap();
    let mut cache = TreeCache::new(store);
    let mut entries = FlatEntries::new();
    cache
        .flatten_entries(&change.tree, &mut entries, None, EmptyDirs::Keep)
        .unwrap();
    entries
}

#[test]
fn path_scope_prunes_walk_honors_gitignore_and_preserves_unscoped_entries() {
    let mut f = setup();
    write(&f, ".gitignore", b"*.ignored\n");
    write(&f, "d0/.gitignore", b"local.tmp\n");
    write(&f, "d0/s0/target.txt", b"v1");
    write(&f, "d0/s1/sibling.txt", b"s1-v1");
    write(&f, "d1/other.txt", b"d1-v1");
    let _ = snap(&mut f);

    // Modify files both inside and outside `d0/s0/target.txt`, plus add ignored
    // files under `d0/s0/`.
    write(&f, "d0/s0/target.txt", b"v2");
    write(&f, "d0/s0/skip.ignored", b"root-ignored");
    write(&f, "d0/s0/local.tmp", b"ancestor-ignored");
    write(&f, "d0/s1/sibling.txt", b"s1-modified-out-of-scope");
    fs::remove_file(root(&f).join("d1/other.txt")).unwrap();
    write(&f, "d1/new_unscoped.txt", b"unscoped-new");

    // Scope to `d0/s0` and verify only files inside `d0/s0` are opened.
    reset_file_open_count();
    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"d0/s0".to_vec()],
        &overlay,
        GitWcRules::default(),
    )
    .unwrap();
    // Only `d0/s0/target.txt` was opened (not `d0/s1/sibling.txt` or `d1/new_unscoped.txt`).
    assert_eq!(file_open_count(), 1);
    let entries = scanned_entries(&overlay, &scan);
    // Scoped target reflects the live edit.
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"d0/s0/target.txt".as_slice()).unwrap().target
        )
        .unwrap(),
        b"v2"
    );
    // Ancestor `.gitignore` rules are honored inside the scoped directory.
    assert!(!entries.contains_key(b"d0/s0/skip.ignored".as_slice()));
    assert!(!entries.contains_key(b"d0/s0/local.tmp".as_slice()));
    // Non-scoped tracked entries stay untouched from `old` even when modified/deleted on disk.
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"d0/s1/sibling.txt".as_slice()).unwrap().target
        )
        .unwrap(),
        b"s1-v1"
    );
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"d1/other.txt".as_slice()).unwrap().target
        )
        .unwrap(),
        b"d1-v1"
    );
    assert!(!entries.contains_key(b"d1/new_unscoped.txt".as_slice()));
}

#[test]
fn path_scope_respects_case_insensitive_name_folding_and_max_new_file_size() {
    let mut f = setup();
    let mut cfg = f.repo.config().clone();
    cfg.case_insensitive = true;
    cfg.max_new_file_size = 16;
    f.repo.write_config(cfg).unwrap();

    write(&f, "Src/App.txt", b"old");
    write(&f, "Other/Keep.txt", b"keep");
    let _ = snap(&mut f);

    write(&f, "Src/App.txt", b"updated");
    write(&f, "Src/BigNew.bin", &[9u8; 64]);
    write(&f, "Other/Keep.txt", b"modified-outside-scope");

    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    // Pass lowercase `src` scope to match `Src/` under case-insensitive folding.
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"src".to_vec()],
        &overlay,
        GitWcRules::default(),
    )
    .unwrap();
    let entries = scanned_entries(&overlay, &scan);
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"Src/App.txt".as_slice()).unwrap().target
        )
        .unwrap(),
        b"updated"
    );
    // `path_scope` does not bypass `max_new_file_size`.
    assert!(!entries.contains_key(b"Src/BigNew.bin".as_slice()));
    assert_eq!(scan.report.too_large.len(), 1);
    assert_eq!(scan.report.too_large[0].0, b"Src/BigNew.bin");
    // Unscoped `Other/Keep.txt` remains at its persisted value.
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"Other/Keep.txt".as_slice()).unwrap().target
        )
        .unwrap(),
        b"keep"
    );
}

struct CountingOverlayStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: std::cell::RefCell<Vec<ObjectId>>,
}

impl<'a> CountingOverlayStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn read_ids(&self) -> Vec<ObjectId> {
        self.gets.borrow().clone()
    }
}

impl ObjectStore for CountingOverlayStore<'_> {
    fn put(&self, object: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(object)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn put_batch(&self, objects: &[&[u8]]) -> Result<Vec<ObjectId>, KernelError> {
        self.inner.put_batch(objects)
    }
}

#[test]
fn scoped_scan_without_wc_state_decodes_only_ancestor_and_target_trees() {
    let mut f = setup();
    for d in 0..10u8 {
        for i in 0..3u8 {
            write(
                &f,
                &format!("pkg_{d:02}/mod_{i:03}.rs"),
                format!("fn f_{d}_{i}() {{}}\n").as_bytes(),
            );
        }
    }
    let _ = snap(&mut f);

    // Collect the sibling directory tree IDs from the persisted root tree.
    let (_, base_change) = current_change(&f);
    let root_tree = Tree::decode(&f.repo.store().get(&base_change.tree).unwrap()).unwrap();
    let mut sibling_tree_ids = HashSet::new();
    let mut target_dir_id = None;
    for entry in root_tree.entries() {
        if entry.name == b"pkg_00" {
            target_dir_id = Some(entry.target.clone());
        } else if entry.kind == EntryKind::Directory {
            sibling_tree_ids.insert(entry.target.clone());
        }
    }
    let target_dir_id = target_dir_id.expect("pkg_00 directory entry");
    assert_eq!(sibling_tree_ids.len(), 9);

    // Remove `.ord/wc-state` and `.ord/wc-state.journal` to exercise the no-state path.
    let _ = fs::remove_file(crate::wc::state::path(&f.repo));
    let _ = fs::remove_file(crate::wc::state::journal_path(&f.repo));

    // Edit one file inside `pkg_00` and one file inside sibling `pkg_05`.
    write(&f, "pkg_00/mod_000.rs", b"fn f_0_0() { /* edited */ }\n");
    write(&f, "pkg_05/mod_000.rs", b"fn f_5_0() { /* unscoped */ }\n");

    let overlay = crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let counting = CountingOverlayStore::new(&overlay);
    let scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &[b"pkg_00/mod_000.rs".to_vec()],
        &counting,
        GitWcRules::default(),
    )
    .unwrap();

    let opened = counting.read_ids();
    assert!(
        opened.contains(&base_change.tree),
        "root tree must be opened"
    );
    assert!(
        opened.contains(&target_dir_id),
        "ancestor directory tree pkg_00 must be opened"
    );
    for sibling_id in &sibling_tree_ids {
        assert!(
            !opened.contains(sibling_id),
            "sibling directory tree {sibling_id:?} must not be opened during scoped scan"
        );
    }

    // Verify the patched tree reflects the edit to `pkg_00/mod_000.rs` and preserves `pkg_05`.
    let entries = scanned_entries(&overlay, &scan);
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"pkg_00/mod_000.rs".as_slice()).unwrap().target
        )
        .unwrap(),
        b"fn f_0_0() { /* edited */ }\n"
    );
    assert_eq!(
        read_file(
            &overlay,
            &entries.get(b"pkg_05/mod_000.rs".as_slice()).unwrap().target
        )
        .unwrap(),
        b"fn f_5_0() {}\n"
    );
}

#[test]
fn read_only_scoped_scan_matches_unscoped_with_folding_gitignore_submodules_conflicts_and_size_cap()
{
    let mut f = setup();
    let mut cfg = f.repo.config().clone();
    cfg.case_insensitive = true;
    cfg.max_new_file_size = 32;
    f.repo.write_config(cfg).unwrap();

    // Create ancestor `.gitignore` files.
    write(&f, ".gitignore", b"*.ignored\n");
    write(&f, "Pkg/.gitignore", b"local.tmp\n");
    write(&f, "Pkg/Tracked.txt", b"v1");
    write(&f, "Other/Sibling.txt", b"sib-v1");
    let _ = snap(&mut f);

    // Build a persisted tree containing:
    // - regular files + `.gitignore`s
    // - a submodule under `Pkg/Submod`
    // - a Conflict entry under `Pkg/Conflicted.txt`
    // - an unmaterialized file under `Pkg/Unmat.txt`
    // - a pending file under `Pkg/Pending.txt`
    let submod_id = blob(&f, b"submod-commit");
    let conflict_id = blob(&f, b"conflict-obj");
    let conflict_written_id = blob(&f, b"<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n");
    let unmat_id = blob(&f, b"unmaterialized-content");
    let pending_wanted_id = blob(&f, b"pending-wanted");
    let pending_disk_id = blob(&f, b"pending-disk");

    let (_, cur_change) = current_change(&f);
    let mut flat = BTreeMap::new();
    flatten(
        f.repo.store(),
        &Tree::decode(&f.repo.store().get(&cur_change.tree).unwrap()).unwrap(),
        &mut flat,
        None,
        EmptyDirs::Keep,
    )
    .unwrap();
    let mut tree_entries: Vec<(&str, Entry)> = Vec::new();
    let owned_entries: Vec<(String, Entry)> = flat
        .into_iter()
        .map(|(k, v)| (String::from_utf8(k).unwrap(), v))
        .collect();
    for (k, v) in &owned_entries {
        tree_entries.push((k.as_str(), v.clone()));
    }
    tree_entries.push((
        "Pkg/Submod",
        Entry {
            kind: EntryKind::Submodule,
            target: submod_id.clone(),
        },
    ));
    tree_entries.push((
        "Pkg/Conflicted.txt",
        Entry {
            kind: EntryKind::Conflict,
            target: conflict_id.clone(),
        },
    ));
    tree_entries.push((
        "Pkg/Unmat.txt",
        Entry {
            kind: EntryKind::File,
            target: unmat_id.clone(),
        },
    ));
    tree_entries.push((
        "Pkg/Pending.txt",
        Entry {
            kind: EntryKind::File,
            target: pending_wanted_id.clone(),
        },
    ));
    set_tree(&mut f, &tree_entries);

    // Populate matching `wc-state` with special checkout records for ConflictWritten,
    // Unmaterialized, and Pending.
    let mut st = WcState::load(&f.repo).unwrap();
    st.records.insert(
        b"Pkg/Conflicted.txt".to_vec(),
        WcRecord {
            state: PathState::ConflictWritten {
                conflict: conflict_id.clone(),
                written: Some(conflict_written_id.clone()),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    st.records.insert(
        b"Pkg/Unmat.txt".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: Entry {
                    kind: EntryKind::File,
                    target: unmat_id.clone(),
                },
                reason: reason::KIND_MISMATCH.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    st.records.insert(
        b"Pkg/Pending.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: Some(Entry {
                    kind: EntryKind::File,
                    target: pending_wanted_id.clone(),
                }),
                disk: pending_disk_id.clone(),
                reason: reason::READ_ONLY.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    st.save(&f.repo).unwrap();

    // Now set up working copy state on disk:
    // - edit `Pkg/Tracked.txt`
    // - write untouched conflict markers at `Pkg/Conflicted.txt`
    // - write untouched pending disk content at `Pkg/Pending.txt`
    // - leave `Pkg/Unmat.txt` absent on disk
    // - add ignored files and an oversized new file inside `Pkg/`
    // - also edit `Other/Sibling.txt` outside scope
    write(&f, "Pkg/Tracked.txt", b"v2");
    write(
        &f,
        "Pkg/Conflicted.txt",
        b"<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n",
    );
    write(&f, "Pkg/Pending.txt", b"pending-disk");
    write(&f, "Pkg/skip.ignored", b"root-ignored");
    write(&f, "Pkg/local.tmp", b"dir-ignored");
    write(&f, "Pkg/TooBig.bin", &[42u8; 64]);
    write(&f, "Other/Sibling.txt", b"sib-v2");

    let (_, base_change) = current_change(&f);
    let folding = f.repo.config().name_folding();
    let scope = vec![b"pkg".to_vec()];

    // Run unscoped scan.
    let overlay_full =
        crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let full_scan =
        scan_revision_with_store(&f.repo, &f.idx, &[], &overlay_full, GitWcRules::default())
            .unwrap();
    let (_, full_rev) = full_scan.changed.as_ref().expect("full scan changed");
    let full_tree = Change::decode(&overlay_full.get(full_rev).unwrap())
        .unwrap()
        .tree;
    let scope_folded = folding.path_key(b"pkg");
    let mut full_cache = TreeCache::new(&overlay_full);
    let full_diffs: BTreeMap<_, _> = full_cache
        .diff_trees_with(&base_change.tree, &full_tree, EmptyDirs::Keep)
        .unwrap()
        .into_iter()
        .filter(|(path, _)| under(&folding.path_key(path), &scope_folded))
        .collect();

    // Run read-only scoped scan (using lowercase `pkg` under case-insensitive folding).
    let overlay_scoped =
        crate::wc::overlay::ScanOverlayStore::new(f.repo.store(), f.repo.config().hash);
    let scoped_scan = scan_revision_with_store_scoped(
        &f.repo,
        &f.idx,
        &[],
        &scope,
        &overlay_scoped,
        GitWcRules::default(),
    )
    .unwrap();
    let (_, scoped_rev) = scoped_scan.changed.as_ref().expect("scoped scan changed");
    let scoped_tree = Change::decode(&overlay_scoped.get(scoped_rev).unwrap())
        .unwrap()
        .tree;
    let mut scoped_cache = TreeCache::new(&overlay_scoped);
    let scoped_diffs = scoped_cache
        .diff_trees_with(&base_change.tree, &scoped_tree, EmptyDirs::Keep)
        .unwrap();

    assert_eq!(
        scoped_diffs, full_diffs,
        "read-only scoped scan must produce the exact same scoped tree diff as an unscoped scan"
    );
    assert_eq!(scoped_scan.report.too_large, full_scan.report.too_large);
    assert_eq!(scoped_scan.report.too_large.len(), 1);
    assert_eq!(scoped_scan.report.too_large[0].0, b"Pkg/TooBig.bin");

    // Verify submodule, conflict, unmaterialized, and pending entries were all preserved.
    let scoped_flat = scanned_entries(&overlay_scoped, &scoped_scan);
    assert_eq!(
        scoped_flat.get(b"Pkg/Submod".as_slice()),
        Some(&Entry {
            kind: EntryKind::Submodule,
            target: submod_id,
        })
    );
    assert_eq!(
        scoped_flat.get(b"Pkg/Conflicted.txt".as_slice()),
        Some(&Entry {
            kind: EntryKind::Conflict,
            target: conflict_id,
        })
    );
    assert_eq!(
        scoped_flat.get(b"Pkg/Unmat.txt".as_slice()),
        Some(&Entry {
            kind: EntryKind::File,
            target: unmat_id,
        })
    );
    assert_eq!(
        scoped_flat.get(b"Pkg/Pending.txt".as_slice()),
        Some(&Entry {
            kind: EntryKind::File,
            target: pending_wanted_id,
        })
    );
    assert!(!scoped_flat.contains_key(b"Pkg/skip.ignored".as_slice()));
    assert!(!scoped_flat.contains_key(b"Pkg/local.tmp".as_slice()));
    assert!(!scoped_flat.contains_key(b"Pkg/TooBig.bin".as_slice()));
    assert!(
        scoped_scan
            .pending_tree_stats
            .iter()
            .any(|(id, _)| *id == scoped_tree),
        "scoped scan must propagate dirty tree stats for newly spliced root"
    );
}

#[test]
fn seed_fast_path_tree_stats_seeds_clean_only_when_wc_state_has_no_conflicts() {
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::store::MemoryStore;

    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let tree_id = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let mut clean_state = WcState::default();
    clean_state.base_tree = Some(tree_id.clone());
    clean_state.base_tree_stats = Some(pqvcs_cli_core::wc::tree::TreeStats::default());

    let mut clean_cache = TreeCache::new(&store);
    super::super::old_tree::seed_fast_path_tree_stats(&mut clean_cache, &clean_state, &tree_id)
        .unwrap();
    assert_eq!(
        clean_cache.cached_clean_subtree_stats(&tree_id),
        Some(pqvcs_cli_core::wc::tree::TreeStats::default()),
        "clean synchronized WcState must seed SubtreeConflictSummary::Clean"
    );

    let mut conflicted_state = clean_state;
    conflicted_state.summary_flags |= WcState::FLAG_HAS_CONFLICTS;
    let mut conflicted_cache = TreeCache::new(&store);
    super::super::old_tree::seed_fast_path_tree_stats(
        &mut conflicted_cache,
        &conflicted_state,
        &tree_id,
    )
    .unwrap();
    assert_eq!(
        conflicted_cache.cached_clean_subtree_stats(&tree_id),
        None,
        "conflicted WcState must not seed SubtreeConflictSummary::Clean"
    );
    assert!(
        conflicted_cache.cached_root_stats(&tree_id).is_some(),
        "conflicted WcState must still seed TreeStats"
    );
}
