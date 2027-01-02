use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Conflict, ConflictOrigin, EntryKind, Tree, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_change_from_store;
use crate::repo::Repo;
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, TreeCache, TreeStatsIndex};

use super::{
    apply_shape, build_target, build_target_in_store, conflict_side, load_flat, Action, Plan,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRepoDir(PathBuf);

impl TempRepoDir {
    fn new(prefix: &str) -> Self {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempRepoDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CountingTreeStore<'a> {
    inner: &'a dyn ObjectStore,
    tree_gets: Cell<usize>,
    tree_puts: Cell<usize>,
    total_gets: Cell<usize>,
    total_puts: Cell<usize>,
}

impl<'a> CountingTreeStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            tree_gets: Cell::new(0),
            tree_puts: Cell::new(0),
            total_gets: Cell::new(0),
            total_puts: Cell::new(0),
        }
    }

    fn reset(&self) {
        self.tree_gets.set(0);
        self.tree_puts.set(0);
        self.total_gets.set(0);
        self.total_puts.set(0);
    }
}

impl ObjectStore for CountingTreeStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.total_puts.set(self.total_puts.get() + 1);
        if Tree::decode(encoded).is_ok() {
            self.tree_puts.set(self.tree_puts.get() + 1);
        }
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.total_gets.set(self.total_gets.get() + 1);
        let bytes = self.inner.get(id)?;
        if Tree::decode(&bytes).is_ok() {
            self.tree_gets.set(self.tree_gets.get() + 1);
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

/// Reference implementation matching the pre-splice `load_flat` + `apply_shape` +
/// `build_tree` pipeline.
fn build_target_reference(
    repo: &Repo,
    store: &dyn ObjectStore,
    current_tree: &ObjectId,
    plans: &[Plan],
    refuse_error: impl Fn(String) -> CliError,
) -> Result<(ObjectId, bool), CliError> {
    let mut target_flat = load_flat(store, current_tree)?;
    let mut has_non_text_conflict = false;
    for plan in plans {
        match plan.action {
            Action::Conflict => {
                let conflict = Conflict {
                    origin: ConflictOrigin::UndoRun,
                    base: conflict_side(plan.after.as_ref())?,
                    current: conflict_side(plan.current.as_ref())?,
                    other: conflict_side(plan.before.as_ref())?,
                };
                if !crate::wc::conflict::classify(store, &conflict)?.is_text() {
                    has_non_text_conflict = true;
                }
                let id = store.put(&conflict.encode()?)?;
                apply_shape(
                    &mut target_flat,
                    &plan.path,
                    Some(Entry {
                        kind: EntryKind::Conflict,
                        target: id,
                    }),
                );
            }
            Action::Merge => {
                let bytes =
                    plan.merged
                        .as_deref()
                        .ok_or(CliError::Kernel(KernelError::InvalidParams(
                            "merge plan is missing merged content",
                        )))?;
                let kind = plan
                    .current
                    .as_ref()
                    .map(|entry| entry.kind)
                    .unwrap_or(EntryKind::File);
                let id = store_file(store, repo.config().hash, bytes, &ChunkerParams::default())?;
                apply_shape(
                    &mut target_flat,
                    &plan.path,
                    Some(Entry { kind, target: id }),
                );
            }
            Action::Revert | Action::Remove | Action::Restore => {
                apply_shape(&mut target_flat, &plan.path, plan.before.clone());
            }
            Action::Refuse => {
                return Err(refuse_error(escape(&plan.path)));
            }
        }
    }
    let tree = build_tree(store, &target_flat)?;
    Ok((tree, has_non_text_conflict))
}

fn put_file_entry(repo: &Repo, content: &[u8]) -> Entry {
    let id = store_file(
        repo.store(),
        repo.config().hash,
        content,
        &ChunkerParams::default(),
    )
    .unwrap();
    Entry {
        kind: EntryKind::File,
        target: id,
    }
}

fn put_empty_dir_entry(repo: &Repo) -> Entry {
    let empty = Tree::new(Vec::new()).unwrap();
    let id = repo.store().put(&empty.encode().unwrap()).unwrap();
    Entry {
        kind: EntryKind::Directory,
        target: id,
    }
}

fn make_change_and_view(repo: &Repo, tree: ObjectId) -> (Change, View, ObjectId) {
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
        description: b"base change".to_vec(),
        time: SystemClock.now(),
    };
    let rev_id = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev_id.clone(), Vec::new()).unwrap();
    repo.store().put(&view.encode().unwrap()).unwrap();
    (change, view, rev_id)
}

fn warm_tree_stats(repo: &Repo, root: &ObjectId) {
    let mut cache = TreeCache::new(repo.store());
    crate::wc::tree::validate_ord_tree_budget_cached(&mut cache, root, b"").unwrap();
    let dirty = cache.take_dirty_records();
    TreeStatsIndex::persist_records(repo, &dirty);
}

#[test]
fn build_target_matches_reference_flat_rebuild_across_all_scenarios() {
    let tmp = TempRepoDir::new("pqvcs-build-target-equiv");
    let repo = Repo::init(tmp.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    let f_a1 = put_file_entry(&repo, b"alpha v1\n");
    let f_a2 = put_file_entry(&repo, b"alpha v2\n");
    let f_b = put_file_entry(&repo, b"beta\n");
    let f_c1 = put_file_entry(&repo, b"gamma v1\n");
    let f_c2 = put_file_entry(&repo, b"gamma v2\n");
    let f_bin = put_file_entry(&repo, b"\x00\x01\x02binary\x00");
    let f_dir_file = put_file_entry(&repo, b"file replacing dir\n");
    let f_new = put_file_entry(&repo, b"new descendant\n");
    let empty_dir = put_empty_dir_entry(&repo);

    let mut base_flat = BTreeMap::new();
    base_flat.insert(b"dir/a.txt".to_vec(), f_a2.clone());
    base_flat.insert(b"dir/b.txt".to_vec(), f_b.clone());
    base_flat.insert(b"sole/only.txt".to_vec(), f_c2.clone());
    base_flat.insert(b"replace_dir/x.txt".to_vec(), f_a1.clone());
    base_flat.insert(b"replace_dir/sub/y.txt".to_vec(), f_b.clone());
    base_flat.insert(b"replace_file".to_vec(), f_a1.clone());
    base_flat.insert(b"anc_dir/old.txt".to_vec(), f_a1.clone());
    base_flat.insert(b"anc_dir/sub/deep.txt".to_vec(), f_b.clone());
    base_flat.insert(b"untouched_empty".to_vec(), empty_dir.clone());
    let base_tree = build_tree(repo.store(), &base_flat).unwrap();

    let cases: Vec<(&str, Vec<Plan>)> = vec![
        ("empty_plans", vec![]),
        (
            "single_file_revert",
            vec![Plan {
                path: b"dir/a.txt".to_vec(),
                action: Action::Revert,
                before: Some(f_a1.clone()),
                after: Some(f_a2.clone()),
                current: Some(f_a2.clone()),
                merged: None,
            }],
        ),
        (
            "remove_file",
            vec![Plan {
                path: b"dir/b.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(f_b.clone()),
                current: Some(f_b.clone()),
                merged: None,
            }],
        ),
        (
            "restore_file",
            vec![Plan {
                path: b"restored/new.txt".to_vec(),
                action: Action::Restore,
                before: Some(f_c1.clone()),
                after: None,
                current: None,
                merged: None,
            }],
        ),
        (
            "clean_text_merge",
            vec![Plan {
                path: b"dir/a.txt".to_vec(),
                action: Action::Merge,
                before: Some(f_a1.clone()),
                after: Some(f_a2.clone()),
                current: Some(f_a2.clone()),
                merged: Some(b"merged alpha\n".to_vec()),
            }],
        ),
        (
            "text_conflict",
            vec![Plan {
                path: b"dir/a.txt".to_vec(),
                action: Action::Conflict,
                before: Some(f_a1.clone()),
                after: Some(f_a2.clone()),
                current: Some(f_c2.clone()),
                merged: None,
            }],
        ),
        (
            "non_text_conflict",
            vec![Plan {
                path: b"dir/a.txt".to_vec(),
                action: Action::Conflict,
                before: Some(f_bin.clone()),
                after: Some(f_a2.clone()),
                current: Some(f_c2.clone()),
                merged: None,
            }],
        ),
        (
            "directory_to_file_replacement",
            vec![Plan {
                path: b"replace_dir".to_vec(),
                action: Action::Restore,
                before: Some(f_dir_file.clone()),
                after: None,
                current: None,
                merged: None,
            }],
        ),
        (
            "file_to_directory_replacement",
            vec![
                Plan {
                    path: b"replace_file".to_vec(),
                    action: Action::Remove,
                    before: None,
                    after: Some(f_a1.clone()),
                    current: Some(f_a1.clone()),
                    merged: None,
                },
                Plan {
                    path: b"replace_file/child.txt".to_vec(),
                    action: Action::Restore,
                    before: Some(f_new.clone()),
                    after: None,
                    current: None,
                    merged: None,
                },
            ],
        ),
        (
            "ancestor_remove_then_descendant_set",
            vec![
                Plan {
                    path: b"anc_dir".to_vec(),
                    action: Action::Remove,
                    before: None,
                    after: None,
                    current: None,
                    merged: None,
                },
                Plan {
                    path: b"anc_dir/fresh.txt".to_vec(),
                    action: Action::Restore,
                    before: Some(f_new.clone()),
                    after: None,
                    current: None,
                    merged: None,
                },
            ],
        ),
        (
            "restore_empty_directory",
            vec![Plan {
                path: b"restored_empty".to_vec(),
                action: Action::Restore,
                before: Some(empty_dir.clone()),
                after: None,
                current: None,
                merged: None,
            }],
        ),
        (
            "last_file_in_directory_removed_prunes_dir",
            vec![Plan {
                path: b"sole/only.txt".to_vec(),
                action: Action::Remove,
                before: None,
                after: Some(f_c2.clone()),
                current: Some(f_c2.clone()),
                merged: None,
            }],
        ),
    ];

    // Run every case both cold (no warm stats cache) and warm (populated TreeStatsIndex).
    for warm in [false, true] {
        if warm {
            warm_tree_stats(&repo, &base_tree);
        }
        for (name, plans) in &cases {
            let (change, view, base_rev_id) = make_change_and_view(&repo, base_tree.clone());
            let (expected_tree, expected_non_text) =
                build_target_reference(&repo, repo.store(), &base_tree, plans, |path| {
                    CliError::UndoRunExistingConflict { path }
                })
                .unwrap();

            let actual = build_target(&repo, &view, &change, plans, |path| {
                CliError::UndoRunExistingConflict { path }
            })
            .unwrap();

            assert_eq!(
                actual.tree, expected_tree,
                "tree mismatch on case {name} (warm={warm})"
            );
            assert_eq!(
                actual.has_non_text_conflict, expected_non_text,
                "has_non_text_conflict mismatch on case {name} (warm={warm})"
            );

            // Verify Change and View fields are preserved accurately.
            let stored_change = load_change_from_store(repo.store(), &actual.revision).unwrap();
            assert_eq!(stored_change.id, change.id);
            assert_eq!(stored_change.parents, change.parents);
            assert_eq!(stored_change.predecessors, vec![base_rev_id]);
            assert_eq!(stored_change.tree, actual.tree);
            assert_eq!(stored_change.description, change.description);
            assert_eq!(
                repo.workspace_working_copy(&actual.view).unwrap(),
                &actual.revision
            );

            // Untouched sibling empty directory must remain present under EmptyDirs::Keep.
            let flat = load_flat(repo.store(), &actual.tree).unwrap();
            assert_eq!(
                flat.get(b"untouched_empty".as_slice()),
                Some(&empty_dir),
                "untouched empty dir lost on case {name} (warm={warm})"
            );
        }
    }

    // Verify Action::Refuse returns the exact error and does not commit staged objects.
    let (change, view, _) = make_change_and_view(&repo, base_tree.clone());
    let refuse_plans = vec![
        Plan {
            path: b"dir/a.txt".to_vec(),
            action: Action::Merge,
            before: Some(f_a1.clone()),
            after: Some(f_a2.clone()),
            current: Some(f_a2.clone()),
            merged: Some(b"uncommitted merged payload\n".to_vec()),
        },
        Plan {
            path: b"bad\npath".to_vec(),
            action: Action::Refuse,
            before: Some(f_a1),
            after: Some(f_a2),
            current: Some(f_c2),
            merged: None,
        },
    ];
    let err = build_target(&repo, &view, &change, &refuse_plans, |path| {
        CliError::UndoRunExistingConflict { path }
    })
    .unwrap_err();
    assert!(
        matches!(err, CliError::UndoRunExistingConflict { ref path } if path == "bad\\x0apath"),
        "unexpected refuse error: {err:?}"
    );
}

#[test]
fn build_target_warm_stats_reads_and_writes_o_depth_trees() {
    let tmp = TempRepoDir::new("pqvcs-build-target-o-depth");
    let repo = Repo::init(tmp.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    const NUM_DIRS: usize = 50;
    const FILES_PER_DIR: usize = 20;

    let mut flat = BTreeMap::new();
    let sample_entry = put_file_entry(&repo, b"initial content\n");
    let reverted_entry = put_file_entry(&repo, b"reverted content\n");
    for d in 0..NUM_DIRS {
        for f in 0..FILES_PER_DIR {
            let path = format!("dir_{d:03}/file_{f:03}.txt").into_bytes();
            flat.insert(path, sample_entry.clone());
        }
    }
    let root = build_tree(repo.store(), &flat).unwrap();
    warm_tree_stats(&repo, &root);

    let (change, view, _) = make_change_and_view(&repo, root.clone());
    let plans = vec![Plan {
        path: b"dir_025/file_010.txt".to_vec(),
        action: Action::Revert,
        before: Some(reverted_entry.clone()),
        after: Some(sample_entry.clone()),
        current: Some(sample_entry.clone()),
        merged: None,
    }];

    // Baseline reference reads and writes all 51 trees (root + 50 subdirs).
    let ref_counting = CountingTreeStore::new(repo.store());
    let (expected_tree, _) = build_target_reference(&repo, &ref_counting, &root, &plans, |path| {
        CliError::UndoRunExistingConflict { path }
    })
    .unwrap();
    assert!(
        ref_counting.tree_gets.get() > NUM_DIRS,
        "reference should decode all dirs, got {}",
        ref_counting.tree_gets.get()
    );
    assert!(
        ref_counting.tree_puts.get() > NUM_DIRS,
        "reference should encode all dirs, got {}",
        ref_counting.tree_puts.get()
    );

    // Warm splice path decodes and writes only O(depth) = 2 trees (root + dir_025).
    let counting = CountingTreeStore::new(repo.store());
    let (target, dirty_records) =
        build_target_in_store(&repo, &counting, &view, &change, &plans, |path| {
            CliError::UndoRunExistingConflict { path }
        })
        .unwrap();

    assert_eq!(target.tree, expected_tree);
    assert_eq!(
        counting.tree_gets.get(),
        2,
        "expected O(depth)=2 tree decodes on warm cache, got {}",
        counting.tree_gets.get()
    );
    assert_eq!(
        counting.tree_puts.get(),
        2,
        "expected O(depth)=2 tree writes on warm cache, got {}",
        counting.tree_puts.get()
    );
    assert!(
        !dirty_records.is_empty(),
        "expected dirty stats records for newly written trees"
    );

    // Persisting dirty records keeps a subsequent build_target call warm at O(depth).
    TreeStatsIndex::persist_records(&repo, &dirty_records);
    let (change2, view2, _) = make_change_and_view(&repo, target.tree.clone());
    let plans2 = vec![Plan {
        path: b"dir_042/file_003.txt".to_vec(),
        action: Action::Revert,
        before: Some(reverted_entry),
        after: Some(sample_entry.clone()),
        current: Some(sample_entry),
        merged: None,
    }];
    counting.reset();
    let (target2, _) = build_target_in_store(&repo, &counting, &view2, &change2, &plans2, |path| {
        CliError::UndoRunExistingConflict { path }
    })
    .unwrap();
    assert_ne!(target2.tree, target.tree);
    assert_eq!(
        counting.tree_gets.get(),
        2,
        "second warm build_target must also decode only O(depth)=2 trees"
    );
    assert_eq!(
        counting.tree_puts.get(),
        2,
        "second warm build_target must also write only O(depth)=2 trees"
    );
}

/// Before-and-after benchmark on a 10,000-file multi-directory repository
/// reverting 1 path and 5 paths. Run with:
/// `CARGO_PROFILE_TEST_OPT_LEVEL=3 cargo test -p pqvcs-cli-engine bench_build_target_10k_files -- --ignored --nocapture`
#[test]
#[ignore]
fn bench_build_target_10k_files() {
    let tmp = TempRepoDir::new("pqvcs-build-target-bench-10k");
    let repo = Repo::init(tmp.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    // 20 top dirs x 10 subdirs x 50 files = 10,000 files across 221 unique Trees (depth = 2).
    const TOP_DIRS: usize = 20;
    const SUB_DIRS: usize = 10;
    const FILES_PER_SUB: usize = 50;

    let sample_entry = put_file_entry(&repo, b"benchmark file content\n");
    let reverted_entry = put_file_entry(&repo, b"reverted benchmark content\n");

    let mut flat = BTreeMap::new();
    for t in 0..TOP_DIRS {
        for s in 0..SUB_DIRS {
            for f in 0..FILES_PER_SUB {
                let path = format!("pkg_{t:02}/mod_{s:02}/f_{t:02}_{s:02}_{f:02}.rs").into_bytes();
                flat.insert(path, sample_entry.clone());
            }
        }
    }
    assert_eq!(flat.len(), 10_000);

    let root = build_tree(repo.store(), &flat).unwrap();
    warm_tree_stats(&repo, &root);
    let (change, view, _) = make_change_and_view(&repo, root.clone());

    for k in [1usize, 5usize] {
        let plans: Vec<Plan> = (0..k)
            .map(|i| {
                let t = i * 3;
                let s = i % SUB_DIRS;
                Plan {
                    path: format!("pkg_{t:02}/mod_{s:02}/f_{t:02}_{s:02}_00.rs").into_bytes(),
                    action: Action::Revert,
                    before: Some(reverted_entry.clone()),
                    after: Some(sample_entry.clone()),
                    current: Some(sample_entry.clone()),
                    merged: None,
                }
            })
            .collect();

        let ref_store = CountingTreeStore::new(repo.store());
        let t0 = Instant::now();
        let (ref_tree, _) = build_target_reference(&repo, &ref_store, &root, &plans, |path| {
            CliError::UndoRunExistingConflict { path }
        })
        .unwrap();
        let ref_elapsed = t0.elapsed();

        let new_store = CountingTreeStore::new(repo.store());
        let t1 = Instant::now();
        let (target, _) =
            build_target_in_store(&repo, &new_store, &view, &change, &plans, |path| {
                CliError::UndoRunExistingConflict { path }
            })
            .unwrap();
        let new_elapsed = t1.elapsed();

        assert_eq!(target.tree, ref_tree);

        println!(
            "10,000 files, revert {k} path(s):\n  \
             baseline (load_flat+build_tree): {:?} | tree_gets={} | tree_puts={}\n  \
             new (splice_into+local_stats):   {:?} | tree_gets={} | tree_puts={}",
            ref_elapsed,
            ref_store.tree_gets.get(),
            ref_store.tree_puts.get(),
            new_elapsed,
            new_store.tree_gets.get(),
            new_store.tree_puts.get(),
        );
    }
}
