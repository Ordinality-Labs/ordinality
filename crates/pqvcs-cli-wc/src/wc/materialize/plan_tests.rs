use std::cell::RefCell;
use std::collections::BTreeMap;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::plan::{plan_tree_diff, plan_tree_full};
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;

struct TrackingStore<'a> {
    inner: &'a dyn ObjectStore,
    single_gets: RefCell<Vec<ObjectId>>,
    batch_calls: RefCell<Vec<usize>>,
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
        self.batch_calls.borrow_mut().push(ids.len());
        self.inner.get_batch(ids)
    }
}

fn mk_file(store: &dyn ObjectStore, content: &[u8]) -> Entry {
    let target = store
        .put(
            &Blob {
                content: content.to_vec(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    Entry {
        kind: EntryKind::File,
        target,
    }
}

#[test]
fn plan_tree_diff_batches_source_and_target_directories_via_get_batch() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut from_map = BTreeMap::new();
    let mut to_map = BTreeMap::new();
    for i in 0..8 {
        from_map.insert(
            format!("d{i:02}/sub/file.txt").into_bytes(),
            mk_file(&store, format!("old-{i}").as_bytes()),
        );
        to_map.insert(
            format!("d{i:02}/sub/file.txt").into_bytes(),
            mk_file(&store, format!("new-{i}").as_bytes()),
        );
    }
    from_map.insert(b"removed/deep_a/a.txt".to_vec(), mk_file(&store, b"rem-a"));
    from_map.insert(b"removed/deep_b/b.txt".to_vec(), mk_file(&store, b"rem-b"));
    to_map.insert(b"added/deep_a/a.txt".to_vec(), mk_file(&store, b"add-a"));
    to_map.insert(b"added/deep_b/b.txt".to_vec(), mk_file(&store, b"add-b"));

    let from_id = build_tree(&store, &from_map).unwrap();
    let to_id = build_tree(&store, &to_map).unwrap();

    let tracking = TrackingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_calls: RefCell::new(Vec::new()),
    };

    let diff = plan_tree_diff(&tracking, &from_id, &to_id, NameFolding::default()).unwrap();

    assert_eq!(
        tracking.single_gets.borrow().as_slice(),
        &[from_id, to_id],
        "plan_tree_diff must batch all child source and target directory reads via get_batch"
    );
    assert!(
        !tracking.batch_calls.borrow().is_empty(),
        "expected get_batch calls during plan_tree_diff"
    );
    assert_eq!(
        diff.removals,
        vec![
            b"removed/deep_a/a.txt".to_vec(),
            b"removed/deep_b/b.txt".to_vec(),
        ]
    );
    assert_eq!(diff.writes.len(), 10);
}

#[test]
fn plan_tree_full_batches_directories_via_get_batch_and_preserves_error_order() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);

    let mut map = BTreeMap::new();
    for i in 0..6 {
        map.insert(
            format!("dir_{i:02}/nested_a/f.txt").into_bytes(),
            mk_file(&store, format!("va{i}").as_bytes()),
        );
        map.insert(
            format!("dir_{i:02}/nested_b/f.txt").into_bytes(),
            mk_file(&store, format!("vb{i}").as_bytes()),
        );
    }
    let root_id = build_tree(&store, &map).unwrap();

    let tracking = TrackingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_calls: RefCell::new(Vec::new()),
    };

    let entries = plan_tree_full(&tracking, &root_id, NameFolding::default()).unwrap();
    assert_eq!(entries.len(), 12);
    // Only the root tree is loaded via single get(); all child directories are batched.
    assert_eq!(tracking.single_gets.borrow().as_slice(), &[root_id]);
    assert!(
        !tracking.batch_calls.borrow().is_empty(),
        "expected get_batch calls during plan_tree_full"
    );

    // Deterministic error reporting when a child directory object is missing.
    let missing = ObjectId::of_encoded(HashAlgorithm::Sha384, b"missing-dir");
    let mut err_map = BTreeMap::new();
    err_map.insert(b"00_ok/a.txt".to_vec(), mk_file(&store, b"ok"));
    err_map.insert(
        b"01_missing".to_vec(),
        Entry {
            kind: EntryKind::Directory,
            target: missing.clone(),
        },
    );
    let err_root = build_tree(&store, &err_map).unwrap();
    let err = plan_tree_full(&store, &err_root, NameFolding::default()).unwrap_err();
    match err {
        CliError::Kernel(KernelError::NotFound(id)) => assert_eq!(id, missing),
        other => panic!("expected NotFound(missing), got {other:?}"),
    }
}

fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn put_blob(store: &MemoryStore, content: &[u8]) -> ObjectId {
    let blob = Blob {
        content: content.to_vec(),
    };
    store.put(&blob.encode().unwrap()).unwrap()
}

fn empty_tree(store: &MemoryStore) -> ObjectId {
    put_tree(store, Vec::new())
}

/// Builds a compact shared-subtree DAG with a deep prefix chain so that
/// `2^fanout_levels * leaf_files` leaves consume large path-byte budgets with
/// minimal `MemoryStore` objects and small output vectors.
///
/// With `chain_depth = 150`, `fanout_levels = 8`, `leaf_files = 100`:
/// - Leaf count = 25,600 (well under `MAX_ENTRIES = 1_000_000`)
/// - Path bytes ≈ 81 MiB (> 50% of `MAX_PATH_BYTES = 128 MiB`, so two passes
///   or two trees exceed 128 MiB if sharing a single `TreeBudget`).
fn build_path_bytes_dag(
    store: &MemoryStore,
    chain_depth: usize,
    fanout_levels: usize,
    leaf_files: usize,
    blob_id: &ObjectId,
) -> ObjectId {
    let mut leaves = Vec::with_capacity(leaf_files);
    for i in 0..leaf_files {
        leaves.push(TreeEntry {
            name: format!("f{i:04}").into_bytes(),
            kind: EntryKind::File,
            target: blob_id.clone(),
        });
    }
    let mut cur = put_tree(store, leaves);
    for _ in 0..fanout_levels {
        cur = put_tree(
            store,
            vec![
                TreeEntry {
                    name: b"d0".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
                    name: b"d1".to_vec(),
                    kind: EntryKind::Directory,
                    target: cur,
                },
            ],
        );
    }
    let dir_name = vec![b'c'; 20];
    for _ in 0..chain_depth {
        cur = put_tree(
            store,
            vec![TreeEntry {
                name: dir_name.clone(),
                kind: EntryKind::Directory,
                target: cur,
            }],
        );
    }
    cur
}

/// Builds a compact binary DAG with `levels` internal levels, each containing
/// two subdirectories (`aa`, `ab`) plus `siblings_per_level` files, so walking
/// visits `> 2^levels * siblings_per_level` entries with only `levels + 1`
/// stored `Tree` objects.
fn build_entry_count_dag(
    store: &MemoryStore,
    levels: usize,
    siblings_per_level: usize,
    blob_id: &ObjectId,
) -> ObjectId {
    let mut cur = put_tree(
        store,
        vec![TreeEntry {
            name: b"z_leaf".to_vec(),
            kind: EntryKind::File,
            target: blob_id.clone(),
        }],
    );
    for _ in 0..levels {
        let mut entries = Vec::with_capacity(siblings_per_level.saturating_add(2));
        entries.push(TreeEntry {
            name: b"aa".to_vec(),
            kind: EntryKind::Directory,
            target: cur.clone(),
        });
        entries.push(TreeEntry {
            name: b"ab".to_vec(),
            kind: EntryKind::Directory,
            target: cur,
        });
        for i in 0..siblings_per_level {
            entries.push(TreeEntry {
                name: format!("s{i:04}").into_bytes(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            });
        }
        cur = put_tree(store, entries);
    }
    cur
}

#[test]
fn plan_tree_diff_rejects_oversized_from_tree_against_empty_to_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = put_blob(&store, b"v1");
    let empty = empty_tree(&store);

    // 1. Entry-limit bomb: 11 levels * 2^11 nodes * 1,000 siblings > 1,000,000 entries.
    let entry_bomb = build_entry_count_dag(&store, 11, 1_000, &blob);
    let err = plan_tree_diff(&store, &entry_bomb, &empty, NameFolding::default())
        .err()
        .unwrap();
    assert!(
        err.to_string().contains("working-copy tree entry limit"),
        "expected entry limit error, got: {err}"
    );

    // 2. Path-byte bomb: 51,200 leaves at ~3.2 KiB each ≈ 163 MiB > 128 MiB.
    let bytes_bomb = build_path_bytes_dag(&store, 150, 9, 100, &blob);
    let err = plan_tree_diff(&store, &bytes_bomb, &empty, NameFolding::default())
        .err()
        .unwrap();
    assert!(
        err.to_string()
            .contains("working-copy tree path byte limit"),
        "expected path byte limit error, got: {err}"
    );
}

#[test]
fn plan_tree_diff_rejects_oversized_shared_directory_in_from_tree() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = put_blob(&store, b"v1");
    let small_blob = put_blob(&store, b"v2");

    // Both `from` and `to` have `shared/`, so `diff_trees_walk` recurses with
    // `Some(&from_sub)` and `Some(&to_sub)`. `from_budget` must still enforce
    // limits on `from`'s `shared/` even when `to`'s `shared/` is tiny.
    let oversized_sub = build_path_bytes_dag(&store, 150, 9, 100, &blob);
    let small_sub = put_tree(
        &store,
        vec![TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: small_blob,
        }],
    );

    let from_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"shared".to_vec(),
            kind: EntryKind::Directory,
            target: oversized_sub,
        }],
    );
    let to_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"shared".to_vec(),
            kind: EntryKind::Directory,
            target: small_sub,
        }],
    );

    let err = plan_tree_diff(&store, &from_root, &to_root, NameFolding::default())
        .err()
        .unwrap();
    assert!(
        err.to_string()
            .contains("working-copy tree path byte limit"),
        "expected path byte limit error on oversized shared from directory, got: {err}"
    );
}

#[test]
fn plan_tree_diff_allows_valid_large_from_and_to_trees_near_limit() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let old_blob = put_blob(&store, b"old");
    let new_blob = put_blob(&store, b"new");

    // Each tree is ~81 MiB path bytes (< 128 MiB individually, ~162 MiB combined).
    let old_sub = build_path_bytes_dag(&store, 150, 8, 100, &old_blob);
    let new_sub = build_path_bytes_dag(&store, 150, 8, 100, &new_blob);

    let from_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"old_tree".to_vec(),
            kind: EntryKind::Directory,
            target: old_sub,
        }],
    );
    let to_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"new_tree".to_vec(),
            kind: EntryKind::Directory,
            target: new_sub,
        }],
    );

    let diff = plan_tree_diff(&store, &from_root, &to_root, NameFolding::default()).unwrap();
    assert_eq!(diff.removals.len(), 25_600);
    assert_eq!(diff.writes.len(), 25_600);
}

/// Builds a tree with `chain_depth` nested directories above `unique_dirs`
/// distinct subdirectories of `files_per_dir` files each. Because every leaf
/// directory has a unique `ObjectId`, `tree_contains_submodule` cannot
/// memo-skip any of them and must charge the full path-byte total to its
/// submodule budget.
///
/// With `chain_depth = 150`, `unique_dirs = 25`, `files_per_dir = 1_000`:
/// - Leaf count = 25,000 (well under `MAX_ENTRIES = 1_000_000`)
/// - Path bytes ≈ 79 MiB (> 50% of `MAX_PATH_BYTES = 128 MiB`, so double
///   charging in walk + submodule scan exceeds 128 MiB without split budgets).
fn build_unique_path_bytes_tree(
    store: &MemoryStore,
    chain_depth: usize,
    unique_dirs: usize,
    files_per_dir: usize,
    blob_id: &ObjectId,
) -> ObjectId {
    let mut parent_entries = Vec::with_capacity(unique_dirs);
    for d in 0..unique_dirs {
        let mut leaves = Vec::with_capacity(files_per_dir);
        for i in 0..files_per_dir {
            leaves.push(TreeEntry {
                name: format!("f{d:02}_{i:04}").into_bytes(),
                kind: EntryKind::File,
                target: blob_id.clone(),
            });
        }
        let leaf_id = put_tree(store, leaves);
        parent_entries.push(TreeEntry {
            name: format!("u{d:02}").into_bytes(),
            kind: EntryKind::Directory,
            target: leaf_id,
        });
    }
    let mut cur = put_tree(store, parent_entries);
    let dir_name = vec![b'c'; 20];
    for _ in 0..chain_depth {
        cur = put_tree(
            store,
            vec![TreeEntry {
                name: dir_name.clone(),
                kind: EntryKind::Directory,
                target: cur,
            }],
        );
    }
    cur
}

#[test]
fn plan_tree_diff_allows_large_directory_replaced_by_file_without_double_charge() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let old_blob = put_blob(&store, b"old");
    let file_blob = put_blob(&store, b"replacement-file");

    // ~79 MiB unique-subtree directory replaced by a regular file:
    // `diff_trees_walk` charges `from_budget` and `tree_contains_submodule`
    // charges `from_submodule_budget`, so neither exceeds 128 MiB.
    let large_dir = build_unique_path_bytes_tree(&store, 150, 25, 1_000, &old_blob);
    let from_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"target".to_vec(),
            kind: EntryKind::Directory,
            target: large_dir,
        }],
    );
    let to_root = put_tree(
        &store,
        vec![TreeEntry {
            name: b"target".to_vec(),
            kind: EntryKind::File,
            target: file_blob.clone(),
        }],
    );

    let diff = plan_tree_diff(&store, &from_root, &to_root, NameFolding::default()).unwrap();
    assert_eq!(diff.removals.len(), 25_000);
    assert_eq!(diff.writes.len(), 1);
    assert_eq!(
        diff.writes.first().map(|(p, e)| (p.as_slice(), &e.target)),
        Some((b"target".as_slice(), &file_blob))
    );
}

#[test]
fn plan_tree_folded_clash_submodule_scans_do_not_double_charge_main_walk() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let old_blob = put_blob(&store, b"old");
    let new_blob = put_blob(&store, b"new");
    let submod_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"submodule-commit");
    let folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };

    // 1. Intra-tree clash (`dir_clash_losers` -> `pick_clash_winner`):
    //    `Dir` (byte-order first, small, no submodule) clashes with `dir`
    //    (~79 MiB unique subtree plus a trailing submodule `zz_sub`).
    //    `pick_clash_winner` scans `dir` via `to_submodule_budget` (~79 MiB),
    //    `dir` wins, and then `collect_full_tree` / `diff_trees_walk` walks
    //    `dir` via `to_budget` (~79 MiB).
    let large_sub = build_unique_path_bytes_tree(&store, 150, 25, 1_000, &new_blob);
    let winner_with_submod = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"aa_payload".to_vec(),
                kind: EntryKind::Directory,
                target: large_sub,
            },
            TreeEntry {
                name: b"zz_sub".to_vec(),
                kind: EntryKind::Submodule,
                target: submod_id,
            },
        ],
    );
    let small_loser = put_tree(
        &store,
        vec![TreeEntry {
            name: b"loser.txt".to_vec(),
            kind: EntryKind::File,
            target: old_blob.clone(),
        }],
    );
    let intra_clash_root = put_tree(
        &store,
        vec![
            TreeEntry {
                name: b"Dir".to_vec(),
                kind: EntryKind::Directory,
                target: small_loser,
            },
            TreeEntry {
                name: b"dir".to_vec(),
                kind: EntryKind::Directory,
                target: winner_with_submod,
            },
        ],
    );

    let full_writes = plan_tree_full(&store, &intra_clash_root, folding).unwrap();
    assert_eq!(full_writes.len(), 25_000);

    let empty = empty_tree(&store);
    let intra_diff = plan_tree_diff(&store, &empty, &intra_clash_root, folding).unwrap();
    assert!(intra_diff.removals.is_empty());
    assert_eq!(intra_diff.writes.len(), 25_000);

    // 2. Cross-tree clash (`cross_tree_protected_keys`):
    //    `from` has `Dir` (~79 MiB unique subtree) and `to` has `dir` (~79 MiB
    //    unique subtree), neither with submodules. Both sides are scanned in
    //    `cross_tree_protected_keys` (charging `from_submodule_budget` and
    //    `to_submodule_budget`) and then walked in `diff_trees_walk` (charging
    //    `from_budget` and `to_budget`).
    let from_large = build_unique_path_bytes_tree(&store, 150, 25, 1_000, &old_blob);
    let to_large = build_unique_path_bytes_tree(&store, 150, 25, 1_000, &new_blob);
    let from_cross = put_tree(
        &store,
        vec![TreeEntry {
            name: b"Dir".to_vec(),
            kind: EntryKind::Directory,
            target: from_large,
        }],
    );
    let to_cross = put_tree(
        &store,
        vec![TreeEntry {
            name: b"dir".to_vec(),
            kind: EntryKind::Directory,
            target: to_large,
        }],
    );

    let cross_diff = plan_tree_diff(&store, &from_cross, &to_cross, folding).unwrap();
    assert_eq!(cross_diff.removals.len(), 25_000);
    assert_eq!(cross_diff.writes.len(), 25_000);
}

fn tree_entry(name: &[u8], kind: EntryKind, target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind,
        target,
    }
}

fn wrap_chain(store: &MemoryStore, mut target: ObjectId, depth: usize) -> ObjectId {
    for _ in 0..depth {
        target = put_tree(store, vec![tree_entry(b"c", EntryKind::Directory, target)]);
    }
    target
}

#[test]
fn plan_tree_diff_dir_replaced_by_file_skips_write_on_nested_submodule_in_single_pass() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let old_blob = put_blob(&store, b"old");
    let file_blob = put_blob(&store, b"replacement-file");
    let submod_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"nested-submodule-commit");

    // 10 * 420 = 4,200 unique leaf dirs (> TreeCache's 4,096 LRU capacity while
    // each level's prefetch stays under 4,096) so a second walk would re-fetch
    // evicted leaf trees from the store.
    let mut target_entries = Vec::with_capacity(11);
    for p in 0..10 {
        let group_entries: Vec<TreeEntry> = (0..420)
            .map(|i| {
                let leaf = put_tree(
                    &store,
                    vec![tree_entry(
                        format!("f{p:02}_{i:03}.txt").as_bytes(),
                        EntryKind::File,
                        old_blob.clone(),
                    )],
                );
                tree_entry(format!("d{i:03}").as_bytes(), EntryKind::Directory, leaf)
            })
            .collect();
        let group_dir = put_tree(&store, group_entries);
        target_entries.push(tree_entry(
            format!("g{p:02}").as_bytes(),
            EntryKind::Directory,
            group_dir,
        ));
    }
    let nested_dir = put_tree(
        &store,
        vec![
            tree_entry(b"keep_removed.txt", EntryKind::File, old_blob.clone()),
            tree_entry(b"sub", EntryKind::Submodule, submod_id.clone()),
        ],
    );
    target_entries.push(tree_entry(
        b"zz_nested",
        EntryKind::Directory,
        nested_dir.clone(),
    ));
    let target_dir = put_tree(&store, target_entries);
    let from_root = put_tree(
        &store,
        vec![tree_entry(
            b"target",
            EntryKind::Directory,
            target_dir.clone(),
        )],
    );
    let to_root = put_tree(
        &store,
        vec![tree_entry(b"target", EntryKind::File, file_blob.clone())],
    );

    let tracking = TrackingStore {
        inner: &store,
        single_gets: RefCell::new(Vec::new()),
        batch_calls: RefCell::new(Vec::new()),
    };
    let diff = plan_tree_diff(&tracking, &from_root, &to_root, NameFolding::default()).unwrap();
    assert_eq!(diff.removals.len(), 4_201);
    assert!(diff.writes.is_empty());
    assert_eq!(
        tracking.single_gets.borrow().as_slice(),
        &[from_root, to_root, target_dir, nested_dir],
        "replaced directory must be walked once without re-fetching evicted subtrees"
    );

    // Under case folding, a clash inside the replaced directory still picks the
    // submodule-containing branch so the replacement write is skipped.
    let folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };
    let clean_dir = put_tree(
        &store,
        vec![tree_entry(b"plain.txt", EntryKind::File, old_blob)],
    );
    let sub_dir = put_tree(
        &store,
        vec![tree_entry(b"s", EntryKind::Submodule, submod_id)],
    );
    let folded_target = put_tree(
        &store,
        vec![
            tree_entry(b"Dir", EntryKind::Directory, clean_dir),
            tree_entry(b"dir", EntryKind::Directory, sub_dir),
        ],
    );
    let from_folded = put_tree(
        &store,
        vec![tree_entry(b"target", EntryKind::Directory, folded_target)],
    );
    let to_folded = put_tree(
        &store,
        vec![tree_entry(b"target", EntryKind::File, file_blob)],
    );
    let folded_diff = plan_tree_diff(&store, &from_folded, &to_folded, folding).unwrap();
    assert!(folded_diff.writes.is_empty());
}

fn clash_root(store: &MemoryStore, blob: &ObjectId, dir_target: ObjectId) -> ObjectId {
    put_tree(
        store,
        vec![
            tree_entry(b"A", EntryKind::File, blob.clone()),
            tree_entry(b"a", EntryKind::Directory, dir_target),
        ],
    )
}

fn assert_budget_err(store: &MemoryStore, root: &ObjectId, folding: NameFolding, needle: &str) {
    let err = plan_tree_full(store, root, folding).unwrap_err();
    assert!(err.to_string().contains(needle), "{err}");
}

#[test]
fn submodule_memo_enforces_depth_limit_for_shared_clean_and_submodule_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = put_blob(&store, b"v1");
    let submod_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"shared-submodule");
    let folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };

    let build_shared_depth_root = |shared: ObjectId, chain_len: usize| {
        let deep_branch = wrap_chain(&store, clash_root(&store, &blob, shared.clone()), chain_len);
        put_tree(
            &store,
            vec![
                tree_entry(b"A", EntryKind::File, blob.clone()),
                tree_entry(b"a", EntryKind::Directory, shared),
                tree_entry(b"z_deep", EntryKind::Directory, deep_branch),
            ],
        )
    };

    // 1. Cached Clean subtree (max_depth = 10) re-hit at depth 247 (257 >= 256).
    let depth_err = "working-copy tree depth limit";
    let leaf_clean = put_tree(
        &store,
        vec![tree_entry(b"leaf.txt", EntryKind::File, blob.clone())],
    );
    let clean_root = build_shared_depth_root(wrap_chain(&store, leaf_clean, 10), 246);
    assert_budget_err(&store, &clean_root, folding, depth_err);

    // 2. Cached HasSubmodule subtree (rel_depth = 10) re-hit at depth 247 (257 >= 256).
    let leaf_submod = put_tree(
        &store,
        vec![tree_entry(b"sub", EntryKind::Submodule, submod_id)],
    );
    let submod_root = build_shared_depth_root(wrap_chain(&store, leaf_submod, 10), 246);
    assert_budget_err(&store, &submod_root, folding, depth_err);

    // 3. Non-tree child (`try_load` -> None) succeeds at depth 1 and caches
    //    empty `TreeStats`, then enforces depth limit at depth 256.
    let shallow_root = clash_root(&store, &blob, blob.clone());
    let writes = plan_tree_full(&store, &shallow_root, folding).unwrap();
    assert_eq!(writes.len(), 1);
    let deep_missing_root = build_shared_depth_root(blob.clone(), 254);
    assert_budget_err(&store, &deep_missing_root, folding, depth_err);
}

#[test]
fn submodule_memo_enforces_entry_and_path_byte_limits_for_dag_shared_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let blob = put_blob(&store, b"v1");
    let folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };
    let entry_err = "working-copy tree entry limit";
    let bytes_err = "working-copy tree path byte limit";

    // 1. Entry-count bomb inside a clash loser candidate (`A` beats `a` in byte
    //    order, so only `entry_contains_submodule` scans `a`).
    let entry_bomb = build_entry_count_dag(&store, 11, 1_000, &blob);
    let entry_root = clash_root(&store, &blob, entry_bomb);
    assert_budget_err(&store, &entry_root, folding, entry_err);

    // 2. Path-byte bomb inside a single DAG-shared clash candidate (~163 MiB).
    let bytes_bomb = build_path_bytes_dag(&store, 150, 9, 100, &blob);
    let bytes_root = clash_root(&store, &blob, bytes_bomb);
    assert_budget_err(&store, &bytes_root, folding, bytes_err);

    // 3. Repeated memo hits on a valid ~81 MiB subtree across two clashes
    //    exceed the 128 MiB submodule path-byte budget (~162 MiB combined).
    let large_clean = build_path_bytes_dag(&store, 150, 8, 100, &blob);
    let repeated_root = put_tree(
        &store,
        vec![
            tree_entry(b"A", EntryKind::File, blob.clone()),
            tree_entry(b"a", EntryKind::Directory, large_clean.clone()),
            tree_entry(b"B", EntryKind::File, blob),
            tree_entry(b"b", EntryKind::Directory, large_clean),
        ],
    );
    assert_budget_err(&store, &repeated_root, folding, bytes_err);
}
