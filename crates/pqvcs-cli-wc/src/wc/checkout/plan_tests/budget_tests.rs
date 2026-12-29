use std::collections::BTreeSet;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::{DecodeError, KernelError};

use crate::wc::checkout::plan::{plan_and_diff_trees, Plan};
use crate::wc::tree::{TreeBudget, TreeCache, TreeStats};

fn put_raw_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn build_shared_dag_tree(
    store: &MemoryStore,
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
                TreeEntry {
                    name: left,
                    kind: EntryKind::Directory,
                    target: cur.clone(),
                },
                TreeEntry {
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
                DecodeError::InvalidValue { field }
            ))) if field == expected_field
        ),
        "{label}: expected {expected_field}, got {res:?}"
    );
}

#[test]
fn plan_and_diff_trees_enforces_entry_budget_on_removed_source_trees_and_replacements() {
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
