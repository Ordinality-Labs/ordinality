use std::cell::RefCell;
use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::{plan_tree_diff, plan_tree_full};
use crate::wc::portable::NameFolding;

struct BatchCountingStore<'a> {
    inner: &'a dyn ObjectStore,
    single_gets: RefCell<Vec<ObjectId>>,
    batches: RefCell<Vec<Vec<ObjectId>>>,
}

impl<'a> BatchCountingStore<'a> {
    fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            single_gets: RefCell::new(Vec::new()),
            batches: RefCell::new(Vec::new()),
        }
    }

    fn all_batched_ids(&self) -> HashSet<ObjectId> {
        self.batches
            .borrow()
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect()
    }
}

impl ObjectStore for BatchCountingStore<'_> {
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
        self.batches
            .borrow_mut()
            .push(ids.iter().map(|id| (*id).clone()).collect());
        self.inner.get_batch(ids)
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

fn file_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::File,
        target,
    }
}

fn dir_entry(name: &[u8], target: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_vec(),
        kind: EntryKind::Directory,
        target,
    }
}

#[test]
fn plan_tree_full_batches_dirs_and_skips_submodules_and_clash_losers() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let d_winner = put_tree(&store, vec![file_entry(b"w.txt", put_blob(&store, b"w"))]);
    let d_loser = put_tree(&store, vec![file_entry(b"l.txt", put_blob(&store, b"l"))]);
    let d_other = put_tree(&store, vec![file_entry(b"o.txt", put_blob(&store, b"o"))]);
    let submod_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"submodule-commit");

    let root = put_tree(
        &store,
        vec![
            dir_entry(b"Alpha", d_winner.clone()),
            dir_entry(b"alpha", d_loser.clone()),
            dir_entry(b"beta", d_other.clone()),
            TreeEntry {
                name: b"submod".to_vec(),
                kind: EntryKind::Submodule,
                target: submod_id.clone(),
            },
        ],
    );

    let folding = NameFolding {
        case: true,
        ..NameFolding::default()
    };
    let counting = BatchCountingStore::new(&store);
    let writes = plan_tree_full(&counting, &root, folding).unwrap();
    assert_eq!(writes.len(), 2);

    assert!(
        !counting.batches.borrow().is_empty(),
        "plan_tree_full should issue get_batch for multi-directory levels"
    );
    let batched = counting.all_batched_ids();
    assert!(batched.contains(&d_winner));
    assert!(batched.contains(&d_other));
    assert!(
        !batched.contains(&d_loser),
        "clash loser directory must not be prefetched"
    );
    assert!(
        !batched.contains(&submod_id),
        "submodule entry must not be prefetched"
    );
}

#[test]
fn plan_tree_diff_batches_differing_dirs_and_skips_identical_and_submodules() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let shared = put_tree(&store, vec![file_entry(b"s.txt", put_blob(&store, b"s"))]);
    let old_a = put_tree(&store, vec![file_entry(b"a.txt", put_blob(&store, b"1"))]);
    let new_a = put_tree(&store, vec![file_entry(b"a.txt", put_blob(&store, b"2"))]);
    let replaced_by_submod = put_tree(&store, vec![file_entry(b"x.txt", put_blob(&store, b"x"))]);
    let submod_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"submod-target");

    let from_root = put_tree(
        &store,
        vec![
            dir_entry(b"a", old_a.clone()),
            dir_entry(b"mod", replaced_by_submod.clone()),
            dir_entry(b"shared", shared.clone()),
        ],
    );
    let to_root = put_tree(
        &store,
        vec![
            dir_entry(b"a", new_a.clone()),
            TreeEntry {
                name: b"mod".to_vec(),
                kind: EntryKind::Submodule,
                target: submod_id.clone(),
            },
            dir_entry(b"shared", shared.clone()),
        ],
    );

    let counting = BatchCountingStore::new(&store);
    let plan = plan_tree_diff(&counting, &from_root, &to_root, NameFolding::default()).unwrap();
    assert_eq!(plan.writes.len(), 1);
    assert!(plan.removals.is_empty());

    let batched = counting.all_batched_ids();
    assert!(batched.contains(&old_a));
    assert!(batched.contains(&new_a));
    assert!(
        !batched.contains(&shared),
        "identical subtree must never be prefetched"
    );
    assert!(
        !batched.contains(&replaced_by_submod) && !batched.contains(&submod_id),
        "directory matched against submodule must never be prefetched"
    );
}

#[test]
fn plan_tree_full_and_diff_handle_depth_256_on_small_stack() {
    let handle = std::thread::Builder::new()
        .name("deep-materialize-plan-256".into())
        .stack_size(256 * 1024)
        .spawn(|| {
            let store = MemoryStore::new(HashAlgorithm::Sha384);
            let wrap = |entries: Vec<TreeEntry>, depth: usize| -> ObjectId {
                let mut cur = put_tree(&store, entries);
                for _ in 0..depth {
                    cur = put_tree(&store, vec![dir_entry(b"d", cur)]);
                }
                cur
            };

            let b1 = put_blob(&store, b"v1\n");
            let b2 = put_blob(&store, b"v2\n");
            let deep_from = wrap(vec![file_entry(b"leaf.txt", b1.clone())], 255);
            let deep_to = wrap(vec![file_entry(b"leaf.txt", b2.clone())], 255);

            // 1. plan_tree_full at depth 256.
            let full = plan_tree_full(&store, &deep_to, NameFolding::default()).unwrap();
            assert_eq!(full.len(), 1);
            assert_eq!(full[0].1.target, b2);

            // 2. plan_tree_diff modifying leaf at depth 256.
            let diff =
                plan_tree_diff(&store, &deep_from, &deep_to, NameFolding::default()).unwrap();
            assert!(diff.removals.is_empty());
            assert_eq!(diff.writes.len(), 1);
            assert_eq!(diff.writes[0].1.target, b2);

            // 3. Directory replaced by file at depth 256 WITHOUT nested submodule:
            //    old leaf is removed and replacement file write IS emitted.
            let file_root = put_tree(&store, vec![file_entry(b"d", b2.clone())]);
            let replace_clean =
                plan_tree_diff(&store, &deep_from, &file_root, NameFolding::default()).unwrap();
            assert_eq!(replace_clean.removals.len(), 1);
            assert_eq!(replace_clean.writes.len(), 1);
            assert_eq!(replace_clean.writes[0].0, b"d");

            // 4. Directory replaced by file at depth 256 WITH nested submodule:
            //    non-submodule leaf is removed, but replacement file write is SKIPPED
            //    because `from_has_submodule` propagates up 255 frames.
            let submod_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"deep-submod");
            let deep_with_sub = wrap(
                vec![
                    file_entry(b"leaf.txt", b1),
                    TreeEntry {
                        name: b"sub".to_vec(),
                        kind: EntryKind::Submodule,
                        target: submod_id,
                    },
                ],
                255,
            );
            let replace_sub =
                plan_tree_diff(&store, &deep_with_sub, &file_root, NameFolding::default()).unwrap();
            assert_eq!(replace_sub.removals.len(), 1);
            assert!(
                replace_sub.writes.is_empty(),
                "directory containing deep nested submodule must block file replacement write"
            );
        })
        .unwrap();
    handle.join().unwrap();
}
