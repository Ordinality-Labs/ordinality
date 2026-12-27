use std::cell::RefCell;
use std::collections::HashSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ConflictOrigin, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::merge_trees;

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
fn merge_trees_batches_differing_dirs_and_never_prefetches_identical_subtrees() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let unchanged_1 = put_tree(
        &store,
        vec![file_entry(b"u1.txt", put_blob(&store, b"u1\n"))],
    );
    let unchanged_2 = put_tree(
        &store,
        vec![file_entry(b"u2.txt", put_blob(&store, b"u2\n"))],
    );

    let d1_base = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"line1\nline2\n"))],
    );
    let d1_ours = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"ours1\nline2\n"))],
    );
    let d1_theirs = put_tree(
        &store,
        vec![file_entry(b"a.txt", put_blob(&store, b"line1\ntheirs2\n"))],
    );

    let d2_base = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"x\ny\n"))],
    );
    let d2_ours = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"x-ours\ny\n"))],
    );
    let d2_theirs = put_tree(
        &store,
        vec![file_entry(b"b.txt", put_blob(&store, b"x\ny-theirs\n"))],
    );

    let base = put_tree(
        &store,
        vec![
            dir_entry(b"d1", d1_base.clone()),
            dir_entry(b"d2", d2_base.clone()),
            dir_entry(b"unchanged_1", unchanged_1.clone()),
            dir_entry(b"unchanged_2", unchanged_2.clone()),
        ],
    );
    let ours = put_tree(
        &store,
        vec![
            dir_entry(b"d1", d1_ours.clone()),
            dir_entry(b"d2", d2_ours.clone()),
            dir_entry(b"unchanged_1", unchanged_1.clone()),
            dir_entry(b"unchanged_2", unchanged_2.clone()),
        ],
    );
    let theirs = put_tree(
        &store,
        vec![
            dir_entry(b"d1", d1_theirs.clone()),
            dir_entry(b"d2", d2_theirs.clone()),
            dir_entry(b"unchanged_1", unchanged_1.clone()),
            dir_entry(b"unchanged_2", unchanged_2.clone()),
        ],
    );

    let counting = BatchCountingStore::new(&store);
    let res = merge_trees(
        &counting,
        HashAlgorithm::Sha384,
        &base,
        &ours,
        &theirs,
        ConflictOrigin::Merge,
    )
    .unwrap();
    assert!(res.conflicts.is_empty());

    assert!(
        !counting.batches.borrow().is_empty(),
        "merge_trees should issue get_batch for differing multi-directory levels"
    );
    let batched = counting.all_batched_ids();
    for id in [
        &d1_base, &d1_ours, &d1_theirs, &d2_base, &d2_ours, &d2_theirs,
    ] {
        assert!(
            batched.contains(id),
            "expected differing dir to be prefetched"
        );
    }
    assert!(
        !batched.contains(&unchanged_1) && !batched.contains(&unchanged_2),
        "identical subtrees must never be included in prefetch_trees batches"
    );
    assert!(
        !counting.single_gets.borrow().contains(&unchanged_1)
            && !counting.single_gets.borrow().contains(&unchanged_2),
        "identical subtrees must never be read via single get"
    );
}
