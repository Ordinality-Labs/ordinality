use std::cell::RefCell;
use std::collections::BTreeMap;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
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
