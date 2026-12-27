#![allow(unused_imports)]
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_engine::commands::diff_core::{
    compute_tree_diffs, DiffChangeKind, DiffDetail, DiffOptions,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::KernelError;

use pqvcs_cli_engine::wc::tree::build_tree;

struct CountingBlobStore {
    inner: MemoryStore,
    blob_ids: HashSet<ObjectId>,
    blob_reads: AtomicUsize,
}

impl ObjectStore for CountingBlobStore {
    fn put(&self, object: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(object)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        if self.blob_ids.contains(id) {
            self.blob_reads.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

#[test]
fn metadata_only_diff_performs_zero_blob_reads() {
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();
    let b1 = store_file(&mem, HashAlgorithm::Sha384, b"line 1\nline 2\n", &params).unwrap();
    let b2 = store_file(
        &mem,
        HashAlgorithm::Sha384,
        b"line 1\nline 2 changed\n",
        &params,
    )
    .unwrap();
    let b3 = store_file(&mem, HashAlgorithm::Sha384, b"added file\n", &params).unwrap();

    let mut old_entries = BTreeMap::new();
    old_entries.insert(
        b"mod.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: b1.clone(),
        },
    );
    let from_tree = build_tree(&mem, &old_entries).unwrap();

    let mut new_entries = BTreeMap::new();
    new_entries.insert(
        b"mod.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: b2.clone(),
        },
    );
    new_entries.insert(
        b"add.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: b3.clone(),
        },
    );
    let to_tree = build_tree(&mem, &new_entries).unwrap();

    let store = CountingBlobStore {
        inner: mem,
        blob_ids: HashSet::from([b1, b2, b3]),
        blob_reads: AtomicUsize::new(0),
    };

    let meta_diffs = compute_tree_diffs(
        &store,
        Some(&from_tree),
        &to_tree,
        &[],
        pqvcs_cli_core::wc::portable::NameFolding::default(),
        DiffOptions {
            detail: DiffDetail::MetadataOnly,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(store.blob_reads.load(Ordering::Relaxed), 0);
    assert_eq!(meta_diffs.len(), 2);
    assert_eq!(meta_diffs[0].path, b"add.txt");
    assert_eq!(meta_diffs[0].change, DiffChangeKind::Added);
    assert_eq!(meta_diffs[0].insertions, None);
    assert_eq!(meta_diffs[0].patch, None);
    assert_eq!(meta_diffs[1].path, b"mod.txt");
    assert_eq!(meta_diffs[1].change, DiffChangeKind::Modified);
    assert_eq!(meta_diffs[1].insertions, None);
    assert_eq!(meta_diffs[1].patch, None);

    // Contrast with StatsOnly: reads blobs and computes insertions/deletions.
    let stat_diffs = compute_tree_diffs(
        &store,
        Some(&from_tree),
        &to_tree,
        &[],
        pqvcs_cli_core::wc::portable::NameFolding::default(),
        DiffOptions {
            detail: DiffDetail::StatsOnly,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(store.blob_reads.load(Ordering::Relaxed), 3);
    assert_eq!(stat_diffs[0].insertions, Some(1));
    assert_eq!(stat_diffs[0].deletions, Some(0));
    assert_eq!(stat_diffs[0].patch, None);
    assert_eq!(stat_diffs[1].insertions, Some(1));
    assert_eq!(stat_diffs[1].deletions, Some(1));
    assert_eq!(stat_diffs[1].patch, None);
}
