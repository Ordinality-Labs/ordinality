use std::cell::Cell;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::{resolve_rename_source, DEFAULT_RENAME_THRESHOLD};
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

struct BlobCountingStore {
    inner: MemoryStore,
    blob_reads: Cell<usize>,
}

impl BlobCountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            blob_reads: Cell::new(0),
        }
    }

    fn put_blob(&self, data: &[u8]) -> ObjectId {
        let blob = Blob {
            content: data.to_vec(),
        };
        self.inner.put(&blob.encode().unwrap()).unwrap()
    }

    fn put_tree(&self, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
        let mut tree_entries: Vec<TreeEntry> = entries
            .iter()
            .map(|(name, kind, target)| TreeEntry {
                name: name.to_vec(),
                kind: *kind,
                target: (*target).clone(),
            })
            .collect();
        tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Tree::new(tree_entries).unwrap();
        self.inner.put(&tree.encode().unwrap()).unwrap()
    }
}

impl ObjectStore for BlobCountingStore {
    fn put(&self, bytes: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(bytes)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let bytes = self.inner.get(id)?;
        if Blob::decode(&bytes).is_ok() {
            self.blob_reads.set(self.blob_reads.get().saturating_add(1));
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

#[test]
fn resolve_rename_source_exact_match_reads_zero_blobs_and_breaks_ties_lexicographically() {
    let store = BlobCountingStore::new();
    let b = store.put_blob(b"line1\nline2\nline3\n");
    let parent_tree = store.put_tree(&[
        (b"z_old.txt", EntryKind::File, &b),
        (b"a_old.txt", EntryKind::File, &b),
    ]);
    let child_tree = store.put_tree(&[(b"new.txt", EntryKind::File, &b)]);

    let mut tree_cache = TreeCache::new(&store);
    let new_entry = Entry {
        kind: EntryKind::File,
        target: b.clone(),
    };
    let matched = resolve_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &child_tree,
        &new_entry,
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("exact rename should match");

    assert_eq!(matched.old_path, b"a_old.txt");
    assert_eq!(matched.similarity, 100);
    assert_eq!(
        store.blob_reads.get(),
        0,
        "exact ObjectId rename match must not read any blob bytes"
    );
}

#[test]
fn resolve_rename_source_fuzzy_match_respects_threshold_and_tie_breaks_deterministically() {
    let store = BlobCountingStore::new();
    let old_content = b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\niota\nkappa\n";
    let edited_content =
        b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\nCHANGED_1\nCHANGED_2\n";
    let b_old_a = store.put_blob(old_content);
    let b_old_b = store.put_blob(old_content);
    let b_new = store.put_blob(edited_content);

    let parent_tree = store.put_tree(&[
        (b"b_old.rs", EntryKind::File, &b_old_b),
        (b"a_old.rs", EntryKind::File, &b_old_a),
    ]);
    let child_tree = store.put_tree(&[(b"new.rs", EntryKind::File, &b_new)]);

    let new_entry = Entry {
        kind: EntryKind::File,
        target: b_new,
    };

    let mut tree_cache = TreeCache::new(&store);
    let matched = resolve_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &child_tree,
        &new_entry,
        50,
    )
    .unwrap()
    .expect("fuzzy rename above 50% should match");
    assert_eq!(matched.old_path, b"a_old.rs");
    assert!(matched.similarity >= 50 && matched.similarity < 90);

    // Threshold above actual similarity must return None.
    let no_match = resolve_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &child_tree,
        &new_entry,
        95,
    )
    .unwrap();
    assert!(no_match.is_none());
}
