use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::KernelError;

use super::{
    compute_tree_diffs, diff_planned_entry, DiffChangeKind, DiffDetail, DiffOptions, Entry,
    EntryKind, ObjectId, ObjectStore, PlannedDiffEntry, MERGE_BINARY_SNIFF_LEN,
};
use crate::wc::tree::build_tree;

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
        crate::wc::portable::NameFolding::default(),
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
        crate::wc::portable::NameFolding::default(),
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

#[test]
fn binary_diff_skips_trailing_chunks_in_full_and_stat_modes() {
    use pqvcs_kernel::encoding::Canonical as _;
    use pqvcs_kernel::object::FileManifest;

    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();

    // 2 MiB binary payloads (> CHUNK_THRESHOLD = 1 MiB) so FastCDC creates
    // a FileManifest with multiple chunks.
    let mut before_data = vec![0x00u8; 2 * 1024 * 1024];
    for (i, b) in before_data.iter_mut().enumerate().skip(16) {
        *b = (i.wrapping_mul(31) & 0xff) as u8;
    }
    let mut after_data = before_data.clone();
    after_data[0] = 0x00;
    after_data[1] = 0xff;
    after_data[2 * 1024 * 1024 - 1] ^= 0x55;

    let before_id = store_file(&mem, HashAlgorithm::Sha384, &before_data, &params).unwrap();
    let after_id = store_file(&mem, HashAlgorithm::Sha384, &after_data, &params).unwrap();

    let before_manifest = FileManifest::decode(&mem.get(&before_id).unwrap()).unwrap();
    let after_manifest = FileManifest::decode(&mem.get(&after_id).unwrap()).unwrap();
    assert!(before_manifest.chunks.len() > 1);
    assert!(after_manifest.chunks.len() > 1);

    // Track reads to every trailing chunk (index >= 1) of both files.
    let mut trailing_chunks = HashSet::new();
    for (chunk_id, _) in before_manifest.chunks.iter().skip(1) {
        trailing_chunks.insert(chunk_id.clone());
    }
    for (chunk_id, _) in after_manifest.chunks.iter().skip(1) {
        trailing_chunks.insert(chunk_id.clone());
    }
    assert!(!trailing_chunks.is_empty());

    let mut old_entries = BTreeMap::new();
    old_entries.insert(
        b"big.bin".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: before_id,
        },
    );
    let from_tree = build_tree(&mem, &old_entries).unwrap();

    let mut new_entries = BTreeMap::new();
    new_entries.insert(
        b"big.bin".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: after_id,
        },
    );
    let to_tree = build_tree(&mem, &new_entries).unwrap();

    let store = CountingBlobStore {
        inner: mem,
        blob_ids: trailing_chunks,
        blob_reads: AtomicUsize::new(0),
    };

    for detail in [DiffDetail::FullPatch, DiffDetail::StatsOnly] {
        let diffs = compute_tree_diffs(
            &store,
            Some(&from_tree),
            &to_tree,
            &[],
            crate::wc::portable::NameFolding::default(),
            DiffOptions {
                detail,
                ..DiffOptions::default()
            },
        )
        .unwrap();
        assert_eq!(store.blob_reads.load(Ordering::Relaxed), 0);
        assert_eq!(diffs.len(), 1);
        assert!(diffs[0].binary);
        assert_eq!(diffs[0].insertions, None);
        assert_eq!(diffs[0].deletions, None);
        if detail == DiffDetail::FullPatch {
            let patch = diffs[0].patch.as_deref().unwrap();
            assert!(patch.contains("Binary files a/big.bin and b/big.bin differ"));
        } else {
            assert_eq!(diffs[0].patch, None);
        }
    }
}

#[test]
fn diff_classifies_invalid_utf8_after_sniff_prefix_as_binary() {
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();

    let before_id = store_file(&mem, HashAlgorithm::Sha384, b"plain text\n", &params).unwrap();
    let mut late_binary = vec![b'a'; MERGE_BINARY_SNIFF_LEN + 256];
    late_binary[MERGE_BINARY_SNIFF_LEN + 10] = 0xff;
    late_binary[MERGE_BINARY_SNIFF_LEN + 11] = 0xfe;
    let after_id = store_file(&mem, HashAlgorithm::Sha384, &late_binary, &params).unwrap();

    let item = PlannedDiffEntry {
        path: b"late.bin".to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before: Some(Entry {
            kind: EntryKind::File,
            target: before_id,
        }),
        after: Some(Entry {
            kind: EntryKind::File,
            target: after_id,
        }),
    };

    let diff = diff_planned_entry(&mem, &item, DiffOptions::default()).unwrap();
    assert!(diff.binary);
    assert_eq!(diff.insertions, None);
    assert_eq!(diff.deletions, None);
    let patch = diff.patch.as_deref().unwrap();
    assert!(patch.contains("Binary files a/late.bin and b/late.bin differ"));
}

#[test]
fn renamed_identical_binary_file_omits_differ_line() {
    let mem = MemoryStore::new(HashAlgorithm::Sha384);
    let params = ChunkerParams::default();
    let bin_id = store_file(&mem, HashAlgorithm::Sha384, b"\x00\x01\x02binary", &params).unwrap();

    let item = PlannedDiffEntry {
        path: b"new.bin".to_vec(),
        old_path: Some(b"old.bin".to_vec()),
        similarity: Some(100),
        change: DiffChangeKind::Renamed,
        before: Some(Entry {
            kind: EntryKind::File,
            target: bin_id.clone(),
        }),
        after: Some(Entry {
            kind: EntryKind::File,
            target: bin_id,
        }),
    };

    let diff = diff_planned_entry(&mem, &item, DiffOptions::default()).unwrap();
    assert!(diff.binary);
    let patch = diff.patch.as_deref().unwrap();
    assert!(patch.contains("rename from old.bin"));
    assert!(patch.contains("rename to new.bin"));
    assert!(!patch.contains("Binary files"));
}
