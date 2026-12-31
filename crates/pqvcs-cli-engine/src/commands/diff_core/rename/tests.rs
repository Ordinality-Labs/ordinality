use std::cell::Cell;

use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::{has_tag, Blob, Chunk, FileManifest};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::super::{
    plan_tree_diffs, read_file_if_within_limit, DiffChangeKind, MAX_SIMILARITY_BLOB_BYTES,
};
use super::{
    match_rename_pairs, resolve_rename_source, resolve_rename_source_cached, RenameDiffCache,
    DEFAULT_RENAME_THRESHOLD,
};
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

struct BlobCountingStore {
    inner: MemoryStore,
    blob_reads: Cell<usize>,
    chunk_reads: Cell<usize>,
    tree_reads: Cell<usize>,
}

impl BlobCountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            blob_reads: Cell::new(0),
            chunk_reads: Cell::new(0),
            tree_reads: Cell::new(0),
        }
    }

    fn put_blob(&self, data: &[u8]) -> ObjectId {
        let blob = Blob {
            content: data.to_vec(),
        };
        self.inner.put(&blob.encode().unwrap()).unwrap()
    }

    fn put_file(&self, data: &[u8]) -> ObjectId {
        store_file(
            &self.inner,
            HashAlgorithm::Sha384,
            data,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn reset_counts(&self) {
        self.blob_reads.set(0);
        self.chunk_reads.set(0);
        self.tree_reads.set(0);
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
        if has_tag(&bytes, Blob::TAG) {
            self.blob_reads.set(self.blob_reads.get().saturating_add(1));
        } else if has_tag(&bytes, Chunk::TAG) {
            self.chunk_reads
                .set(self.chunk_reads.get().saturating_add(1));
        } else if has_tag(&bytes, Tree::TAG) {
            self.tree_reads.set(self.tree_reads.get().saturating_add(1));
        }
        Ok(bytes)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn make_text_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut line_no: usize = 0;
    while out.len() < len {
        let line = format!("seed-{seed:02x}-line-{line_no:06}\n");
        let remaining = len.saturating_sub(out.len());
        let take = remaining.min(line.len());
        if let Some(slice) = line.as_bytes().get(..take) {
            out.extend_from_slice(slice);
        }
        line_no = line_no.saturating_add(1);
    }
    out
}

fn assert_is_chunked_manifest(store: &BlobCountingStore, id: &ObjectId) {
    let encoded = store.inner.get(id).unwrap();
    let manifest = FileManifest::decode(&encoded).expect("expected FileManifest");
    assert!(
        !manifest.chunks.is_empty(),
        "expected manifest to reference at least one chunk"
    );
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

#[test]
fn read_file_if_within_limit_skips_chunks_above_limit_and_reads_at_limit() {
    let store = BlobCountingStore::new();
    let exact_data = make_text_payload(MAX_SIMILARITY_BLOB_BYTES, 1);
    let oversized_data = make_text_payload(MAX_SIMILARITY_BLOB_BYTES.saturating_add(1), 2);
    let exact_id = store.put_file(&exact_data);
    let oversized_id = store.put_file(&oversized_data);
    let small_id = store.put_blob(b"small blob\n");

    assert_is_chunked_manifest(&store, &exact_id);
    assert_is_chunked_manifest(&store, &oversized_id);

    store.reset_counts();
    let skipped = read_file_if_within_limit(&store, &oversized_id, MAX_SIMILARITY_BLOB_BYTES)
        .expect("oversized manifest should return Ok(None)");
    assert!(skipped.is_none());
    assert_eq!(
        store.chunk_reads.get(),
        0,
        "oversized FileManifest must not fetch any Chunk objects"
    );

    store.reset_counts();
    let exact_read = read_file_if_within_limit(&store, &exact_id, MAX_SIMILARITY_BLOB_BYTES)
        .expect("1 MiB manifest should read")
        .expect("1 MiB manifest should be within limit");
    assert_eq!(exact_read, exact_data);
    assert!(
        store.chunk_reads.get() > 0,
        "1 MiB FileManifest should read its chunks"
    );

    store.reset_counts();
    let small_read = read_file_if_within_limit(&store, &small_id, MAX_SIMILARITY_BLOB_BYTES)
        .expect("small blob should read")
        .expect("small blob should be within limit");
    assert_eq!(small_read, b"small blob\n");

    // Error propagation: missing object and non-file object (Tree).
    let missing_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"does-not-exist");
    assert!(read_file_if_within_limit(&store, &missing_id, MAX_SIMILARITY_BLOB_BYTES).is_err());

    let tree_id = store.put_tree(&[(b"small.txt", EntryKind::File, &small_id)]);
    assert!(read_file_if_within_limit(&store, &tree_id, MAX_SIMILARITY_BLOB_BYTES).is_err());
}

#[test]
fn match_rename_pairs_skips_chunks_for_oversized_files_and_matches_exact_limit() {
    let store = BlobCountingStore::new();
    let oversized_a = store.put_file(&make_text_payload(
        MAX_SIMILARITY_BLOB_BYTES.saturating_add(4096),
        10,
    ));
    let oversized_b = store.put_file(&make_text_payload(
        MAX_SIMILARITY_BLOB_BYTES.saturating_add(4096),
        11,
    ));
    assert_is_chunked_manifest(&store, &oversized_a);
    assert_is_chunked_manifest(&store, &oversized_b);

    let deleted = vec![(
        b"old_big.bin".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: oversized_a,
        },
    )];
    let added = vec![(
        b"new_big.bin".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: oversized_b,
        },
    )];
    let mut matched_del = vec![false; deleted.len()];
    let mut matched_add = vec![false; added.len()];

    store.reset_counts();
    let pairs = match_rename_pairs(
        &store,
        &deleted,
        &added,
        DEFAULT_RENAME_THRESHOLD,
        &mut matched_del,
        &mut matched_add,
    )
    .unwrap();
    assert!(pairs.is_empty());
    assert_eq!(
        store.chunk_reads.get(),
        0,
        "match_rename_pairs must fetch zero chunks for oversized files"
    );

    // Boundary: files of exact size MAX_SIMILARITY_BLOB_BYTES (1 MiB, chunked) still match.
    let exact_old = make_text_payload(MAX_SIMILARITY_BLOB_BYTES, 20);
    let mut exact_new = exact_old.clone();
    if let Some(first) = exact_new.first_mut() {
        *first = b'X';
    }
    let exact_old_id = store.put_file(&exact_old);
    let exact_new_id = store.put_file(&exact_new);
    assert_is_chunked_manifest(&store, &exact_old_id);
    assert_is_chunked_manifest(&store, &exact_new_id);

    let deleted_exact = vec![(
        b"old_1m.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: exact_old_id,
        },
    )];
    let added_exact = vec![(
        b"new_1m.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: exact_new_id,
        },
    )];
    let mut matched_del_exact = vec![false; deleted_exact.len()];
    let mut matched_add_exact = vec![false; added_exact.len()];

    let exact_pairs = match_rename_pairs(
        &store,
        &deleted_exact,
        &added_exact,
        DEFAULT_RENAME_THRESHOLD,
        &mut matched_del_exact,
        &mut matched_add_exact,
    )
    .unwrap();
    assert_eq!(exact_pairs.len(), 1);
    assert!(
        exact_pairs
            .first()
            .is_some_and(|p| p.similarity >= DEFAULT_RENAME_THRESHOLD),
        "1 MiB chunked file should still match fuzzy rename"
    );
}

#[test]
fn resolve_rename_source_skips_chunks_for_oversized_files_and_matches_exact_limit() {
    let store = BlobCountingStore::new();
    let oversized_del = store.put_file(&make_text_payload(
        MAX_SIMILARITY_BLOB_BYTES.saturating_add(4096),
        30,
    ));
    let oversized_new = store.put_file(&make_text_payload(
        MAX_SIMILARITY_BLOB_BYTES.saturating_add(4096),
        31,
    ));
    assert_is_chunked_manifest(&store, &oversized_del);
    assert_is_chunked_manifest(&store, &oversized_new);

    let small_old = store.put_blob(b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\ntheta\n");
    let small_new = store.put_blob(b"alpha\nbeta\ngamma\ndelta\nepsilon\nzeta\neta\nCHANGED\n");

    let parent_tree = store.put_tree(&[
        (b"big_old.bin", EntryKind::File, &oversized_del),
        (b"small_old.txt", EntryKind::File, &small_old),
    ]);
    let child_tree = store.put_tree(&[
        (b"big_new.bin", EntryKind::File, &oversized_new),
        (b"small_new.txt", EntryKind::File, &small_new),
    ]);

    // Oversized new_entry exits before reading any chunks.
    store.reset_counts();
    let mut tree_cache = TreeCache::new(&store);
    let oversized_match = resolve_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &child_tree,
        &Entry {
            kind: EntryKind::File,
            target: oversized_new,
        },
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap();
    assert!(oversized_match.is_none());
    assert_eq!(
        store.chunk_reads.get(),
        0,
        "resolve_rename_source must fetch zero chunks for oversized new_entry"
    );

    // Small new_entry skips oversized deleted candidate without reading its chunks and matches small_old.
    store.reset_counts();
    let small_match = resolve_rename_source(
        &store,
        &mut tree_cache,
        &parent_tree,
        &child_tree,
        &Entry {
            kind: EntryKind::File,
            target: small_new,
        },
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("small rename should match");
    assert_eq!(small_match.old_path, b"small_old.txt");
    assert_eq!(
        store.chunk_reads.get(),
        0,
        "resolve_rename_source must fetch zero chunks for oversized deleted candidate"
    );

    // Exact 1 MiB chunked file still matches.
    let exact_old_bytes = make_text_payload(MAX_SIMILARITY_BLOB_BYTES, 32);
    let mut exact_new_bytes = exact_old_bytes.clone();
    if let Some(first) = exact_new_bytes.first_mut() {
        *first = b'Z';
    }
    let exact_old_id = store.put_file(&exact_old_bytes);
    let exact_new_id = store.put_file(&exact_new_bytes);
    assert_is_chunked_manifest(&store, &exact_old_id);
    assert_is_chunked_manifest(&store, &exact_new_id);

    let exact_parent = store.put_tree(&[(b"old_1m.txt", EntryKind::File, &exact_old_id)]);
    let exact_child = store.put_tree(&[(b"new_1m.txt", EntryKind::File, &exact_new_id)]);
    let exact_match = resolve_rename_source(
        &store,
        &mut tree_cache,
        &exact_parent,
        &exact_child,
        &Entry {
            kind: EntryKind::File,
            target: exact_new_id,
        },
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("1 MiB chunked file should still resolve rename source");
    assert_eq!(exact_match.old_path, b"old_1m.txt");
    assert!(exact_match.similarity >= DEFAULT_RENAME_THRESHOLD);
}

#[test]
fn plan_tree_diffs_copy_detection_skips_chunks_for_oversized_files_and_matches_exact_limit() {
    let store = BlobCountingStore::new();
    let oversized_base = store.put_file(&make_text_payload(
        MAX_SIMILARITY_BLOB_BYTES.saturating_add(4096),
        40,
    ));
    let oversized_add = store.put_file(&make_text_payload(
        MAX_SIMILARITY_BLOB_BYTES.saturating_add(4096),
        41,
    ));
    assert_is_chunked_manifest(&store, &oversized_base);
    assert_is_chunked_manifest(&store, &oversized_add);

    // Scenario A: replacing one oversized file with another under -M -c fetches zero chunks.
    let from_replace = store.put_tree(&[(b"big_a.bin", EntryKind::File, &oversized_base)]);
    let to_replace = store.put_tree(&[(b"big_b.bin", EntryKind::File, &oversized_add)]);
    store.reset_counts();
    let planned_replace = plan_tree_diffs(
        &store,
        Some(&from_replace),
        &to_replace,
        &[],
        NameFolding::default(),
        Some(DEFAULT_RENAME_THRESHOLD),
        Some(DEFAULT_RENAME_THRESHOLD),
    )
    .unwrap();
    assert_eq!(planned_replace.len(), 2);
    assert_eq!(
        store.chunk_reads.get(),
        0,
        "plan_tree_diffs (-M -c) must fetch zero chunks for oversized replacement"
    );

    // Scenario B: adding a small file next to an unchanged oversized base file fetches zero chunks.
    let small_add = store.put_blob(b"brand new small text file\n");
    let from_unchanged =
        store.put_tree(&[(b"unchanged_big.bin", EntryKind::File, &oversized_base)]);
    let to_small_add = store.put_tree(&[
        (b"unchanged_big.bin", EntryKind::File, &oversized_base),
        (b"small_new.txt", EntryKind::File, &small_add),
    ]);
    store.reset_counts();
    let planned_small = plan_tree_diffs(
        &store,
        Some(&from_unchanged),
        &to_small_add,
        &[],
        NameFolding::default(),
        None,
        Some(DEFAULT_RENAME_THRESHOLD),
    )
    .unwrap();
    assert_eq!(planned_small.len(), 1);
    assert_eq!(
        planned_small.first().map(|e| e.change),
        Some(DiffChangeKind::Added)
    );
    assert_eq!(
        store.chunk_reads.get(),
        0,
        "plan_tree_diffs (-c) must fetch zero chunks for unchanged oversized base files"
    );

    // Scenario C: fuzzy copy of an exact 1 MiB chunked file still detects DiffChangeKind::Copied.
    let exact_base_bytes = make_text_payload(MAX_SIMILARITY_BLOB_BYTES, 42);
    let mut exact_copy_bytes = exact_base_bytes.clone();
    if let Some(first) = exact_copy_bytes.first_mut() {
        *first = b'Q';
    }
    let exact_base_id = store.put_file(&exact_base_bytes);
    let exact_copy_id = store.put_file(&exact_copy_bytes);
    assert_is_chunked_manifest(&store, &exact_base_id);
    assert_is_chunked_manifest(&store, &exact_copy_id);

    let from_exact = store.put_tree(&[(b"base_1m.txt", EntryKind::File, &exact_base_id)]);
    let to_exact = store.put_tree(&[
        (b"base_1m.txt", EntryKind::File, &exact_base_id),
        (b"copy_1m.txt", EntryKind::File, &exact_copy_id),
    ]);
    let planned_exact = plan_tree_diffs(
        &store,
        Some(&from_exact),
        &to_exact,
        &[],
        NameFolding::default(),
        None,
        Some(DEFAULT_RENAME_THRESHOLD),
    )
    .unwrap();
    assert_eq!(planned_exact.len(), 1);
    let copied = planned_exact.first().expect("expected one planned entry");
    assert_eq!(copied.change, DiffChangeKind::Copied);
    assert_eq!(copied.old_path.as_deref(), Some(b"base_1m.txt".as_slice()));
    assert!(copied
        .similarity
        .is_some_and(|s| s >= DEFAULT_RENAME_THRESHOLD));
}

fn file_entry(target: ObjectId) -> Entry {
    Entry {
        kind: EntryKind::File,
        target,
    }
}

#[test]
fn match_rename_pairs_exact_duplicate_object_ids_tie_break_and_respect_prematched_flags() {
    let store = BlobCountingStore::new();
    let dup = store.put_blob(b"duplicate content\n");
    let other = store.put_blob(b"completely different content\n");

    // Indices 0, 1, 2 share `dup`; index 0 is pre-matched so Pass 1 must consume 1 then 2.
    let deleted = vec![
        (b"a_prematched.txt".to_vec(), file_entry(dup.clone())),
        (b"b_dup.txt".to_vec(), file_entry(dup.clone())),
        (b"c_dup.txt".to_vec(), file_entry(dup.clone())),
        (b"d_other.txt".to_vec(), file_entry(other.clone())),
    ];
    // Index 0 is pre-matched; indices 1..=3 have `dup`, so excess index 3 stays unmatched.
    let added = vec![
        (b"w_prematched.txt".to_vec(), file_entry(dup.clone())),
        (b"x_first.txt".to_vec(), file_entry(dup.clone())),
        (b"y_second.txt".to_vec(), file_entry(dup.clone())),
        (b"z_excess.txt".to_vec(), file_entry(dup)),
        (b"z_other.txt".to_vec(), file_entry(other)),
    ];

    let mut matched_del = vec![true, false, false, false];
    let mut matched_add = vec![true, false, false, false, false];

    store.reset_counts();
    let pairs = match_rename_pairs(
        &store,
        &deleted,
        &added,
        DEFAULT_RENAME_THRESHOLD,
        &mut matched_del,
        &mut matched_add,
    )
    .unwrap();

    assert_eq!(
        pairs
            .iter()
            .map(|p| (p.deleted_idx, p.added_idx, p.similarity))
            .collect::<Vec<_>>(),
        vec![(1, 1, 100), (2, 2, 100), (3, 4, 100)]
    );
    assert_eq!(matched_del, vec![true, true, true, true]);
    assert_eq!(matched_add, vec![true, true, true, false, true]);
    assert_eq!(store.blob_reads.get(), 0);
}

#[test]
fn resolve_rename_source_cached_reuses_edge_diff_across_exact_and_fuzzy_lookups() {
    let store = BlobCountingStore::new();
    let dup_blob = store.put_blob(b"shared exact content\n");
    let unique_blob = store.put_blob(b"unique exact content\n");
    let fuzzy_old = store.put_blob(b"line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\n");
    let fuzzy_new = store.put_blob(b"line1\nline2\nline3\nline4\nline5\nline6\nline7\nEDITED\n");

    let parent_tree = store.put_tree(&[
        (b"z_dup.txt", EntryKind::File, &dup_blob),
        (b"a_dup.txt", EntryKind::File, &dup_blob),
        (b"m_unique.txt", EntryKind::File, &unique_blob),
        (b"f_old.txt", EntryKind::File, &fuzzy_old),
    ]);
    let child_tree = store.put_tree(&[
        (b"new_dup.txt", EntryKind::File, &dup_blob),
        (b"new_unique.txt", EntryKind::File, &unique_blob),
        (b"new_fuzzy.txt", EntryKind::File, &fuzzy_new),
    ]);

    let mut tree_cache = TreeCache::new(&store);
    let mut diff_cache = RenameDiffCache::new();

    // Identical parent and child trees fast-return without populating the cache.
    store.reset_counts();
    let same = resolve_rename_source_cached(
        &store,
        &mut tree_cache,
        &mut diff_cache,
        &parent_tree,
        &parent_tree,
        &file_entry(unique_blob.clone()),
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap();
    assert!(same.is_none());
    assert_eq!(store.tree_reads.get(), 0);
    assert!(diff_cache.entries.is_empty());

    // First lookup populates the cached edge diff and breaks duplicate ties lexicographically.
    store.reset_counts();
    let dup_match = resolve_rename_source_cached(
        &store,
        &mut tree_cache,
        &mut diff_cache,
        &parent_tree,
        &child_tree,
        &file_entry(dup_blob),
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("duplicate exact rename should match");
    assert_eq!(dup_match.old_path, b"a_dup.txt");
    assert_eq!(dup_match.similarity, 100);
    assert_eq!(store.blob_reads.get(), 0);
    assert_eq!(diff_cache.entries.len(), 1);

    // Subsequent lookups reuse the cached diff without invoking `diff_trees_with`
    // (proven by passing a TreeCache backed by an empty store).
    let empty_store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut empty_tree_cache = TreeCache::new(&empty_store);

    let unique_match = resolve_rename_source_cached(
        &store,
        &mut empty_tree_cache,
        &mut diff_cache,
        &parent_tree,
        &child_tree,
        &file_entry(unique_blob),
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("cached exact rename should match without tree diff");
    assert_eq!(unique_match.old_path, b"m_unique.txt");
    assert_eq!(unique_match.similarity, 100);
    assert_eq!(store.blob_reads.get(), 0);

    let fuzzy_match = resolve_rename_source_cached(
        &store,
        &mut empty_tree_cache,
        &mut diff_cache,
        &parent_tree,
        &child_tree,
        &file_entry(fuzzy_new),
        DEFAULT_RENAME_THRESHOLD,
    )
    .unwrap()
    .expect("cached fuzzy rename should match without tree diff");
    assert_eq!(fuzzy_match.old_path, b"f_old.txt");
    assert!(fuzzy_match.similarity >= DEFAULT_RENAME_THRESHOLD);
    assert_eq!(diff_cache.entries.len(), 1);
}

#[test]
fn rename_diff_cache_evicts_least_recently_used_edge_at_capacity() {
    let store = BlobCountingStore::new();
    let (b1, b2, b3) = (
        store.put_blob(b"one\n"),
        store.put_blob(b"two\n"),
        store.put_blob(b"three\n"),
    );
    let p1 = store.put_tree(&[(b"old1.txt", EntryKind::File, &b1)]);
    let c1 = store.put_tree(&[(b"new1.txt", EntryKind::File, &b1)]);
    let p2 = store.put_tree(&[(b"old2.txt", EntryKind::File, &b2)]);
    let c2 = store.put_tree(&[(b"new2.txt", EntryKind::File, &b2)]);
    let p3 = store.put_tree(&[(b"old3.txt", EntryKind::File, &b3)]);
    let c3 = store.put_tree(&[(b"new3.txt", EntryKind::File, &b3)]);

    let (e1, e2, e3) = (file_entry(b1), file_entry(b2), file_entry(b3));
    let mut tree_cache = TreeCache::new(&store);
    let mut diff_cache = RenameDiffCache::with_capacity(2);
    let empty_store = MemoryStore::new(HashAlgorithm::Sha384);
    let mut empty_tc = TreeCache::new(&empty_store);
    let t = DEFAULT_RENAME_THRESHOLD;

    // Populate edges 1 and 2, then refresh edge 1 so edge 2 becomes LRU.
    let m1 =
        resolve_rename_source_cached(&store, &mut tree_cache, &mut diff_cache, &p1, &c1, &e1, t)
            .unwrap();
    let m2 =
        resolve_rename_source_cached(&store, &mut tree_cache, &mut diff_cache, &p2, &c2, &e2, t)
            .unwrap();
    assert_eq!(m1.map(|m| m.old_path), Some(b"old1.txt".to_vec()));
    assert_eq!(m2.map(|m| m.old_path), Some(b"old2.txt".to_vec()));
    assert_eq!(diff_cache.entries.len(), 2);

    let m1_hit =
        resolve_rename_source_cached(&store, &mut empty_tc, &mut diff_cache, &p1, &c1, &e1, t)
            .unwrap();
    assert_eq!(m1_hit.map(|m| m.old_path), Some(b"old1.txt".to_vec()));

    // Inserting edge 3 must evict edge 2 while keeping edges 1 and 3 cached.
    let m3 =
        resolve_rename_source_cached(&store, &mut tree_cache, &mut diff_cache, &p3, &c3, &e3, t)
            .unwrap();
    assert_eq!(m3.map(|m| m.old_path), Some(b"old3.txt".to_vec()));
    assert_eq!(diff_cache.entries.len(), 2);
    assert!(diff_cache.entries.contains_key(&(p1.clone(), c1.clone())));
    assert!(!diff_cache.entries.contains_key(&(p2.clone(), c2.clone())));
    assert!(diff_cache.entries.contains_key(&(p3.clone(), c3.clone())));

    assert!(
        resolve_rename_source_cached(&store, &mut empty_tc, &mut diff_cache, &p1, &c1, &e1, t)
            .unwrap()
            .is_some()
    );
    assert!(
        resolve_rename_source_cached(&store, &mut empty_tc, &mut diff_cache, &p2, &c2, &e2, t)
            .is_err()
    );

    // Zero-capacity cache never retains entries and still resolves correctly.
    let mut zero_cache = RenameDiffCache::with_capacity(0);
    let m_zero =
        resolve_rename_source_cached(&store, &mut tree_cache, &mut zero_cache, &p1, &c1, &e1, t)
            .unwrap();
    assert_eq!(m_zero.map(|m| m.old_path), Some(b"old1.txt".to_vec()));
    assert!(zero_cache.entries.is_empty());
}
