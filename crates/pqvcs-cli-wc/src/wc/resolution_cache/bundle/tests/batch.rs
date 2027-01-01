use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::build_tree;
use pqvcs_kernel::chunk::{read_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::object::{Chunk, FileManifest};
use pqvcs_kernel::store::{MemoryStore, ObjectStore, ObjectWriteBatch, PreparedObject};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;

use super::{make_conflict, put_file, temp_dir};
use crate::wc::resolution_cache::bundle::{
    compute_bundle_digest, export_bundle, import_bundle, render_bundle_json, write_bundle_file,
    BundleFilter, BundleImportOptions, BundledObject, BUNDLE_SCHEMA,
};
use crate::wc::resolution_cache::{CachedEntryInfo, CachedResolution, ResolutionCache};

#[derive(Default)]
struct StoreCounts {
    begin_write_batch: usize,
    finish_batch: usize,
    put_single: usize,
    put_prepared_batches: Vec<usize>,
    get_single: usize,
    get_batches: Vec<usize>,
}

struct CountingStore {
    inner: MemoryStore,
    counts: RefCell<StoreCounts>,
}

impl CountingStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            inner: MemoryStore::new(alg),
            counts: RefCell::new(StoreCounts::default()),
        }
    }

    fn reset_counts(&self) {
        *self.counts.borrow_mut() = StoreCounts::default();
    }
}

struct CountingBatch<'a> {
    parent: &'a CountingStore,
}

impl ObjectStore for CountingBatch<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.parent.counts.borrow_mut().put_single += 1;
        self.parent.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.parent.counts.borrow_mut().get_single += 1;
        self.parent.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.parent.inner.contains(id)
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.parent
            .counts
            .borrow_mut()
            .put_prepared_batches
            .push(objects.len());
        self.parent.inner.put_prepared_batch(objects)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.parent.counts.borrow_mut().get_batches.push(ids.len());
        self.parent.inner.get_batch(ids)
    }
}

impl ObjectWriteBatch for CountingBatch<'_> {
    fn finish(self: Box<Self>) -> Result<(), KernelError> {
        self.parent.counts.borrow_mut().finish_batch += 1;
        Ok(())
    }
}

impl ObjectStore for CountingStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.counts.borrow_mut().put_single += 1;
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.counts.borrow_mut().get_single += 1;
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }

    fn begin_write_batch(&self) -> Option<Box<dyn ObjectWriteBatch + '_>> {
        self.counts.borrow_mut().begin_write_batch += 1;
        Some(Box::new(CountingBatch { parent: self }))
    }

    fn put_prepared_batch(
        &self,
        objects: Vec<PreparedObject>,
    ) -> Result<Vec<ObjectId>, KernelError> {
        self.counts
            .borrow_mut()
            .put_prepared_batches
            .push(objects.len());
        self.inner.put_prepared_batch(objects)
    }

    fn get_batch(&self, ids: &[&ObjectId]) -> Result<Vec<Vec<u8>>, KernelError> {
        self.counts.borrow_mut().get_batches.push(ids.len());
        self.inner.get_batch(ids)
    }
}

fn orphan_tmp_files(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("resolution.tmp").then_some(name)
        })
        .collect()
}

#[test]
fn fs_store_multi_entry_import_batches_objects_and_flushes_cache_dir_once() {
    let dir_a = temp_dir("bundle-fs-a");
    let dir_b = temp_dir("bundle-fs-b");
    let store_a = MemoryStore::new(HashAlgorithm::Sha384);
    let store_b = FsStore::new(dir_b.path().join("objects"), HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let cache_b = ResolutionCache::open(dir_b.path());
    let now = 2_000_000;

    let mut expected = Vec::new();
    for i in 0u32..10 {
        let conflict = make_conflict(&store_a, format!("fs-entry-{i}").as_bytes());
        let payload = format!("resolved content for entry {i}\n");
        let blob_id = put_file(&store_a, payload.as_bytes());
        let res = CachedResolution::Entry(Entry {
            kind: EntryKind::File,
            target: blob_id,
        });
        cache_a
            .record(
                &conflict,
                Some(format!("src/f{i}.txt").as_bytes()),
                &res,
                now,
            )
            .unwrap();
        expected.push((conflict, res, Some(payload.into_bytes())));
    }

    // Add a directory tree entry and a deletion entry.
    let c_tree = make_conflict(&store_a, b"fs-tree");
    let nested_blob = put_file(&store_a, b"nested-fs-content\n");
    let mut flat = BTreeMap::new();
    flat.insert(
        b"sub/a.txt".to_vec(),
        Entry {
            kind: EntryKind::File,
            target: nested_blob,
        },
    );
    let tree_id = build_tree(&store_a, &flat).unwrap();
    let res_tree = CachedResolution::Entry(Entry {
        kind: EntryKind::Directory,
        target: tree_id,
    });
    cache_a
        .record(&c_tree, Some(b"dir"), &res_tree, now)
        .unwrap();
    expected.push((c_tree, res_tree, None));

    let c_del = make_conflict(&store_a, b"fs-del");
    cache_a
        .record(&c_del, Some(b"deleted.txt"), &CachedResolution::Absent, now)
        .unwrap();
    expected.push((c_del, CachedResolution::Absent, None));

    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), now).unwrap();
    let bundle_path = dir_a.path().join("multi.json");
    write_bundle_file(&bundle_path, &exported.json).unwrap();

    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let report = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    let flushes = pqvcs_cli_core::repo::dir_flush_log::take();
    let cache_dir_flushes = flushes.iter().filter(|p| *p == cache_b.dir()).count();

    assert_eq!(report.imported, 12);
    assert_eq!(report.objects_staged, exported.objects);
    assert_eq!(
        cache_dir_flushes, 1,
        "expected exactly one flush_dir call for resolution-cache dir, got {cache_dir_flushes}"
    );
    assert!(orphan_tmp_files(cache_b.dir()).is_empty());

    for (conflict, expected_res, expected_bytes) in &expected {
        assert_eq!(
            cache_b.lookup(&store_b, &conflict.bases, &conflict.adds, now),
            Some(expected_res.clone())
        );
        if let (CachedResolution::Entry(entry), Some(bytes)) = (expected_res, expected_bytes) {
            assert_eq!(read_file(&store_b, &entry.target).unwrap(), *bytes);
        }
    }

    // Re-importing with all entries skipped must not call flush_dir.
    let _ = pqvcs_cli_core::repo::dir_flush_log::take();
    let second = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    let second_flushes = pqvcs_cli_core::repo::dir_flush_log::take();
    let second_cache_dir_flushes = second_flushes
        .iter()
        .filter(|p| *p == cache_b.dir())
        .count();

    assert_eq!(second.imported, 0);
    assert_eq!(second.skipped, 12);
    assert_eq!(second.objects_staged, 0);
    assert_eq!(second_cache_dir_flushes, 0);

    // Single-entry write_entry continues to work as before.
    let single_key = "b".repeat(96);
    cache_b
        .write_entry(
            &single_key,
            now,
            &CachedResolution::Absent,
            Some(b"one.txt"),
        )
        .unwrap();
    assert!(cache_b.entry_path(&single_key).exists());
}

#[test]
fn import_uses_scoped_write_batch_and_put_prepared_batch_and_skips_when_empty() {
    let dir_a = temp_dir("bundle-count-a");
    let dir_b = temp_dir("bundle-count-b");
    let store_a = MemoryStore::new(HashAlgorithm::Sha384);
    let store_b = CountingStore::new(HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let cache_b = ResolutionCache::open(dir_b.path());
    let now = 2_000_000;

    for i in 0u32..5 {
        let conflict = make_conflict(&store_a, format!("count-{i}").as_bytes());
        let blob_id = put_file(&store_a, format!("payload-{i}\n").as_bytes());
        cache_a
            .record(
                &conflict,
                Some(format!("file-{i}.txt").as_bytes()),
                &CachedResolution::Entry(Entry {
                    kind: EntryKind::File,
                    target: blob_id,
                }),
                now,
            )
            .unwrap();
    }

    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), now).unwrap();
    let bundle_path = dir_a.path().join("count.json");
    write_bundle_file(&bundle_path, &exported.json).unwrap();

    store_b.reset_counts();
    let report = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    assert_eq!(report.imported, 5);
    assert_eq!(report.objects_staged, 5);
    {
        let counts = store_b.counts.borrow();
        assert_eq!(counts.begin_write_batch, 1);
        assert_eq!(counts.finish_batch, 1);
        assert_eq!(counts.put_single, 0);
        assert_eq!(counts.put_prepared_batches, vec![5]);
    }

    // Re-importing with all entries skipped must not open a write batch.
    store_b.reset_counts();
    let second = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    assert_eq!(second.imported, 0);
    assert_eq!(second.objects_staged, 0);
    {
        let counts = store_b.counts.borrow();
        assert_eq!(counts.begin_write_batch, 0);
        assert_eq!(counts.finish_batch, 0);
        assert_eq!(counts.put_single, 0);
        assert!(counts.put_prepared_batches.is_empty());
    }
}

#[cfg(all(debug_assertions, target_os = "linux"))]
#[test]
fn syncfs_fallback_publishes_all_entries_and_syncfs_eio_cleans_up_temp_files() {
    use pqvcs_cli_core::repo::syncfs_hook;

    let dir_a = temp_dir("bundle-syncfs-a");
    let store_a = MemoryStore::new(HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let now = 2_000_000;

    for i in 0u32..4 {
        let conflict = make_conflict(&store_a, format!("syncfs-{i}").as_bytes());
        let blob_id = put_file(&store_a, format!("syncfs-payload-{i}\n").as_bytes());
        cache_a
            .record(
                &conflict,
                Some(format!("s{i}.txt").as_bytes()),
                &CachedResolution::Entry(Entry {
                    kind: EntryKind::File,
                    target: blob_id,
                }),
                now,
            )
            .unwrap();
    }

    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), now).unwrap();
    let bundle_path = dir_a.path().join("syncfs.json");
    write_bundle_file(&bundle_path, &exported.json).unwrap();

    // 1. ENOSYS and EPERM fall back to per-file sync_all and succeed with 1 flush_dir.
    for errno in [syncfs_hook::ENOSYS, syncfs_hook::EPERM] {
        let dir_b = temp_dir(&format!("bundle-syncfs-fallback-{errno}"));
        let store_b = MemoryStore::new(HashAlgorithm::Sha384);
        let cache_b = ResolutionCache::open(dir_b.path());

        syncfs_hook::fail_with_errno(errno);
        let _ = pqvcs_cli_core::repo::dir_flush_log::take();
        let report = import_bundle(
            &cache_b,
            &store_b,
            HashAlgorithm::Sha384,
            &bundle_path,
            BundleImportOptions::default(),
            now,
        )
        .unwrap();
        let syncfs_calls = syncfs_hook::take_count();
        let flushes = pqvcs_cli_core::repo::dir_flush_log::take();
        let cache_dir_flushes = flushes.iter().filter(|p| *p == cache_b.dir()).count();

        assert_eq!(syncfs_calls, 1, "errno={errno}");
        assert_eq!(report.imported, 4, "errno={errno}");
        assert_eq!(cache_b.list(now).len(), 4, "errno={errno}");
        assert_eq!(cache_dir_flushes, 1, "errno={errno}");
        assert!(
            orphan_tmp_files(cache_b.dir()).is_empty(),
            "orphan temp files left after fallback for errno={errno}"
        );
    }

    // 2. EIO propagates error and cleans up all staged temporary files.
    let dir_err = temp_dir("bundle-syncfs-eio");
    let store_err = MemoryStore::new(HashAlgorithm::Sha384);
    let cache_err = ResolutionCache::open(dir_err.path());

    syncfs_hook::fail_with_errno(syncfs_hook::EIO);
    let err = import_bundle(
        &cache_err,
        &store_err,
        HashAlgorithm::Sha384,
        &bundle_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    let syncfs_calls = syncfs_hook::take_count();
    assert_eq!(syncfs_calls, 1);
    assert!(
        matches!(err, pqvcs_cli_core::error::CliError::Io { .. }),
        "expected Io error on syncfs EIO, got: {err:?}"
    );
    assert!(cache_err.list(now).is_empty());
    assert!(
        orphan_tmp_files(cache_err.dir()).is_empty(),
        "orphan temp files left after syncfs EIO: {:?}",
        orphan_tmp_files(cache_err.dir())
    );
}

#[test]
fn write_entries_batch_cleans_up_temp_files_on_rename_failure() {
    let dir = temp_dir("bundle-rename-cleanup");
    let cache = ResolutionCache::open(dir.path());
    let now = 2_000_000;

    let entry1 = CachedEntryInfo {
        key: "1".repeat(96),
        created_at: now,
        resolution: CachedResolution::Absent,
        path_hint: Some(b"a.txt".to_vec()),
    };
    let entry2 = CachedEntryInfo {
        key: "2".repeat(96),
        created_at: now,
        resolution: CachedResolution::Absent,
        path_hint: Some(b"b.txt".to_vec()),
    };
    let entry3 = CachedEntryInfo {
        key: "3".repeat(96),
        created_at: now,
        resolution: CachedResolution::Absent,
        path_hint: Some(b"c.txt".to_vec()),
    };

    // Place a directory at entry2's target path so rename_with_retry fails mid-batch.
    fs::create_dir_all(cache.entry_path(&entry2.key)).unwrap();

    let err = cache
        .write_entries_batch(&[&entry1, &entry2, &entry3])
        .unwrap_err();
    assert!(
        matches!(err, pqvcs_cli_core::error::CliError::Io { .. }),
        "expected Io error when target is a directory, got: {err:?}"
    );
    assert!(
        orphan_tmp_files(cache.dir()).is_empty(),
        "orphan temp files left after mid-batch rename failure: {:?}",
        orphan_tmp_files(cache.dir())
    );
}

#[test]
fn chunked_manifest_export_and_import_batch_reads_deduplicates_and_rejects_missing_or_corrupt_chunks(
) {
    let dir_a = temp_dir("bundle-manifest-a");
    let dir_b = temp_dir("bundle-manifest-b");
    let store_a = CountingStore::new(HashAlgorithm::Sha384);
    let store_b = CountingStore::new(HashAlgorithm::Sha384);
    let cache_a = ResolutionCache::open(dir_a.path());
    let cache_b = ResolutionCache::open(dir_b.path());
    let now = 2_000_000;

    // Build two chunks and a FileManifest that repeats chunk1 twice: [chunk1, chunk2, chunk1].
    let chunk1_bytes = Chunk {
        content: vec![0x11u8; 64],
    }
    .encode()
    .unwrap();
    let chunk2_bytes = Chunk {
        content: vec![0x22u8; 96],
    }
    .encode()
    .unwrap();
    let chunk1_id = store_a.put(&chunk1_bytes).unwrap();
    let chunk2_id = store_a.put(&chunk2_bytes).unwrap();

    let manifest = FileManifest {
        chunker_id: "fastcdc-2020".to_owned(),
        params: ChunkerParams::default(),
        total_length: 64 + 96 + 64,
        chunks: vec![
            (chunk1_id.clone(), 64),
            (chunk2_id.clone(), 96),
            (chunk1_id.clone(), 64),
        ],
    };
    let manifest_bytes = manifest.encode().unwrap();
    let manifest_id = store_a.put(&manifest_bytes).unwrap();

    let conflict = make_conflict(&store_a.inner, b"manifest-dedup");
    let res = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: manifest_id.clone(),
    });
    cache_a
        .record(&conflict, Some(b"big.bin"), &res, now)
        .unwrap();

    // 1. Export must use get_batch with 2 deduplicated chunk IDs (not 3).
    store_a.reset_counts();
    let exported = export_bundle(&cache_a, &store_a, &BundleFilter::default(), now).unwrap();
    assert_eq!(exported.entries, 1);
    assert_eq!(exported.objects, 3); // manifest + 2 unique chunks
    assert_eq!(
        store_a.counts.borrow().get_batches,
        vec![2],
        "export_bundle must batch and deduplicate manifest chunk reads"
    );

    // 2. Import where chunks already exist in local store (not in bundle) must use get_batch
    //    with 2 deduplicated chunk IDs and succeed.
    store_b.put(&chunk1_bytes).unwrap();
    store_b.put(&chunk2_bytes).unwrap();
    let entry_key = cache_a.list(now)[0].key.clone();
    let manifest_only_entries = vec![CachedEntryInfo {
        key: entry_key.clone(),
        created_at: now,
        resolution: res.clone(),
        path_hint: Some(b"big.bin".to_vec()),
    }];
    let manifest_only_objs = vec![BundledObject {
        id: manifest_id.clone(),
        bytes: manifest_bytes.clone(),
    }];
    let digest = compute_bundle_digest(BUNDLE_SCHEMA, &manifest_only_entries, &manifest_only_objs);
    let json = render_bundle_json(&manifest_only_entries, &manifest_only_objs, &digest);
    let manifest_only_path = dir_b.path().join("manifest-only.json");
    write_bundle_file(&manifest_only_path, &json).unwrap();

    store_b.reset_counts();
    let report = import_bundle(
        &cache_b,
        &store_b,
        HashAlgorithm::Sha384,
        &manifest_only_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap();
    assert_eq!(report.imported, 1);
    assert_eq!(report.objects_staged, 1);
    assert_eq!(
        store_b.counts.borrow().get_batches,
        vec![2],
        "verify_entry_closure must batch and deduplicate local manifest chunk reads"
    );

    // 3. Missing chunk during import fails closed with "missing chunk" and writes nothing.
    let dir_missing = temp_dir("bundle-manifest-missing");
    let store_missing = MemoryStore::new(HashAlgorithm::Sha384);
    store_missing.put(&chunk1_bytes).unwrap(); // chunk2 is missing
    let cache_missing = ResolutionCache::open(dir_missing.path());
    let err = import_bundle(
        &cache_missing,
        &store_missing,
        HashAlgorithm::Sha384,
        &manifest_only_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("missing chunk"),
        "expected missing chunk error, got: {err}"
    );
    assert!(cache_missing.list(now).is_empty());

    // 4. Missing chunk during export skips the dangling entry cleanly.
    let dir_exp_missing = temp_dir("bundle-export-missing-chunk");
    let store_exp_missing = MemoryStore::new(HashAlgorithm::Sha384);
    store_exp_missing.put(&manifest_bytes).unwrap();
    store_exp_missing.put(&chunk1_bytes).unwrap(); // chunk2 missing
    let cache_exp_missing = ResolutionCache::open(dir_exp_missing.path());
    cache_exp_missing
        .record(&conflict, Some(b"big.bin"), &res, now)
        .unwrap();
    let exp_missing = export_bundle(
        &cache_exp_missing,
        &store_exp_missing,
        &BundleFilter::default(),
        now,
    )
    .unwrap();
    assert_eq!(exp_missing.entries, 0);
    assert_eq!(exp_missing.skipped, 1);

    // 5. Corrupt chunk (wrong declared length in manifest) fails closed on both export and import.
    let bad_manifest = FileManifest {
        chunker_id: "fastcdc-2020".to_owned(),
        params: ChunkerParams::default(),
        total_length: 65,
        chunks: vec![(chunk1_id.clone(), 65)], // actual chunk1 length is 64
    };
    let bad_manifest_bytes = bad_manifest.encode().unwrap();
    let bad_manifest_id = store_exp_missing.put(&bad_manifest_bytes).unwrap();

    let dir_corrupt = temp_dir("bundle-corrupt-chunk");
    let cache_corrupt = ResolutionCache::open(dir_corrupt.path());
    let bad_res = CachedResolution::Entry(Entry {
        kind: EntryKind::File,
        target: bad_manifest_id.clone(),
    });
    cache_corrupt
        .record(&conflict, Some(b"bad.bin"), &bad_res, now)
        .unwrap();
    let export_err = export_bundle(
        &cache_corrupt,
        &store_exp_missing,
        &BundleFilter::default(),
        now,
    )
    .unwrap_err();
    assert!(
        export_err.to_string().contains("invalid chunk"),
        "expected invalid chunk error on export, got: {export_err}"
    );

    let bad_entries = vec![CachedEntryInfo {
        key: entry_key,
        created_at: now,
        resolution: bad_res,
        path_hint: Some(b"bad.bin".to_vec()),
    }];
    let bad_objs = vec![BundledObject {
        id: bad_manifest_id,
        bytes: bad_manifest_bytes,
    }];
    let bad_digest = compute_bundle_digest(BUNDLE_SCHEMA, &bad_entries, &bad_objs);
    let bad_json = render_bundle_json(&bad_entries, &bad_objs, &bad_digest);
    let bad_path = dir_corrupt.path().join("bad-chunk.json");
    write_bundle_file(&bad_path, &bad_json).unwrap();

    let dir_corrupt_imp = temp_dir("bundle-corrupt-chunk-imp");
    let cache_corrupt_imp = ResolutionCache::open(dir_corrupt_imp.path());
    let import_err = import_bundle(
        &cache_corrupt_imp,
        &store_exp_missing,
        HashAlgorithm::Sha384,
        &bad_path,
        BundleImportOptions::default(),
        now,
    )
    .unwrap_err();
    assert!(
        import_err.to_string().contains("invalid chunk"),
        "expected invalid chunk error on import, got: {import_err}"
    );
    assert!(cache_corrupt_imp.list(now).is_empty());
}
