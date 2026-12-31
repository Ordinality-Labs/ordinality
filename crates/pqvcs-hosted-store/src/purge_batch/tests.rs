use std::collections::{BTreeMap, BTreeSet};

use pqvcs_server_error::StorageFailure;

use super::{
    archive_package_path, purge_archive_batch_with, ArchivePurgeTx, ARCHIVE_PURGE_BATCH_MAX_ROWS,
};
use crate::export_batch::export_part_path;

#[derive(Default)]
struct MockPurgeStats {
    begin_calls: usize,
    commit_calls: usize,
    rollback_calls: usize,
    delete_paths_calls: Vec<usize>,
    delete_ranges_calls: Vec<usize>,
    bound_paths: Vec<Vec<u8>>,
    bound_ranges: Vec<(Vec<u8>, Vec<u8>)>,
}

struct MockPurgeDb {
    objects: BTreeMap<([u8; 48], Vec<u8>), [u8; 48]>,
    chunks: BTreeSet<([u8; 48], [u8; 48])>,
    fail_on_path_call: Option<usize>,
    fail_on_range_call: Option<usize>,
    stats: MockPurgeStats,
}

impl MockPurgeDb {
    fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            chunks: BTreeSet::new(),
            fail_on_path_call: None,
            fail_on_range_call: None,
            stats: MockPurgeStats::default(),
        }
    }

    fn insert_object(&mut self, scope_key: [u8; 48], path: Vec<u8>, digest: [u8; 48]) {
        self.chunks.insert((scope_key, digest));
        self.objects.insert((scope_key, path), digest);
    }

    fn begin_tx(&mut self) -> Result<MockPurgeTx<'_>, StorageFailure> {
        self.stats.begin_calls += 1;
        let staged_objects = self.objects.clone();
        Ok(MockPurgeTx {
            db: self,
            staged_objects,
            committed: false,
        })
    }
}

struct MockPurgeTx<'a> {
    db: &'a mut MockPurgeDb,
    staged_objects: BTreeMap<([u8; 48], Vec<u8>), [u8; 48]>,
    committed: bool,
}

impl Drop for MockPurgeTx<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.db.stats.rollback_calls += 1;
        }
    }
}

impl ArchivePurgeTx for MockPurgeTx<'_> {
    fn delete_object_paths_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
    ) -> Result<u64, StorageFailure> {
        let call_index = self.db.stats.delete_paths_calls.len();
        self.db.stats.delete_paths_calls.push(paths.len());
        if self.db.fail_on_path_call == Some(call_index) {
            return Err(StorageFailure::Corrupted);
        }
        let mut deleted = 0u64;
        for &path in paths {
            self.db.stats.bound_paths.push(path.to_vec());
            if self
                .staged_objects
                .remove(&(*scope_key, path.to_vec()))
                .is_some()
            {
                deleted += 1;
            }
        }
        Ok(deleted)
    }

    fn delete_object_prefix_ranges_batch(
        &mut self,
        scope_key: &[u8; 48],
        lower_bounds: &[&[u8]],
        upper_bounds: &[&[u8]],
    ) -> Result<u64, StorageFailure> {
        assert_eq!(lower_bounds.len(), upper_bounds.len());
        let call_index = self.db.stats.delete_ranges_calls.len();
        self.db.stats.delete_ranges_calls.push(lower_bounds.len());
        if self.db.fail_on_range_call == Some(call_index) {
            return Err(StorageFailure::Corrupted);
        }
        let mut deleted = 0u64;
        for (&lower, &upper) in lower_bounds.iter().zip(upper_bounds.iter()) {
            self.db
                .stats
                .bound_ranges
                .push((lower.to_vec(), upper.to_vec()));
            let to_remove: Vec<Vec<u8>> = self
                .staged_objects
                .keys()
                .filter_map(|(k, path)| {
                    if k == scope_key && path.as_slice() >= lower && path.as_slice() < upper {
                        Some(path.clone())
                    } else {
                        None
                    }
                })
                .collect();
            for path in to_remove {
                if self.staged_objects.remove(&(*scope_key, path)).is_some() {
                    deleted += 1;
                }
            }
        }
        Ok(deleted)
    }

    fn commit(mut self) -> Result<(), StorageFailure> {
        self.db.objects = std::mem::take(&mut self.staged_objects);
        self.db.stats.commit_calls += 1;
        self.committed = true;
        Ok(())
    }
}

fn synthetic_digest(tag: u8, seq: u64) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[0] = tag;
    out[1..9].copy_from_slice(&seq.to_be_bytes());
    out
}

#[test]
fn empty_batch_short_circuits_without_opening_transaction() {
    let scope_key = synthetic_digest(0xaa, 1);
    let mut db = MockPurgeDb::new();
    purge_archive_batch_with(&scope_key, &[], &[], || db.begin_tx()).unwrap();
    assert_eq!(db.stats.begin_calls, 0);
    assert_eq!(db.stats.commit_calls, 0);
    assert_eq!(db.stats.rollback_calls, 0);
    assert!(db.stats.delete_paths_calls.is_empty());
    assert!(db.stats.delete_ranges_calls.is_empty());
}

#[test]
fn purges_proofs_and_chunked_exports_in_one_commit_preserving_chunks_and_survivors() {
    let scope_key = synthetic_digest(0xaa, 1);
    let other_scope_key = synthetic_digest(0xbb, 2);
    let mut db = MockPurgeDb::new();

    let proof_ids: Vec<[u8; 48]> = (0..12).map(|i| synthetic_digest(0x01, i)).collect();
    let survivor_proof = synthetic_digest(0x01, 99);
    let export_digests: Vec<[u8; 48]> = (0..5).map(|i| synthetic_digest(0x02, i)).collect();
    let survivor_export = synthetic_digest(0x02, 99);

    for &proof_id in &proof_ids {
        db.insert_object(
            scope_key,
            archive_package_path("staged", &proof_id)
                .unwrap()
                .as_bytes(),
            proof_id,
        );
        db.insert_object(
            scope_key,
            archive_package_path("published", &proof_id)
                .unwrap()
                .as_bytes(),
            proof_id,
        );
        // Same path in another scope must not be touched.
        db.insert_object(
            other_scope_key,
            archive_package_path("published", &proof_id)
                .unwrap()
                .as_bytes(),
            proof_id,
        );
    }
    db.insert_object(
        scope_key,
        archive_package_path("published", &survivor_proof)
            .unwrap()
            .as_bytes(),
        survivor_proof,
    );

    for &export_digest in &export_digests {
        db.insert_object(
            scope_key,
            archive_package_path("export", &export_digest)
                .unwrap()
                .as_bytes(),
            export_digest,
        );
        for part_idx in 0..3u32 {
            db.insert_object(
                scope_key,
                export_part_path(&export_digest, part_idx)
                    .unwrap()
                    .as_bytes(),
                synthetic_digest(0x30, u64::from(part_idx)),
            );
        }
    }
    db.insert_object(
        scope_key,
        archive_package_path("export", &survivor_export)
            .unwrap()
            .as_bytes(),
        survivor_export,
    );
    db.insert_object(
        scope_key,
        export_part_path(&survivor_export, 0).unwrap().as_bytes(),
        synthetic_digest(0x31, 0),
    );

    let chunks_before = db.chunks.clone();

    purge_archive_batch_with(&scope_key, &proof_ids, &export_digests, || db.begin_tx()).unwrap();

    assert_eq!(db.stats.begin_calls, 1);
    assert_eq!(db.stats.commit_calls, 1);
    assert_eq!(db.stats.rollback_calls, 0);
    // 12 proofs * 2 paths + 5 export base paths = 29 <= 256 -> 1 exact-path statement.
    assert_eq!(db.stats.delete_paths_calls, vec![29]);
    // 5 export prefix ranges <= 256 -> 1 range statement.
    assert_eq!(db.stats.delete_ranges_calls, vec![5]);

    // Chunks table is untouched.
    assert_eq!(db.chunks, chunks_before);

    // Purged objects in scope_key are gone.
    for &proof_id in &proof_ids {
        assert!(!db.objects.contains_key(&(
            scope_key,
            archive_package_path("staged", &proof_id)
                .unwrap()
                .as_bytes()
        )));
        assert!(!db.objects.contains_key(&(
            scope_key,
            archive_package_path("published", &proof_id)
                .unwrap()
                .as_bytes()
        )));
        // Other scope preserved.
        assert!(db.objects.contains_key(&(
            other_scope_key,
            archive_package_path("published", &proof_id)
                .unwrap()
                .as_bytes()
        )));
    }
    for &export_digest in &export_digests {
        assert!(!db.objects.contains_key(&(
            scope_key,
            archive_package_path("export", &export_digest)
                .unwrap()
                .as_bytes()
        )));
        for part_idx in 0..3u32 {
            assert!(!db.objects.contains_key(&(
                scope_key,
                export_part_path(&export_digest, part_idx)
                    .unwrap()
                    .as_bytes()
            )));
        }
    }

    // Survivors in scope_key are preserved.
    assert!(db.objects.contains_key(&(
        scope_key,
        archive_package_path("published", &survivor_proof)
            .unwrap()
            .as_bytes()
    )));
    assert!(db.objects.contains_key(&(
        scope_key,
        archive_package_path("export", &survivor_export)
            .unwrap()
            .as_bytes()
    )));
    assert!(db.objects.contains_key(&(
        scope_key,
        export_part_path(&survivor_export, 0).unwrap().as_bytes()
    )));
}

#[test]
fn proofs_only_skips_prefix_range_statement() {
    let scope_key = synthetic_digest(0xaa, 1);
    let mut db = MockPurgeDb::new();
    let proof_ids = vec![synthetic_digest(0x01, 1), synthetic_digest(0x01, 2)];

    purge_archive_batch_with(&scope_key, &proof_ids, &[], || db.begin_tx()).unwrap();

    assert_eq!(db.stats.begin_calls, 1);
    assert_eq!(db.stats.commit_calls, 1);
    assert_eq!(db.stats.delete_paths_calls, vec![4]);
    assert!(db.stats.delete_ranges_calls.is_empty());
}

#[test]
fn deduplicates_duplicate_proof_ids_and_export_digests() {
    let scope_key = synthetic_digest(0xaa, 1);
    let mut db = MockPurgeDb::new();
    let p1 = synthetic_digest(0x01, 1);
    let p2 = synthetic_digest(0x01, 2);
    let e1 = synthetic_digest(0x02, 1);
    let e2 = synthetic_digest(0x02, 2);

    purge_archive_batch_with(&scope_key, &[p1, p2, p1, p2, p1], &[e1, e1, e2, e1], || {
        db.begin_tx()
    })
    .unwrap();

    assert_eq!(db.stats.begin_calls, 1);
    assert_eq!(db.stats.commit_calls, 1);
    // 2 unique proofs * 2 + 2 unique exports = 6 exact paths; 2 unique prefix ranges.
    assert_eq!(db.stats.delete_paths_calls, vec![6]);
    assert_eq!(db.stats.delete_ranges_calls, vec![2]);
    let unique_bound_paths: BTreeSet<_> = db.stats.bound_paths.iter().collect();
    assert_eq!(unique_bound_paths.len(), 6);
    let unique_bound_ranges: BTreeSet<_> = db.stats.bound_ranges.iter().collect();
    assert_eq!(unique_bound_ranges.len(), 2);
}

#[test]
fn chunks_large_batches_within_max_rows_inside_single_commit() {
    let scope_key = synthetic_digest(0xaa, 1);
    let mut db = MockPurgeDb::new();
    // 200 proofs -> 400 exact paths; 300 exports -> 300 exact paths + 300 prefix ranges.
    // Total exact paths = 700 -> chunks of [256, 256, 188].
    // Total prefix ranges = 300 -> chunks of [256, 44].
    let proof_ids: Vec<[u8; 48]> = (0..200).map(|i| synthetic_digest(0x01, i)).collect();
    let export_digests: Vec<[u8; 48]> = (0..300).map(|i| synthetic_digest(0x02, i)).collect();

    purge_archive_batch_with(&scope_key, &proof_ids, &export_digests, || db.begin_tx()).unwrap();

    assert_eq!(db.stats.begin_calls, 1);
    assert_eq!(db.stats.commit_calls, 1);
    assert_eq!(db.stats.rollback_calls, 0);
    assert_eq!(db.stats.delete_paths_calls, vec![256, 256, 188]);
    assert_eq!(db.stats.delete_ranges_calls, vec![256, 44]);
    assert!(db
        .stats
        .delete_paths_calls
        .iter()
        .all(|&n| n <= ARCHIVE_PURGE_BATCH_MAX_ROWS));
    assert!(db
        .stats
        .delete_ranges_calls
        .iter()
        .all(|&n| n <= ARCHIVE_PURGE_BATCH_MAX_ROWS));
}

#[test]
fn failure_mid_batch_rolls_back_without_committing() {
    let scope_key = synthetic_digest(0xaa, 1);
    let mut db = MockPurgeDb::new();
    let p1 = synthetic_digest(0x01, 1);
    let e1 = synthetic_digest(0x02, 1);
    db.insert_object(
        scope_key,
        archive_package_path("published", &p1).unwrap().as_bytes(),
        p1,
    );
    db.insert_object(
        scope_key,
        archive_package_path("export", &e1).unwrap().as_bytes(),
        e1,
    );
    db.insert_object(
        scope_key,
        export_part_path(&e1, 0).unwrap().as_bytes(),
        synthetic_digest(0x30, 0),
    );
    // Succeed on exact-path delete, fail on prefix-range delete.
    db.fail_on_range_call = Some(0);

    let err = purge_archive_batch_with(&scope_key, &[p1], &[e1], || db.begin_tx()).unwrap_err();
    assert_eq!(err, StorageFailure::Corrupted);
    assert_eq!(db.stats.begin_calls, 1);
    assert_eq!(db.stats.commit_calls, 0);
    assert_eq!(db.stats.rollback_calls, 1);
    // All objects remain intact because the transaction rolled back.
    assert_eq!(db.objects.len(), 3);
}
