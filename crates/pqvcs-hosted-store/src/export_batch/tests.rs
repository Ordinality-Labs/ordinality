use super::*;
use crate::{decode_chunked_export_manifest, encode_chunked_export_manifest};

#[derive(Default)]
struct MockStats {
    fence_calls: usize,
    insert_chunks_calls: usize,
    select_chunk_lengths_calls: usize,
    insert_objects_calls: usize,
    select_parts_calls: usize,
}

impl MockStats {
    fn write_statements(&self) -> usize {
        self.fence_calls
            + self.insert_chunks_calls
            + self.select_chunk_lengths_calls
            + self.insert_objects_calls
    }
}

struct MockObjectRow {
    digest: [u8; 48],
    _generation: [u8; 8],
    _fence: [u8; 8],
}

struct MockExportDb {
    chunks: BTreeMap<([u8; 48], [u8; 48]), Vec<u8>>,
    objects: BTreeMap<([u8; 48], Vec<u8>), MockObjectRow>,
    next_fence: u64,
    reverse_read_rows: bool,
    inject_extra_read_row: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    stats: MockStats,
}

impl MockExportDb {
    fn new() -> Self {
        Self {
            chunks: BTreeMap::new(),
            objects: BTreeMap::new(),
            next_fence: 1,
            reverse_read_rows: false,
            inject_extra_read_row: None,
            stats: MockStats::default(),
        }
    }
}

impl ChunkedExportWriteTx for MockExportDb {
    fn allocate_fence(&mut self) -> Result<u64, StorageFailure> {
        self.stats.fence_calls += 1;
        let f = self.next_fence;
        self.next_fence += 1;
        Ok(f)
    }

    fn insert_chunks_batch(
        &mut self,
        scope_key: &[u8; 48],
        digests: &[&[u8]],
        bodies: &[&[u8]],
    ) -> Result<u64, StorageFailure> {
        assert_eq!(digests.len(), bodies.len());
        self.stats.insert_chunks_calls += 1;
        let mut inserted = 0u64;
        for (&d, &b) in digests.iter().zip(bodies.iter()) {
            let digest = decode_digest(d)?;
            if let std::collections::btree_map::Entry::Vacant(e) =
                self.chunks.entry((*scope_key, digest))
            {
                e.insert(b.to_vec());
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    fn select_chunk_lengths_batch(
        &mut self,
        scope_key: &[u8; 48],
        digests: &[&[u8]],
    ) -> Result<Vec<([u8; 48], usize)>, StorageFailure> {
        self.stats.select_chunk_lengths_calls += 1;
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        for &d in digests {
            let digest = decode_digest(d)?;
            if seen.insert(digest)
                && let Some(body) = self.chunks.get(&(*scope_key, digest))
            {
                rows.push((digest, body.len()));
            }
        }
        Ok(rows)
    }

    fn insert_objects_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
        digests: &[&[u8]],
        generation: &[u8; 8],
        fence: &[u8; 8],
    ) -> Result<u64, StorageFailure> {
        assert_eq!(paths.len(), digests.len());
        self.stats.insert_objects_calls += 1;
        let mut inserted = 0u64;
        for (&p, &d) in paths.iter().zip(digests.iter()) {
            let digest = decode_digest(d)?;
            if !self.chunks.contains_key(&(*scope_key, digest)) {
                return Err(CORRUPT);
            }
            if let std::collections::btree_map::Entry::Vacant(e) =
                self.objects.entry((*scope_key, p.to_vec()))
            {
                e.insert(MockObjectRow {
                    digest,
                    _generation: *generation,
                    _fence: *fence,
                });
                inserted += 1;
            }
        }
        Ok(inserted)
    }
}

impl ChunkedExportReadClient for MockExportDb {
    fn select_export_parts_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[Vec<u8>],
    ) -> Result<Vec<FetchedExportPartRow>, StorageFailure> {
        self.stats.select_parts_calls += 1;
        let mut rows = Vec::new();
        for p in paths {
            if let Some(obj) = self.objects.get(&(*scope_key, p.clone()))
                && let Some(body) = self.chunks.get(&(*scope_key, obj.digest))
            {
                rows.push((p.clone(), obj.digest.to_vec(), body.clone()));
            }
        }
        if self.reverse_read_rows {
            rows.reverse();
        }
        if let Some(extra) = self.inject_extra_read_row.clone() {
            rows.push(extra);
        }
        Ok(rows)
    }
}

fn manifest_path_for(export_digest: &[u8; 48]) -> StoragePath {
    let p = format!("archive/export/{}", hex::encode(export_digest));
    StoragePath::parse(p.as_bytes()).expect("valid export path")
}

#[test]
fn write_batch_partitioning_respects_byte_budget_row_cap_and_oversized_chunks() {
    let c1 = vec![1u8; 100];
    let c2 = vec![2u8; 100];
    let c3 = vec![3u8; 100];
    let c4 = vec![4u8; 300]; // exceeds byte budget of 250
    let c5 = vec![5u8; 50];
    let unique: Vec<([u8; 48], &[u8])> = [&c1, &c2, &c3, &c4, &c5]
        .iter()
        .map(|c| (sha384(c), c.as_slice()))
        .collect();

    // Byte budget 250, row cap 10 -> [0..2] (200B), [2..3] (100B), [3..4] (300B), [4..5] (50B)
    let by_bytes = partition_chunk_write_batches(&unique, 250, 10);
    assert_eq!(by_bytes, vec![0..2, 2..3, 3..4, 4..5]);

    // Byte budget 10_000, row cap 2 -> [0..2], [2..4], [4..5]
    let by_rows = partition_chunk_write_batches(&unique, 10_000, 2);
    assert_eq!(by_rows, vec![0..2, 2..4, 4..5]);

    // Empty input yields no batches.
    assert!(partition_chunk_write_batches(&[], 250, 2).is_empty());
}

#[test]
fn read_batch_partitioning_respects_byte_budget_and_row_cap() {
    // 128 chunks totaling 128 MiB -> 1 MiB/chunk -> 8 MiB budget -> 8 chunks/batch = 16 batches.
    let r128 = partition_read_batches(
        128,
        128 * 1024 * 1024,
        EXPORT_CHUNK_READ_BATCH_MAX_BYTES,
        EXPORT_CHUNK_READ_BATCH_MAX_ROWS,
    );
    assert_eq!(r128.len(), 16);
    assert_eq!(r128[0], 0..8);
    assert_eq!(r128[15], 120..128);

    // 200 tiny chunks totaling 200 KiB -> capped by row cap 64 -> 4 batches.
    let r_tiny = partition_read_batches(
        200,
        200 * 1024,
        EXPORT_CHUNK_READ_BATCH_MAX_BYTES,
        EXPORT_CHUNK_READ_BATCH_MAX_ROWS,
    );
    assert_eq!(r_tiny, vec![0..64, 64..128, 128..192, 192..200]);

    // Single huge chunk larger than budget still gets 1 batch.
    let r_huge = partition_read_batches(3, 48 * 1024 * 1024, 8 * 1024 * 1024, 64);
    assert_eq!(r_huge, vec![0..1, 1..2, 2..3]);
}

#[test]
fn deduplicate_chunks_preserves_first_seen_order_and_skips_duplicates() {
    let a = b"chunk-alpha".as_slice();
    let b = b"chunk-beta".as_slice();
    let chunks = vec![a, b, a, b, a];
    let digests: Vec<[u8; 48]> = chunks.iter().map(|c| sha384(c)).collect();

    let unique = deduplicate_chunks(&chunks, &digests).expect("dedup succeeds");
    assert_eq!(unique.len(), 2);
    assert_eq!(unique[0], (sha384(a), a));
    assert_eq!(unique[1], (sha384(b), b));

    // Conflicting bytes under same digest fails closed.
    let bad_digests = vec![sha384(a), sha384(a)];
    assert_eq!(deduplicate_chunks(&[a, b], &bad_digests), Err(CORRUPT));
}

#[test]
fn conflict_length_verification_accepts_match_and_rejects_mismatch_or_missing() {
    let a = b"hello".as_slice();
    let b = b"world!".as_slice();
    let expected = vec![(sha384(a), a), (sha384(b), b)];

    assert_eq!(
        verify_chunk_lengths_batch(&expected, vec![(sha384(b), 6), (sha384(a), 5)]),
        Ok(())
    );
    // Wrong stored length.
    assert_eq!(
        verify_chunk_lengths_batch(&expected, vec![(sha384(a), 5), (sha384(b), 999)]),
        Err(CORRUPT)
    );
    // Missing chunk row.
    assert_eq!(
        verify_chunk_lengths_batch(&expected, vec![(sha384(a), 5)]),
        Err(CORRUPT)
    );
    // Duplicate digest row.
    assert_eq!(
        verify_chunk_lengths_batch(&expected, vec![(sha384(a), 5), (sha384(a), 5)]),
        Err(CORRUPT)
    );
}

#[test]
fn out_of_order_reassembly_and_fail_closed_corruption_rejection() {
    let scope_key = sha384(b"test-scope");
    let payload: Vec<u8> = (0..10_000u32).flat_map(|i| i.to_be_bytes()).collect();
    let export_digest = sha384(&payload);
    let chunk_size = 4096usize;
    let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
    let chunk_digests: Vec<[u8; 48]> = chunks.iter().map(|c| sha384(c)).collect();
    let manifest_bytes =
        encode_chunked_export_manifest(payload.len() as u64, export_digest, &chunk_digests)
            .expect("manifest");
    let manifest_digest = sha384(&manifest_bytes);
    let manifest_path = manifest_path_for(&export_digest);
    let manifest = decode_chunked_export_manifest(&manifest_bytes).expect("decode");

    let mut db = MockExportDb::new();
    let inserted = publish_chunked_export_tx(
        &mut db,
        &scope_key,
        &export_digest,
        &manifest_path,
        &chunks,
        &chunk_digests,
        &manifest_bytes,
        manifest_digest,
    )
    .expect("publish");
    assert_eq!(inserted, 1);

    // 1. Out-of-order rows reassemble into exact original bytes.
    db.reverse_read_rows = true;
    let downloaded = read_chunked_export_parts(&mut db, &scope_key, &export_digest, &manifest)
        .expect("out-of-order download");
    assert_eq!(downloaded, payload);

    // 2. Extra row is rejected with CORRUPT.
    db.inject_extra_read_row = Some((b"extra/path".to_vec(), [0xAA; 48].to_vec(), vec![1, 2]));
    assert_eq!(
        read_chunked_export_parts(&mut db, &scope_key, &export_digest, &manifest),
        Err(CORRUPT)
    );
    db.inject_extra_read_row = None;

    // 3. Corrupted chunk body is rejected with CORRUPT.
    let orig_chunk0 = db
        .chunks
        .get(&(scope_key, chunk_digests[0]))
        .expect("chunk 0")
        .clone();
    db.chunks
        .get_mut(&(scope_key, chunk_digests[0]))
        .expect("chunk 0")[0] ^= 0xFF;
    assert_eq!(
        read_chunked_export_parts(&mut db, &scope_key, &export_digest, &manifest),
        Err(CORRUPT)
    );
    db.chunks.insert((scope_key, chunk_digests[0]), orig_chunk0);

    // 4. Missing part object row is rejected with CORRUPT.
    let part3_path = export_part_path(&export_digest, 3)
        .expect("part path")
        .as_bytes();
    db.objects.remove(&(scope_key, part3_path));
    assert_eq!(
        read_chunked_export_parts(&mut db, &scope_key, &export_digest, &manifest),
        Err(CORRUPT)
    );
}

#[test]
fn publish_idempotent_retry_checks_lengths_and_fails_closed_on_corrupted_chunk() {
    let scope_key = sha384(b"retry-scope");
    let mut payload = Vec::with_capacity(64 * 1024);
    // Repeat identical 8 KiB blocks to exercise in-export deduplication too.
    for i in 0..8u8 {
        let block_byte = i % 2;
        payload.extend(std::iter::repeat_n(block_byte, 8192));
    }
    let export_digest = sha384(&payload);
    let chunks: Vec<&[u8]> = payload.chunks(8192).collect();
    let chunk_digests: Vec<[u8; 48]> = chunks.iter().map(|c| sha384(c)).collect();
    let manifest_bytes =
        encode_chunked_export_manifest(payload.len() as u64, export_digest, &chunk_digests)
            .expect("manifest");
    let manifest_digest = sha384(&manifest_bytes);
    let manifest_path = manifest_path_for(&export_digest);

    let mut db = MockExportDb::new();
    let first = publish_chunked_export_tx(
        &mut db,
        &scope_key,
        &export_digest,
        &manifest_path,
        &chunks,
        &chunk_digests,
        &manifest_bytes,
        manifest_digest,
    )
    .expect("first publish");
    assert_eq!(first, 1);
    // Only 2 unique chunks + 1 manifest chunk stored despite 8 part rows.
    assert_eq!(db.chunks.len(), 3);
    assert_eq!(db.objects.len(), 9);
    assert_eq!(db.stats.select_chunk_lengths_calls, 0);

    // Idempotent retry triggers batched length checks and returns inserted == 0.
    db.stats = MockStats::default();
    let retry = publish_chunked_export_tx(
        &mut db,
        &scope_key,
        &export_digest,
        &manifest_path,
        &chunks,
        &chunk_digests,
        &manifest_bytes,
        manifest_digest,
    )
    .expect("idempotent retry");
    assert_eq!(retry, 0);
    // 1 conflict length check for the chunk batch + 1 for the manifest chunk.
    assert_eq!(db.stats.select_chunk_lengths_calls, 2);

    // Truncating an existing stored chunk causes retry to fail closed with CORRUPT.
    db.chunks
        .get_mut(&(scope_key, chunk_digests[0]))
        .expect("chunk 0")
        .pop();
    assert_eq!(
        publish_chunked_export_tx(
            &mut db,
            &scope_key,
            &export_digest,
            &manifest_path,
            &chunks,
            &chunk_digests,
            &manifest_bytes,
            manifest_digest,
        ),
        Err(CORRUPT)
    );
}

#[test]
fn regression_chunked_export_uses_bounded_batched_sql_not_per_chunk_loops() {
    // Verify SQL templates use PostgreSQL array bindings.
    assert!(INSERT_CHUNKS_BATCH_SQL.contains("unnest($2::bytea[],$3::bytea[])"));
    assert!(INSERT_CHUNKS_BATCH_SQL.contains("ON CONFLICT(scope_key,digest) DO NOTHING"));
    assert!(SELECT_CHUNK_LENGTHS_BATCH_SQL.contains("digest=ANY($2::bytea[])"));
    assert!(INSERT_OBJECTS_BATCH_SQL.contains("unnest($2::bytea[],$3::bytea[])"));
    assert!(INSERT_OBJECTS_BATCH_SQL.contains("ON CONFLICT(scope_key,path) DO NOTHING"));
    assert!(SELECT_EXPORT_PARTS_BATCH_SQL.contains("o.path=ANY($2::bytea[])"));

    // 64 distinct 256 KiB chunks = 16 MiB export.
    // Baseline per-chunk loop would run:
    //   publish: 3 * 64 + 3 = 195 statements (65 fences, 65 chunk inserts, 65 object inserts)
    //   read:    64 part SELECTs
    // Batched with 8 MiB budget:
    //   publish: 1 fence + 2 chunk batches + 1 object batch + 1 manifest chunk + 1 manifest object = 6 statements
    //   read:    2 part batch SELECTs
    let scope_key = sha384(b"regression-scope");
    let chunk_count = 64usize;
    let chunk_size = 256 * 1024;
    let mut payload = vec![0u8; chunk_count * chunk_size];
    for i in 0..chunk_count {
        let offset = i * chunk_size;
        payload[offset..offset + 8].copy_from_slice(&(i as u64).to_be_bytes());
    }
    let export_digest = sha384(&payload);
    let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
    let chunk_digests: Vec<[u8; 48]> = chunks.iter().map(|c| sha384(c)).collect();
    let manifest_bytes =
        encode_chunked_export_manifest(payload.len() as u64, export_digest, &chunk_digests)
            .expect("manifest");
    let manifest_digest = sha384(&manifest_bytes);
    let manifest_path = manifest_path_for(&export_digest);
    let manifest = decode_chunked_export_manifest(&manifest_bytes).expect("decode");

    let mut db = MockExportDb::new();
    let inserted = publish_chunked_export_tx(
        &mut db,
        &scope_key,
        &export_digest,
        &manifest_path,
        &chunks,
        &chunk_digests,
        &manifest_bytes,
        manifest_digest,
    )
    .expect("batched publish");
    assert_eq!(inserted, 1);
    assert_eq!(db.stats.fence_calls, 1, "must allocate exactly 1 fence");
    assert_eq!(
        db.stats.insert_chunks_calls, 3,
        "2 unique chunk batches (16 MiB / 8 MiB) + 1 manifest chunk"
    );
    assert_eq!(
        db.stats.insert_objects_calls, 2,
        "1 part object batch (64 <= 256) + 1 manifest object"
    );
    assert_eq!(db.stats.select_chunk_lengths_calls, 0);
    assert_eq!(
        db.stats.write_statements(),
        6,
        "expected 6 batched write statements vs 195 per-chunk statements"
    );

    let downloaded = read_chunked_export_parts(&mut db, &scope_key, &export_digest, &manifest)
        .expect("batched download");
    assert_eq!(downloaded.len(), payload.len());
    assert_eq!(sha384(&downloaded), export_digest);
    assert_eq!(
        db.stats.select_parts_calls, 2,
        "expected 2 batched read SELECTs (16 MiB / 8 MiB) vs 64 per-chunk SELECTs"
    );
}
