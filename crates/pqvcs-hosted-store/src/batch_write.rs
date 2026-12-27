use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::{CreateExclusiveOutcome, FenceToken};

use crate::pool::DurableTx;
use crate::{decode_digest, fresh_fence, CORRUPT};

/// Expected created object metadata used for post-commit batch verification.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ExpectedBatchObject {
    pub(crate) path_bytes: Vec<u8>,
    pub(crate) digest: [u8; 48],
    pub(crate) fence: FenceToken,
}

/// Maximum aggregate chunk payload bytes per batched `chunks` INSERT statement.
pub(crate) const EXPORT_CHUNK_WRITE_BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of chunk rows per batched `chunks` INSERT statement.
pub(crate) const EXPORT_CHUNK_WRITE_BATCH_MAX_ROWS: usize = 64;
/// Maximum number of rows per batched `objects` INSERT statement.
pub(crate) const EXPORT_OBJECT_WRITE_BATCH_MAX_ROWS: usize = 256;

pub(crate) const INSERT_CHUNKS_BATCH_SQL: &str =
    "INSERT INTO pqvcs_hosted_store.chunks(scope_key,digest,body) \
     SELECT $1,u.digest,u.body \
     FROM unnest($2::bytea[],$3::bytea[]) AS u(digest,body) \
     ON CONFLICT(scope_key,digest) DO NOTHING";

pub(crate) const SELECT_CHUNK_LENGTHS_BATCH_SQL: &str = "SELECT digest,octet_length(body) \
     FROM pqvcs_hosted_store.chunks \
     WHERE scope_key=$1 AND digest=ANY($2::bytea[])";

pub(crate) const INSERT_OBJECTS_BATCH_SQL: &str =
    "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) \
     SELECT $1,u.path,u.digest,$4,$5 \
     FROM unnest($2::bytea[],$3::bytea[]) AS u(path,digest) \
     ON CONFLICT(scope_key,path) DO NOTHING";

pub(crate) const INSERT_OBJECTS_RETURNING_BATCH_SQL: &str =
    "INSERT INTO pqvcs_hosted_store.objects(scope_key,path,digest,generation,fence) \
     SELECT $1,u.path,u.digest,$4,$5 \
     FROM unnest($2::bytea[],$3::bytea[]) AS u(path,digest) \
     ON CONFLICT(scope_key,path) DO NOTHING \
     RETURNING path";

/// Unique chunk digest and borrowed payload slice.
pub(crate) type UniqueChunk<'a> = ([u8; 48], &'a [u8]);

/// Pre-validated item passed into [`create_exclusive_batch_tx`].
pub(crate) struct PreparedExclusiveItem<'a> {
    pub(crate) path_bytes: Vec<u8>,
    pub(crate) digest: [u8; 48],
    pub(crate) bytes: &'a [u8],
}

/// Output of [`create_exclusive_batch_tx`] before commit and post-commit verification.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ExclusiveBatchTxResult {
    pub(crate) outcomes: Vec<CreateExclusiveOutcome>,
    pub(crate) created: Vec<ExpectedBatchObject>,
}

/// Shared chunk-batching and fencing write boundary for PostgreSQL transactions.
pub(crate) trait ChunkBatchWriteTx {
    fn allocate_fence(&mut self) -> Result<u64, StorageFailure>;

    fn insert_chunks_batch(
        &mut self,
        scope_key: &[u8; 48],
        digests: &[&[u8]],
        bodies: &[&[u8]],
    ) -> Result<u64, StorageFailure>;

    fn select_chunk_lengths_batch(
        &mut self,
        scope_key: &[u8; 48],
        digests: &[&[u8]],
    ) -> Result<Vec<([u8; 48], usize)>, StorageFailure>;
}

/// Minimal write-side SQL boundary for `create_exclusive_batch` transactions so
/// production PostgreSQL execution and unit/regression tests exercise the exact
/// same deduplication, batching, conflict-check, fencing, and outcome-mapping logic.
pub(crate) trait ExclusiveBatchWriteTx: ChunkBatchWriteTx {
    fn insert_objects_returning_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
        digests: &[&[u8]],
        generation: &[u8; 8],
        fence: &[u8; 8],
    ) -> Result<Vec<Vec<u8>>, StorageFailure>;
}

impl ChunkBatchWriteTx for DurableTx<'_> {
    fn allocate_fence(&mut self) -> Result<u64, StorageFailure> {
        fresh_fence(self)
    }

    fn insert_chunks_batch(
        &mut self,
        scope_key: &[u8; 48],
        digests: &[&[u8]],
        bodies: &[&[u8]],
    ) -> Result<u64, StorageFailure> {
        self.execute(
            INSERT_CHUNKS_BATCH_SQL,
            &[&&scope_key[..], &digests, &bodies],
        )
    }

    fn select_chunk_lengths_batch(
        &mut self,
        scope_key: &[u8; 48],
        digests: &[&[u8]],
    ) -> Result<Vec<([u8; 48], usize)>, StorageFailure> {
        let rows = self.query(SELECT_CHUNK_LENGTHS_BATCH_SQL, &[&&scope_key[..], &digests])?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let digest = decode_digest(&row.get::<_, Vec<u8>>(0))?;
            let existing_len = usize::try_from(row.get::<_, i32>(1)).map_err(|_| CORRUPT)?;
            out.push((digest, existing_len));
        }
        Ok(out)
    }
}

impl ExclusiveBatchWriteTx for DurableTx<'_> {
    fn insert_objects_returning_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
        digests: &[&[u8]],
        generation: &[u8; 8],
        fence: &[u8; 8],
    ) -> Result<Vec<Vec<u8>>, StorageFailure> {
        let rows = self.query(
            INSERT_OBJECTS_RETURNING_BATCH_SQL,
            &[
                &&scope_key[..],
                &paths,
                &digests,
                &&generation[..],
                &&fence[..],
            ],
        )?;
        let mut created_paths = Vec::with_capacity(rows.len());
        for row in rows {
            created_paths.push(row.get::<_, Vec<u8>>(0));
        }
        Ok(created_paths)
    }
}

/// Deduplicates chunks by digest in first-seen order before sending them to PostgreSQL.
pub(crate) fn deduplicate_chunks<'a>(
    chunks: &[&'a [u8]],
    chunk_digests: &[[u8; 48]],
) -> Result<Vec<UniqueChunk<'a>>, StorageFailure> {
    if chunks.len() != chunk_digests.len() {
        return Err(CORRUPT);
    }
    let mut seen: BTreeMap<[u8; 48], &'a [u8]> = BTreeMap::new();
    let mut unique = Vec::with_capacity(chunks.len());
    for (&chunk, &digest) in chunks.iter().zip(chunk_digests.iter()) {
        if let Some(&prior) = seen.get(&digest) {
            if prior != chunk {
                return Err(CORRUPT);
            }
            continue;
        }
        seen.insert(digest, chunk);
        unique.push((digest, chunk));
    }
    Ok(unique)
}

/// Partitions unique chunks into contiguous non-empty ranges bounded by
/// `max_bytes` and `max_rows`. A single chunk larger than `max_bytes` is placed
/// in its own 1-row batch so progress is always guaranteed.
pub(crate) fn partition_chunk_write_batches(
    unique_chunks: &[([u8; 48], &[u8])],
    max_bytes: usize,
    max_rows: usize,
) -> Vec<Range<usize>> {
    if unique_chunks.is_empty() {
        return Vec::new();
    }
    let row_cap = max_rows.max(1);
    let mut ranges = Vec::new();
    let mut start = 0usize;
    let mut batch_bytes = 0usize;
    let mut batch_rows = 0usize;

    for (idx, (_, body)) in unique_chunks.iter().enumerate() {
        let len = body.len();
        if batch_rows > 0 && (batch_rows >= row_cap || batch_bytes.saturating_add(len) > max_bytes)
        {
            ranges.push(start..idx);
            start = idx;
            batch_bytes = 0;
            batch_rows = 0;
        }
        batch_bytes = batch_bytes.saturating_add(len);
        batch_rows += 1;
    }
    ranges.push(start..unique_chunks.len());
    ranges
}

/// Verifies that every expected chunk in a conflicted batch exists in the
/// returned `(digest, octet_length)` rows with the exact expected byte length.
pub(crate) fn verify_chunk_lengths_batch(
    expected: &[([u8; 48], &[u8])],
    rows: Vec<([u8; 48], usize)>,
) -> Result<(), StorageFailure> {
    if rows.len() != expected.len() {
        return Err(CORRUPT);
    }
    let mut stored_lengths = BTreeMap::new();
    for (digest, len) in rows {
        if stored_lengths.insert(digest, len).is_some() {
            return Err(CORRUPT);
        }
    }
    if stored_lengths.len() != expected.len() {
        return Err(CORRUPT);
    }
    for &(digest, body) in expected {
        if stored_lengths.get(&digest).copied() != Some(body.len()) {
            return Err(CORRUPT);
        }
    }
    Ok(())
}

/// Inserts a batch of unique `(digest, body)` chunks, running one batched
/// length verification query only if PostgreSQL reported a conflict.
pub(crate) fn insert_chunk_batch_checked<T: ChunkBatchWriteTx>(
    tx: &mut T,
    scope_key: &[u8; 48],
    batch: &[([u8; 48], &[u8])],
) -> Result<(), StorageFailure> {
    let digests: Vec<&[u8]> = batch.iter().map(|(d, _)| d.as_slice()).collect();
    let bodies: Vec<&[u8]> = batch.iter().map(|(_, b)| *b).collect();
    let inserted = tx.insert_chunks_batch(scope_key, &digests, &bodies)?;
    let expected_count = u64::try_from(batch.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    if inserted == expected_count {
        return Ok(());
    }
    if inserted > expected_count {
        return Err(CORRUPT);
    }
    let stored_rows = tx.select_chunk_lengths_batch(scope_key, &digests)?;
    verify_chunk_lengths_batch(batch, stored_rows)
}

/// Inserts all unique chunks in bounded byte/row batches with batched conflict
/// length verification.
pub(crate) fn insert_unique_chunks_bounded<T: ChunkBatchWriteTx>(
    tx: &mut T,
    scope_key: &[u8; 48],
    unique_chunks: &[UniqueChunk<'_>],
) -> Result<(), StorageFailure> {
    for range in partition_chunk_write_batches(
        unique_chunks,
        EXPORT_CHUNK_WRITE_BATCH_MAX_BYTES,
        EXPORT_CHUNK_WRITE_BATCH_MAX_ROWS,
    ) {
        insert_chunk_batch_checked(tx, scope_key, &unique_chunks[range])?;
    }
    Ok(())
}

/// Executes the batched `create_exclusive_batch` transaction body:
/// 1. Deduplicates chunk payloads in first-seen order (failing closed on digest/body conflict).
/// 2. Deduplicates candidate object paths in first-seen order so repeated paths in the same
///    input slice deterministically receive [`CreateExclusiveOutcome::AlreadyExists`].
/// 3. Allocates one fence token shared across all objects created in this transaction.
/// 4. Inserts unique chunks in bounded byte/row batches with conditional conflict verification.
/// 5. Inserts unique object rows in bounded row batches via `RETURNING path`.
/// 6. Reconstructs input-ordered outcomes and the list of created objects for post-commit check.
pub(crate) fn create_exclusive_batch_tx<T: ExclusiveBatchWriteTx>(
    tx: &mut T,
    scope_key: &[u8; 48],
    prepared: &[PreparedExclusiveItem<'_>],
) -> Result<ExclusiveBatchTxResult, StorageFailure> {
    if prepared.is_empty() {
        return Ok(ExclusiveBatchTxResult {
            outcomes: Vec::new(),
            created: Vec::new(),
        });
    }

    let chunks: Vec<&[u8]> = prepared.iter().map(|item| item.bytes).collect();
    let chunk_digests: Vec<[u8; 48]> = prepared.iter().map(|item| item.digest).collect();
    let unique_chunks = deduplicate_chunks(&chunks, &chunk_digests)?;

    let mut seen_paths: BTreeSet<&[u8]> = BTreeSet::new();
    let mut unique_objects: Vec<(usize, &[u8], [u8; 48])> = Vec::with_capacity(prepared.len());
    for (idx, item) in prepared.iter().enumerate() {
        if seen_paths.insert(item.path_bytes.as_slice()) {
            unique_objects.push((idx, item.path_bytes.as_slice(), item.digest));
        }
    }

    let fence = tx.allocate_fence()?;
    let generation_bytes = 0u64.to_be_bytes();
    let fence_bytes = fence.to_be_bytes();

    insert_unique_chunks_bounded(tx, scope_key, &unique_chunks)?;

    let mut outcomes = vec![CreateExclusiveOutcome::AlreadyExists; prepared.len()];
    let mut obj_start = 0usize;
    while obj_start < unique_objects.len() {
        let obj_end = obj_start
            .saturating_add(EXPORT_OBJECT_WRITE_BATCH_MAX_ROWS)
            .min(unique_objects.len());
        let batch = &unique_objects[obj_start..obj_end];
        let mut path_to_input_idx: BTreeMap<&[u8], usize> = BTreeMap::new();
        let mut path_refs: Vec<&[u8]> = Vec::with_capacity(batch.len());
        let mut digest_refs: Vec<&[u8]> = Vec::with_capacity(batch.len());
        for (input_idx, path, digest) in batch {
            path_to_input_idx.insert(*path, *input_idx);
            path_refs.push(*path);
            digest_refs.push(digest.as_slice());
        }

        let returned_paths = tx.insert_objects_returning_batch(
            scope_key,
            &path_refs,
            &digest_refs,
            &generation_bytes,
            &fence_bytes,
        )?;
        if returned_paths.len() > batch.len() {
            return Err(CORRUPT);
        }
        for returned_path in &returned_paths {
            let Some(&input_idx) = path_to_input_idx.get(returned_path.as_slice()) else {
                return Err(CORRUPT);
            };
            if outcomes[input_idx] == CreateExclusiveOutcome::Created {
                return Err(CORRUPT);
            }
            outcomes[input_idx] = CreateExclusiveOutcome::Created;
        }
        obj_start = obj_end;
    }

    let mut created = Vec::new();
    for &(input_idx, _, digest) in &unique_objects {
        if outcomes[input_idx] == CreateExclusiveOutcome::Created {
            created.push(ExpectedBatchObject {
                path_bytes: prepared[input_idx].path_bytes.clone(),
                digest,
                fence: FenceToken::new(fence),
            });
        }
    }

    Ok(ExclusiveBatchTxResult { outcomes, created })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha384;

    #[derive(Default)]
    struct MockStats {
        fence_calls: usize,
        insert_chunks_calls: usize,
        select_chunk_lengths_calls: usize,
        insert_objects_calls: usize,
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
        generation: [u8; 8],
        fence: [u8; 8],
    }

    struct MockExclusiveDb {
        chunks: BTreeMap<([u8; 48], [u8; 48]), Vec<u8>>,
        objects: BTreeMap<([u8; 48], Vec<u8>), MockObjectRow>,
        next_fence: u64,
        override_chunk_insert_count: Option<u64>,
        inject_extra_returned_path: Option<Vec<u8>>,
        duplicate_first_returned_path: bool,
        stats: MockStats,
    }

    impl MockExclusiveDb {
        fn new() -> Self {
            Self {
                chunks: BTreeMap::new(),
                objects: BTreeMap::new(),
                next_fence: 1,
                override_chunk_insert_count: None,
                inject_extra_returned_path: None,
                duplicate_first_returned_path: false,
                stats: MockStats::default(),
            }
        }
    }

    impl ChunkBatchWriteTx for MockExclusiveDb {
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
            Ok(self.override_chunk_insert_count.unwrap_or(inserted))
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
    }

    impl ExclusiveBatchWriteTx for MockExclusiveDb {
        fn insert_objects_returning_batch(
            &mut self,
            scope_key: &[u8; 48],
            paths: &[&[u8]],
            digests: &[&[u8]],
            generation: &[u8; 8],
            fence: &[u8; 8],
        ) -> Result<Vec<Vec<u8>>, StorageFailure> {
            assert_eq!(paths.len(), digests.len());
            self.stats.insert_objects_calls += 1;
            let mut returned = Vec::new();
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
                        generation: *generation,
                        fence: *fence,
                    });
                    returned.push(p.to_vec());
                }
            }
            if self.duplicate_first_returned_path
                && let Some(first) = returned.first().cloned()
            {
                returned.push(first);
            }
            if let Some(extra) = self.inject_extra_returned_path.clone() {
                returned.push(extra);
            }
            Ok(returned)
        }
    }

    fn item<'a>(path: &[u8], bytes: &'a [u8]) -> PreparedExclusiveItem<'a> {
        PreparedExclusiveItem {
            path_bytes: path.to_vec(),
            digest: sha384(bytes),
            bytes,
        }
    }

    #[test]
    fn empty_batch_executes_zero_statements() {
        let scope_key = sha384(b"empty-scope");
        let mut db = MockExclusiveDb::new();
        let res = create_exclusive_batch_tx(&mut db, &scope_key, &[]).expect("empty batch");
        assert!(res.outcomes.is_empty());
        assert!(res.created.is_empty());
        assert_eq!(db.stats.write_statements(), 0);
    }

    #[test]
    fn all_new_partial_conflict_and_all_existing_skip_commit_and_verify() {
        let scope_key = sha384(b"mixed-scope");
        let mut db = MockExclusiveDb::new();

        // 1. All-new batch creates all objects under one shared fence.
        let batch1 = [
            item(b"objects/a", b"payload-a"),
            item(b"objects/b", b"payload-b"),
            item(b"objects/c", b"payload-c"),
        ];
        let res1 = create_exclusive_batch_tx(&mut db, &scope_key, &batch1).expect("all new");
        assert_eq!(
            res1.outcomes,
            vec![
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::Created,
            ]
        );
        assert_eq!(res1.created.len(), 3);
        assert!(res1.created.iter().all(|c| c.fence == FenceToken::new(1)));
        assert_eq!(db.stats.write_statements(), 3);
        assert_eq!(db.stats.select_chunk_lengths_calls, 0);

        // 2. Partial conflict: objects/b already exists, objects/d is new.
        db.stats = MockStats::default();
        let batch2 = [
            item(b"objects/b", b"payload-b"),
            item(b"objects/d", b"payload-d"),
        ];
        let res2 = create_exclusive_batch_tx(&mut db, &scope_key, &batch2).expect("partial");
        assert_eq!(
            res2.outcomes,
            vec![
                CreateExclusiveOutcome::AlreadyExists,
                CreateExclusiveOutcome::Created,
            ]
        );
        assert_eq!(res2.created.len(), 1);
        assert_eq!(res2.created[0].path_bytes, b"objects/d");
        assert_eq!(res2.created[0].fence, FenceToken::new(2));
        // 1 chunk conflict length check triggered because payload-b already existed.
        assert_eq!(db.stats.select_chunk_lengths_calls, 1);

        // 3. All-existing batch returns empty `created`, so commit & verification are skipped.
        db.stats = MockStats::default();
        let mut commit_calls = 0usize;
        let mut verify_calls = 0usize;
        let res3 = create_exclusive_batch_tx(&mut db, &scope_key, &batch1).expect("all existing");
        if !res3.created.is_empty() {
            commit_calls += 1;
            verify_calls += 1;
        }
        assert_eq!(
            res3.outcomes,
            vec![
                CreateExclusiveOutcome::AlreadyExists,
                CreateExclusiveOutcome::AlreadyExists,
                CreateExclusiveOutcome::AlreadyExists,
            ]
        );
        assert!(res3.created.is_empty());
        assert_eq!(commit_calls, 0);
        assert_eq!(verify_calls, 0);
        assert_eq!(db.stats.select_chunk_lengths_calls, 1);
    }

    #[test]
    fn duplicate_payloads_and_in_batch_duplicate_paths_are_deterministic() {
        let scope_key = sha384(b"dup-scope");
        let mut db = MockExclusiveDb::new();

        // Shared payload across different paths + repeated path later in the same slice.
        let batch = [
            item(b"objects/1", b"shared-payload"),
            item(b"objects/2", b"shared-payload"),
            item(b"objects/1", b"shared-payload"),
            item(b"objects/3", b"unique-payload"),
            item(b"objects/2", b"other-payload"),
        ];
        let res = create_exclusive_batch_tx(&mut db, &scope_key, &batch).expect("dedup batch");
        assert_eq!(
            res.outcomes,
            vec![
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::AlreadyExists,
                CreateExclusiveOutcome::Created,
                CreateExclusiveOutcome::AlreadyExists,
            ]
        );
        assert_eq!(res.created.len(), 3);
        assert_eq!(res.created[0].path_bytes, b"objects/1");
        assert_eq!(res.created[1].path_bytes, b"objects/2");
        assert_eq!(res.created[2].path_bytes, b"objects/3");
        // Stored object at objects/2 must keep first-seen digest ("shared-payload").
        let stored_obj2 = db
            .objects
            .get(&(scope_key, b"objects/2".to_vec()))
            .expect("obj 2 stored");
        assert_eq!(stored_obj2.digest, sha384(b"shared-payload"));
        assert_eq!(stored_obj2.generation, 0u64.to_be_bytes());
        assert_eq!(stored_obj2.fence, 1u64.to_be_bytes());
        // 3 unique chunks: shared-payload, unique-payload, other-payload.
        assert_eq!(db.chunks.len(), 3);
        assert_eq!(db.stats.write_statements(), 3);
    }

    #[test]
    fn fail_closed_on_corruption_conditions() {
        let scope_key = sha384(b"corrupt-scope");

        // 1. Two input items share a digest with different bytes.
        let mut db = MockExclusiveDb::new();
        let mismatched = [
            PreparedExclusiveItem {
                path_bytes: b"objects/a".to_vec(),
                digest: sha384(b"alpha"),
                bytes: b"alpha",
            },
            PreparedExclusiveItem {
                path_bytes: b"objects/b".to_vec(),
                digest: sha384(b"alpha"),
                bytes: b"bravo",
            },
        ];
        assert_eq!(
            create_exclusive_batch_tx(&mut db, &scope_key, &mismatched),
            Err(CORRUPT)
        );
        assert_eq!(db.stats.write_statements(), 0);

        // 2. Corrupted stored chunk length on conflict fails closed.
        let mut db = MockExclusiveDb::new();
        let initial = [item(b"objects/a", b"payload-alpha")];
        create_exclusive_batch_tx(&mut db, &scope_key, &initial).expect("seed");
        db.chunks
            .get_mut(&(scope_key, sha384(b"payload-alpha")))
            .expect("chunk")
            .pop();
        assert_eq!(
            create_exclusive_batch_tx(&mut db, &scope_key, &initial),
            Err(CORRUPT)
        );

        // 3. Higher chunk row count than submitted fails closed.
        let mut db = MockExclusiveDb::new();
        db.override_chunk_insert_count = Some(2);
        assert_eq!(
            create_exclusive_batch_tx(&mut db, &scope_key, &[item(b"objects/x", b"x")]),
            Err(CORRUPT)
        );

        // 4. Unknown path from RETURNING fails closed.
        let mut db = MockExclusiveDb::new();
        db.inject_extra_returned_path = Some(b"objects/unknown".to_vec());
        assert_eq!(
            create_exclusive_batch_tx(
                &mut db,
                &scope_key,
                &[item(b"objects/x", b"x"), item(b"objects/y", b"y")]
            ),
            Err(CORRUPT)
        );

        // 5. Unknown path even when total count <= submitted batch size fails closed.
        let mut db = MockExclusiveDb::new();
        create_exclusive_batch_tx(&mut db, &scope_key, &[item(b"objects/x", b"x")]).expect("seed");
        db.inject_extra_returned_path = Some(b"objects/unknown".to_vec());
        assert_eq!(
            create_exclusive_batch_tx(
                &mut db,
                &scope_key,
                &[item(b"objects/x", b"x"), item(b"objects/y", b"y")]
            ),
            Err(CORRUPT)
        );

        // 6. Duplicate path from RETURNING fails closed (even when count <= batch size).
        let mut db = MockExclusiveDb::new();
        create_exclusive_batch_tx(&mut db, &scope_key, &[item(b"objects/x", b"x")]).expect("seed");
        db.duplicate_first_returned_path = true;
        assert_eq!(
            create_exclusive_batch_tx(
                &mut db,
                &scope_key,
                &[item(b"objects/x", b"x"), item(b"objects/y", b"y")]
            ),
            Err(CORRUPT)
        );
    }

    #[test]
    fn multi_batch_partitioning_caps_chunks_and_objects() {
        let scope_key = sha384(b"large-scope");
        let mut db = MockExclusiveDb::new();

        // 300 distinct small objects:
        // - 1 fence
        // - ceil(300 / 64) = 5 chunk batches
        // - ceil(300 / 256) = 2 object batches
        // Total = 8 write statements (vs 900 per-item statements).
        let payloads: Vec<Vec<u8>> = (0..300u32)
            .map(|i| format!("payload-{i:04}").into_bytes())
            .collect();
        let items: Vec<PreparedExclusiveItem<'_>> = payloads
            .iter()
            .enumerate()
            .map(|(i, p)| item(format!("objects/{i:04}").as_bytes(), p))
            .collect();

        let res = create_exclusive_batch_tx(&mut db, &scope_key, &items).expect("300 items");
        assert_eq!(res.outcomes.len(), 300);
        assert!(res
            .outcomes
            .iter()
            .all(|o| *o == CreateExclusiveOutcome::Created));
        assert_eq!(res.created.len(), 300);
        assert_eq!(db.stats.fence_calls, 1);
        assert_eq!(db.stats.insert_chunks_calls, 5);
        assert_eq!(db.stats.insert_objects_calls, 2);
        assert_eq!(db.stats.select_chunk_lengths_calls, 0);
        assert_eq!(db.stats.write_statements(), 8);
    }

    #[test]
    fn regression_create_exclusive_batch_uses_three_sql_statements_for_64_objects() {
        // Verify SQL templates use PostgreSQL array bindings and RETURNING path.
        assert!(INSERT_CHUNKS_BATCH_SQL.contains("unnest($2::bytea[],$3::bytea[])"));
        assert!(INSERT_CHUNKS_BATCH_SQL.contains("ON CONFLICT(scope_key,digest) DO NOTHING"));
        assert!(SELECT_CHUNK_LENGTHS_BATCH_SQL.contains("digest=ANY($2::bytea[])"));
        assert!(INSERT_OBJECTS_RETURNING_BATCH_SQL.contains("unnest($2::bytea[],$3::bytea[])"));
        assert!(
            INSERT_OBJECTS_RETURNING_BATCH_SQL.contains("ON CONFLICT(scope_key,path) DO NOTHING")
        );
        assert!(INSERT_OBJECTS_RETURNING_BATCH_SQL.contains("RETURNING path"));

        // 64 distinct 64 KiB objects = 4 MiB total (within 8 MiB and 64-row chunk cap,
        // and within 256-row object cap).
        // Baseline per-item loop: 3 * 64 = 192 write statements (64 chunks + 64 fences + 64 objects).
        // Batched: 1 fence + 1 chunk insert + 1 object insert = 3 write statements.
        let scope_key = sha384(b"regression-exclusive-scope");
        let count = 64usize;
        let payload_size = 64 * 1024;
        let payloads: Vec<Vec<u8>> = (0..count)
            .map(|i| {
                let mut buf = vec![0u8; payload_size];
                buf[0..8].copy_from_slice(&(i as u64).to_be_bytes());
                buf
            })
            .collect();
        let items: Vec<PreparedExclusiveItem<'_>> = payloads
            .iter()
            .enumerate()
            .map(|(i, p)| item(format!("acceptance/obj/{i:04}").as_bytes(), p))
            .collect();

        let baseline_per_item_statements = count * 3;
        assert_eq!(baseline_per_item_statements, 192);

        let mut db = MockExclusiveDb::new();
        let res = create_exclusive_batch_tx(&mut db, &scope_key, &items).expect("batched write");
        assert_eq!(res.outcomes.len(), count);
        assert!(res
            .outcomes
            .iter()
            .all(|o| *o == CreateExclusiveOutcome::Created));
        assert_eq!(res.created.len(), count);
        assert_eq!(db.stats.fence_calls, 1, "must allocate exactly 1 fence");
        assert_eq!(
            db.stats.insert_chunks_calls, 1,
            "64 chunks within 8 MiB must fit in 1 chunk batch"
        );
        assert_eq!(
            db.stats.insert_objects_calls, 1,
            "64 objects <= 256 must fit in 1 object batch"
        );
        assert_eq!(db.stats.select_chunk_lengths_calls, 0);
        assert_eq!(
            db.stats.write_statements(),
            3,
            "expected 3 batched write statements vs {baseline_per_item_statements} per-item statements"
        );
    }
}
