use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use pqvcs_server_error::StorageFailure;
use pqvcs_server_foundation::storage::StoragePath;

use crate::pool::{DurableTx, PooledClient};
use crate::{
    decode_digest, fresh_fence, sha384, CORRUPT, MAX_EXPORT_BLOB_BYTES, PG_CHUNKED_EXPORT_TAG,
};

/// Maximum aggregate chunk payload bytes per batched `chunks` INSERT statement.
pub(crate) const EXPORT_CHUNK_WRITE_BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of chunk rows per batched `chunks` INSERT statement.
pub(crate) const EXPORT_CHUNK_WRITE_BATCH_MAX_ROWS: usize = 64;
/// Maximum number of part rows per batched `objects` INSERT statement.
pub(crate) const EXPORT_OBJECT_WRITE_BATCH_MAX_ROWS: usize = 256;
/// Maximum estimated payload bytes per batched export part SELECT statement.
pub(crate) const EXPORT_CHUNK_READ_BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of part paths per batched export part SELECT statement.
pub(crate) const EXPORT_CHUNK_READ_BATCH_MAX_ROWS: usize = 64;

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

pub(crate) const SELECT_EXPORT_PARTS_BATCH_SQL: &str = "SELECT o.path,o.digest,c.body \
     FROM pqvcs_hosted_store.objects o \
     JOIN pqvcs_hosted_store.chunks c ON c.scope_key=o.scope_key AND c.digest=o.digest \
     WHERE o.scope_key=$1 AND o.path=ANY($2::bytea[])";

/// Unique chunk digest and borrowed payload slice.
pub(crate) type UniqueChunk<'a> = ([u8; 48], &'a [u8]);
/// Raw row returned by `SELECT_EXPORT_PARTS_BATCH_SQL`: `(path, o.digest, c.body)`.
pub(crate) type FetchedExportPartRow = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Minimal write-side SQL boundary for chunked export transactions so production
/// PostgreSQL execution and unit/regression tests exercise the exact same
/// deduplication, batching, conflict-check, and fencing logic.
pub(crate) trait ChunkedExportWriteTx {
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

    fn insert_objects_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
        digests: &[&[u8]],
        generation: &[u8; 8],
        fence: &[u8; 8],
    ) -> Result<u64, StorageFailure>;
}

/// Minimal read-side SQL boundary for chunked export downloads.
pub(crate) trait ChunkedExportReadClient {
    fn select_export_parts_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[Vec<u8>],
    ) -> Result<Vec<FetchedExportPartRow>, StorageFailure>;
}

impl ChunkedExportWriteTx for DurableTx<'_> {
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

    fn insert_objects_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[&[u8]],
        digests: &[&[u8]],
        generation: &[u8; 8],
        fence: &[u8; 8],
    ) -> Result<u64, StorageFailure> {
        self.execute(
            INSERT_OBJECTS_BATCH_SQL,
            &[
                &&scope_key[..],
                &paths,
                &digests,
                &&generation[..],
                &&fence[..],
            ],
        )
    }
}

impl ChunkedExportReadClient for PooledClient {
    fn select_export_parts_batch(
        &mut self,
        scope_key: &[u8; 48],
        paths: &[Vec<u8>],
    ) -> Result<Vec<FetchedExportPartRow>, StorageFailure> {
        let rows = self.query(SELECT_EXPORT_PARTS_BATCH_SQL, &[&&scope_key[..], &paths])?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push((
                row.get::<_, Vec<u8>>(0),
                row.get::<_, Vec<u8>>(1),
                row.get::<_, Vec<u8>>(2),
            ));
        }
        Ok(out)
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

/// Partitions `0..chunk_count` into contiguous non-empty read batches bounded by
/// both estimated payload bytes (`max_bytes`) and row count (`max_rows`).
pub(crate) fn partition_read_batches(
    chunk_count: usize,
    total_bytes: usize,
    max_bytes: usize,
    max_rows: usize,
) -> Vec<Range<usize>> {
    if chunk_count == 0 {
        return Vec::new();
    }
    let estimated_chunk_bytes = total_bytes.div_ceil(chunk_count).max(1);
    let batch_len = (max_bytes / estimated_chunk_bytes).clamp(1, max_rows.max(1));
    let mut ranges = Vec::with_capacity(chunk_count.div_ceil(batch_len));
    let mut start = 0usize;
    while start < chunk_count {
        let end = start.saturating_add(batch_len).min(chunk_count);
        ranges.push(start..end);
        start = end;
    }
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
fn insert_chunk_batch_checked<T: ChunkedExportWriteTx>(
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

/// Executes the batched chunked-export publish transaction:
/// 1. Deduplicates chunk digests in memory.
/// 2. Allocates a single fence for the entire export transaction.
/// 3. Inserts unique chunks in bounded byte/row batches with batched conflict verification.
/// 4. Inserts part object rows in bounded row batches.
/// 5. Inserts the manifest chunk and manifest object row using the same fence.
///
/// Returns the manifest object insert row count (`0` on conflict, `1` on new insert).
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_chunked_export_tx<T: ChunkedExportWriteTx>(
    tx: &mut T,
    scope_key: &[u8; 48],
    export_digest: &[u8; 48],
    manifest_path: &StoragePath,
    chunks: &[&[u8]],
    chunk_digests: &[[u8; 48]],
    manifest: &[u8],
    manifest_digest: [u8; 48],
) -> Result<u64, StorageFailure> {
    let unique_chunks = deduplicate_chunks(chunks, chunk_digests)?;
    let mut part_paths = Vec::with_capacity(chunks.len());
    for idx in 0..chunks.len() {
        let part_index = u32::try_from(idx).map_err(|_| StorageFailure::BoundsExceeded)?;
        part_paths.push(export_part_path(export_digest, part_index)?.as_bytes());
    }

    let fence = tx.allocate_fence()?;
    let generation_bytes = 0u64.to_be_bytes();
    let fence_bytes = fence.to_be_bytes();

    for range in partition_chunk_write_batches(
        &unique_chunks,
        EXPORT_CHUNK_WRITE_BATCH_MAX_BYTES,
        EXPORT_CHUNK_WRITE_BATCH_MAX_ROWS,
    ) {
        insert_chunk_batch_checked(tx, scope_key, &unique_chunks[range])?;
    }

    let mut obj_start = 0usize;
    while obj_start < part_paths.len() {
        let obj_end = obj_start
            .saturating_add(EXPORT_OBJECT_WRITE_BATCH_MAX_ROWS)
            .min(part_paths.len());
        let path_refs: Vec<&[u8]> = part_paths[obj_start..obj_end]
            .iter()
            .map(Vec::as_slice)
            .collect();
        let digest_refs: Vec<&[u8]> = chunk_digests[obj_start..obj_end]
            .iter()
            .map(|d| d.as_slice())
            .collect();
        tx.insert_objects_batch(
            scope_key,
            &path_refs,
            &digest_refs,
            &generation_bytes,
            &fence_bytes,
        )?;
        obj_start = obj_end;
    }

    insert_chunk_batch_checked(tx, scope_key, &[(manifest_digest, manifest)])?;
    let manifest_path_bytes = manifest_path.as_bytes();
    let inserted = tx.insert_objects_batch(
        scope_key,
        &[manifest_path_bytes.as_slice()],
        &[manifest_digest.as_slice()],
        &generation_bytes,
        &fence_bytes,
    )?;
    if inserted > 1 {
        return Err(CORRUPT);
    }
    Ok(inserted)
}

/// Validates and appends one fetched batch of export parts in strict manifest
/// order, failing closed on any missing, duplicate, extra, digest-mismatched,
/// or oversized part.
pub(crate) fn reassemble_read_batch(
    expected_parts: &[(Vec<u8>, [u8; 48])],
    fetched_rows: Vec<FetchedExportPartRow>,
    total_usize: usize,
    out: &mut Vec<u8>,
) -> Result<(), StorageFailure> {
    if fetched_rows.len() != expected_parts.len() {
        return Err(CORRUPT);
    }
    let mut by_path: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
    for (path, stored_digest, body) in fetched_rows {
        if by_path.insert(path, (stored_digest, body)).is_some() {
            return Err(CORRUPT);
        }
    }
    if by_path.len() != expected_parts.len() {
        return Err(CORRUPT);
    }
    for (expected_path, expected_digest) in expected_parts {
        let Some((stored_digest, part_bytes)) = by_path.remove(expected_path) else {
            return Err(CORRUPT);
        };
        if stored_digest.as_slice() != expected_digest {
            return Err(CORRUPT);
        }
        if sha384(&part_bytes) != *expected_digest {
            return Err(CORRUPT);
        }
        if out.len().saturating_add(part_bytes.len()) > total_usize {
            return Err(CORRUPT);
        }
        out.extend_from_slice(&part_bytes);
    }
    if !by_path.is_empty() {
        return Err(CORRUPT);
    }
    Ok(())
}

/// Fetches all chunked export parts in bounded batches, verifies every part's
/// stored object digest and SHA-384 body digest in strict `0..N` manifest order,
/// and verifies the final byte length and whole-export SHA-384 digest.
pub(crate) fn read_chunked_export_parts<R: ChunkedExportReadClient>(
    reader: &mut R,
    scope_key: &[u8; 48],
    export_digest: &[u8; 48],
    manifest: &ChunkedExportManifest,
) -> Result<Vec<u8>, StorageFailure> {
    if manifest.whole_digest != *export_digest {
        return Err(CORRUPT);
    }
    let total_usize = usize::try_from(manifest.total_len).map_err(|_| CORRUPT)?;
    if total_usize > MAX_EXPORT_BLOB_BYTES {
        return Err(CORRUPT);
    }
    let chunk_count = manifest.chunk_digests.len();
    let mut out = Vec::with_capacity(total_usize);
    let mut seen_indices = BTreeSet::new();
    for range in partition_read_batches(
        chunk_count,
        total_usize,
        EXPORT_CHUNK_READ_BATCH_MAX_BYTES,
        EXPORT_CHUNK_READ_BATCH_MAX_ROWS,
    ) {
        let mut expected_parts = Vec::with_capacity(range.len());
        let mut batch_paths = Vec::with_capacity(range.len());
        for idx in range {
            if !seen_indices.insert(idx) {
                return Err(CORRUPT);
            }
            let part_index = u32::try_from(idx).map_err(|_| CORRUPT)?;
            let path_bytes = export_part_path(export_digest, part_index)?.as_bytes();
            expected_parts.push((path_bytes.clone(), manifest.chunk_digests[idx]));
            batch_paths.push(path_bytes);
        }
        let rows = reader.select_export_parts_batch(scope_key, &batch_paths)?;
        reassemble_read_batch(&expected_parts, rows, total_usize, &mut out)?;
    }
    if seen_indices.len() != chunk_count
        || out.len() != total_usize
        || sha384(&out) != manifest.whole_digest
    {
        return Err(CORRUPT);
    }
    Ok(out)
}

/// Fetches multiple published proof packages in one batched PostgreSQL query,
/// validating every row's stored digest against `sha384(&body)` and returning
/// package bytes in exact caller `paths` order.
///
/// Empty `paths` returns `Ok(Vec::new())` without querying the database.
/// Duplicate `paths` are deduplicated before querying while returning one entry
/// per requested path. Missing paths return `StorageFailure::NotFound`;
/// duplicate, extra, or digest-mismatched rows fail closed with `CORRUPT`.
pub(crate) fn read_published_packages_batch<R: ChunkedExportReadClient>(
    reader: &mut R,
    scope_key: &[u8; 48],
    paths: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>, StorageFailure> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut requested = BTreeSet::new();
    let mut unique_paths = Vec::with_capacity(paths.len());
    for path in paths {
        if requested.insert(path.as_slice()) {
            unique_paths.push(path.clone());
        }
    }
    let rows = reader.select_export_parts_batch(scope_key, &unique_paths)?;
    let mut by_path: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (path, stored_digest, body) in rows {
        if !requested.contains(path.as_slice()) {
            return Err(CORRUPT);
        }
        if stored_digest.as_slice() != sha384(&body) {
            return Err(CORRUPT);
        }
        if by_path.insert(path, body).is_some() {
            return Err(CORRUPT);
        }
    }
    let mut out = Vec::with_capacity(paths.len());
    if unique_paths.len() == paths.len() {
        for path in paths {
            let Some(body) = by_path.remove(path) else {
                return Err(StorageFailure::NotFound);
            };
            out.push(body);
        }
        if !by_path.is_empty() {
            return Err(CORRUPT);
        }
    } else {
        for path in paths {
            let Some(body) = by_path.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            out.push(body.clone());
        }
    }
    Ok(out)
}

pub(crate) fn export_part_path(
    export_digest: &[u8; 48],
    part_index: u32,
) -> Result<StoragePath, StorageFailure> {
    let p = format!(
        "archive/export/{}/part/{part_index:08}",
        hex::encode(export_digest)
    );
    StoragePath::parse(p.as_bytes()).map_err(|_| StorageFailure::InvalidPath)
}

pub(crate) fn encode_chunked_export_manifest(
    total_len: u64,
    whole_digest: [u8; 48],
    chunk_digests: &[[u8; 48]],
) -> Result<Vec<u8>, StorageFailure> {
    let count = u32::try_from(chunk_digests.len()).map_err(|_| StorageFailure::BoundsExceeded)?;
    if count == 0 {
        return Err(StorageFailure::BoundsExceeded);
    }
    let mut out = Vec::with_capacity(
        PG_CHUNKED_EXPORT_TAG.len() + 8 + 48 + 4 + chunk_digests.len().saturating_mul(48),
    );
    out.extend_from_slice(PG_CHUNKED_EXPORT_TAG);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&whole_digest);
    out.extend_from_slice(&count.to_be_bytes());
    for digest in chunk_digests {
        out.extend_from_slice(digest);
    }
    Ok(out)
}

pub(crate) struct ChunkedExportManifest {
    pub(crate) total_len: u64,
    pub(crate) whole_digest: [u8; 48],
    pub(crate) chunk_digests: Vec<[u8; 48]>,
}

pub(crate) fn decode_chunked_export_manifest(
    bytes: &[u8],
) -> Result<ChunkedExportManifest, StorageFailure> {
    let rest = bytes.strip_prefix(PG_CHUNKED_EXPORT_TAG).ok_or(CORRUPT)?;
    if rest.len() < 8 + 48 + 4 {
        return Err(CORRUPT);
    }
    let total_len = u64::from_be_bytes(rest[0..8].try_into().map_err(|_| CORRUPT)?);
    let whole_digest: [u8; 48] = rest[8..56].try_into().map_err(|_| CORRUPT)?;
    let count = u32::from_be_bytes(rest[56..60].try_into().map_err(|_| CORRUPT)?) as usize;
    if count == 0 || rest.len() != 60usize.saturating_add(count.saturating_mul(48)) {
        return Err(CORRUPT);
    }
    let mut chunk_digests = Vec::with_capacity(count);
    for idx in 0..count {
        let start = 60 + idx * 48;
        let digest: [u8; 48] = rest[start..start + 48].try_into().map_err(|_| CORRUPT)?;
        chunk_digests.push(digest);
    }
    Ok(ChunkedExportManifest {
        total_len,
        whole_digest,
        chunk_digests,
    })
}

#[cfg(test)]
mod tests;
