//! Versioned, zstd-compressed, CRC32C-checksummed codec and atomic writer for
//! `.ord/commit-graph.cache`.
//!
//! Layout (all multi-byte integers little-endian):
//! - Uncompressed fixed-size header (46 bytes):
//!   - `magic`: `ORDCGR\x00\x01` (8 bytes)
//!   - `repository`: 16-byte repository UUID
//!   - `alg`: `u8` (`0 = Sha384`, `1 = Sha512`)
//!   - `compression_codec`: `u8` (`1 = zstd`)
//!   - `node_count`: `u32`
//!   - `edge_count`: `u32`
//!   - `uncompressed_body_len`: `u64`
//!   - `header_crc32c`: `u32` (CRC32C of the preceding 42 header bytes)
//! - Compressed body: Zstandard frame decoding to exact `uncompressed_body_len`
//!   bytes, containing `node_count` sequential records in topological order:
//!   - `digest`: `alg.len()` bytes
//!   - `generation`: `u64`
//!   - `parent_count`: `u32`
//!   - `parents`: `parent_count * u32` (each `< node_idx`)
//! - Trailer: 4-byte `CRC32C` (`u32 LE`) over all preceding bytes.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use pqvcs_kernel::atomic_rename::rename_with_retry;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::{CommitGraphCache, CommitGraphNode};
use crate::ops_checkpoint_tail::{alg_to_tag, tag_to_alg, take_bytes, take_u32, take_u64, take_u8};
use crate::temp_name::{create_prefixed_temp_file, COMMIT_GRAPH_CACHE_TEMP_PREFIX};

/// File name of the derived commit-graph cache inside `.ord/`.
pub const COMMIT_GRAPH_CACHE_FILE: &str = "commit-graph.cache";

/// Magic header and schema version for `.ord/commit-graph.cache`.
pub(crate) const COMMIT_GRAPH_MAGIC: &[u8; 8] = b"ORDCGR\x00\x01";

/// Compression codec tag for Zstandard-compressed bodies.
const CODEC_ZSTD: u8 = 1;

/// Fast Zstandard compression level balancing size and write latency.
const COMMIT_GRAPH_ZSTD_LEVEL: i32 = 1;

/// Fixed byte length of the uncompressed header including `header_crc32c`.
pub(crate) const HEADER_LEN: usize = 46;

/// Byte length of the CRC32C trailer.
pub(crate) const CRC_TRAILER_LEN: usize = 4;

/// Upper bound on compressed `.ord/commit-graph.cache` file size (64 MiB).
const MAX_COMMIT_GRAPH_BYTES: u64 = 64 * 1024 * 1024;

/// Upper bound on uncompressed `.ord/commit-graph.cache` body size (256 MiB).
const MAX_COMMIT_GRAPH_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

thread_local! {
    static GRAPH_COMPRESSOR: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
    static GRAPH_DECOMPRESSOR: RefCell<Option<zstd::bulk::Decompressor<'static>>> =
        const { RefCell::new(None) };
}

fn compress_body(data: &[u8]) -> Option<Vec<u8>> {
    GRAPH_COMPRESSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let compressor = match guard.as_mut() {
            Some(c) => c,
            None => guard.insert(zstd::bulk::Compressor::new(COMMIT_GRAPH_ZSTD_LEVEL).ok()?),
        };
        compressor.compress(data).ok()
    })
}

fn decompress_body(compressed: &[u8], expected_len: usize) -> Option<Vec<u8>> {
    if expected_len == 0 {
        return compressed.is_empty().then(Vec::new);
    }
    if compressed.is_empty() {
        return None;
    }
    GRAPH_DECOMPRESSOR.with(|slot| {
        let mut guard = slot.borrow_mut();
        let decompressor = match guard.as_mut() {
            Some(d) => d,
            None => guard.insert(zstd::bulk::Decompressor::new().ok()?),
        };
        let decoded = decompressor.decompress(compressed, expected_len).ok()?;
        (decoded.len() == expected_len).then_some(decoded)
    })
}

pub(crate) fn encode_cache(cache: &CommitGraphCache) -> Option<Vec<u8>> {
    let node_count = u32::try_from(cache.nodes.len()).ok()?;
    let edge_count = u32::try_from(cache.parent_edges.len()).ok()?;
    let digest_len = cache.alg.len();

    let per_node_fixed = digest_len.checked_add(12)?;
    let estimated_body = cache
        .nodes
        .len()
        .checked_mul(per_node_fixed)?
        .checked_add(cache.parent_edges.len().checked_mul(4)?)?;
    if u64::try_from(estimated_body).ok()? > MAX_COMMIT_GRAPH_UNCOMPRESSED_BYTES {
        return None;
    }

    let mut body = Vec::with_capacity(estimated_body);
    for (idx, node) in cache.nodes.iter().enumerate() {
        if node.id.alg() != cache.alg {
            return None;
        }
        let start = usize::try_from(node.parents_start).ok()?;
        let len = usize::try_from(node.parents_len).ok()?;
        let end = start.checked_add(len)?;
        let parents = cache.parent_edges.get(start..end)?;
        let idx_u32 = u32::try_from(idx).ok()?;

        body.extend_from_slice(node.id.digest());
        body.extend_from_slice(&node.generation.to_le_bytes());
        body.extend_from_slice(&node.parents_len.to_le_bytes());
        for &p_idx in parents {
            if p_idx >= idx_u32 {
                return None;
            }
            body.extend_from_slice(&p_idx.to_le_bytes());
        }
    }

    let uncompressed_body_len = u64::try_from(body.len()).ok()?;
    if uncompressed_body_len > MAX_COMMIT_GRAPH_UNCOMPRESSED_BYTES {
        return None;
    }
    let compressed = if body.is_empty() {
        Vec::new()
    } else {
        compress_body(&body)?
    };

    let total_len = HEADER_LEN
        .checked_add(compressed.len())?
        .checked_add(CRC_TRAILER_LEN)?;
    if u64::try_from(total_len).ok()? > MAX_COMMIT_GRAPH_BYTES {
        return None;
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(COMMIT_GRAPH_MAGIC);
    out.extend_from_slice(&cache.repository);
    out.push(alg_to_tag(cache.alg));
    out.push(CODEC_ZSTD);
    out.extend_from_slice(&node_count.to_le_bytes());
    out.extend_from_slice(&edge_count.to_le_bytes());
    out.extend_from_slice(&uncompressed_body_len.to_le_bytes());
    let header_crc = pqvcs_kernel::crc32c(&out);
    out.extend_from_slice(&header_crc.to_le_bytes());
    out.extend_from_slice(&compressed);
    let file_crc = pqvcs_kernel::crc32c(&out);
    out.extend_from_slice(&file_crc.to_le_bytes());
    Some(out)
}

pub(crate) fn decode_cache(
    bytes: &[u8],
    expected_repository: [u8; 16],
    expected_alg: HashAlgorithm,
) -> Option<CommitGraphCache> {
    let min_len = HEADER_LEN.checked_add(CRC_TRAILER_LEN)?;
    if bytes.len() < min_len {
        return None;
    }
    let payload_len = bytes.len().checked_sub(CRC_TRAILER_LEN)?;
    let (payload, crc_bytes) = bytes.split_at_checked(payload_len)?;
    let expected_file_crc = u32::from_le_bytes(crc_bytes.try_into().ok()?);
    if pqvcs_kernel::crc32c(payload) != expected_file_crc {
        return None;
    }

    let (header_bytes, compressed_body) = payload.split_at_checked(HEADER_LEN)?;
    let header_body_len = HEADER_LEN.checked_sub(4)?;
    let (header_body, header_crc_bytes) = header_bytes.split_at_checked(header_body_len)?;
    let expected_header_crc = u32::from_le_bytes(header_crc_bytes.try_into().ok()?);
    if pqvcs_kernel::crc32c(header_body) != expected_header_crc {
        return None;
    }

    let mut hdr = header_body;
    let magic = take_bytes(&mut hdr, 8)?;
    if magic != COMMIT_GRAPH_MAGIC {
        return None;
    }
    let repository: [u8; 16] = take_bytes(&mut hdr, 16)?.try_into().ok()?;
    if repository != expected_repository {
        return None;
    }
    let alg = tag_to_alg(take_u8(&mut hdr)?)?;
    if alg != expected_alg {
        return None;
    }
    let codec = take_u8(&mut hdr)?;
    if codec != CODEC_ZSTD {
        return None;
    }
    let node_count = usize::try_from(take_u32(&mut hdr)?).ok()?;
    let edge_count = usize::try_from(take_u32(&mut hdr)?).ok()?;
    let uncompressed_body_len = take_u64(&mut hdr)?;
    if !hdr.is_empty() || uncompressed_body_len > MAX_COMMIT_GRAPH_UNCOMPRESSED_BYTES {
        return None;
    }
    let expected_body_len = usize::try_from(uncompressed_body_len).ok()?;
    let body = decompress_body(compressed_body, expected_body_len)?;

    let mut nodes: Vec<CommitGraphNode> = Vec::new();
    nodes.try_reserve_exact(node_count).ok()?;
    let mut parent_edges: Vec<u32> = Vec::new();
    parent_edges.try_reserve_exact(edge_count).ok()?;
    let mut index: HashMap<ObjectId, u32> = HashMap::new();
    index.try_reserve(node_count).ok()?;

    let mut cursor = body.as_slice();
    let digest_len = alg.len();
    for i in 0..node_count {
        let node_idx = u32::try_from(i).ok()?;
        let digest = take_bytes(&mut cursor, digest_len)?;
        let id = ObjectId::from_digest(alg, digest).ok()?;
        let generation = take_u64(&mut cursor)?;
        let parents_len = take_u32(&mut cursor)?;
        let parents_len_usize = usize::try_from(parents_len).ok()?;
        let parents_start = u32::try_from(parent_edges.len()).ok()?;

        let mut max_parent_gen = 0u64;
        for _ in 0..parents_len_usize {
            let p_idx = take_u32(&mut cursor)?;
            if p_idx >= node_idx {
                return None;
            }
            let p_node = nodes.get(usize::try_from(p_idx).ok()?)?;
            if p_node.generation > max_parent_gen {
                max_parent_gen = p_node.generation;
            }
            parent_edges.push(p_idx);
        }

        let expected_gen = max_parent_gen.checked_add(1)?;
        if generation != expected_gen {
            return None;
        }
        if index.insert(id.clone(), node_idx).is_some() {
            return None;
        }
        nodes.push(CommitGraphNode {
            id,
            generation,
            parents_start,
            parents_len,
        });
    }

    if !cursor.is_empty() || parent_edges.len() != edge_count {
        return None;
    }

    Some(CommitGraphCache {
        repository,
        alg,
        nodes,
        parent_edges,
        index,
        dirty: false,
        loaded_from_disk: true,
    })
}

pub(crate) fn read_cache(
    path: &Path,
    expected_repository: [u8; 16],
    expected_alg: HashAlgorithm,
) -> Option<CommitGraphCache> {
    let Ok(BoundedFile::Bytes(bytes)) = read_bounded(path, MAX_COMMIT_GRAPH_BYTES) else {
        return None;
    };
    decode_cache(&bytes, expected_repository, expected_alg)
}

pub(crate) fn write_cache(dir: &Path, cache: &CommitGraphCache) {
    let Some(encoded) = encode_cache(cache) else {
        return;
    };
    let Ok((temp_path, mut file)) = create_prefixed_temp_file(dir, COMMIT_GRAPH_CACHE_TEMP_PREFIX)
    else {
        return;
    };
    let written = file.write_all(&encoded);
    drop(file);
    let target = dir.join(COMMIT_GRAPH_CACHE_FILE);
    if written.is_err() || rename_with_retry(&temp_path, &target).is_err() {
        let _ = fs::remove_file(&temp_path);
    }
}
