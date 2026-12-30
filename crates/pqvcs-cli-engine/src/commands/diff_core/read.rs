//! Compact and size-bounded blob/manifest readers for `diff_core`.

use pqvcs_kernel::chunk::{open_file, read_file};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::object::{decode_content_slice, has_tag, Blob, Chunk, FileManifest};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;

/// Reads a stored file's verified bytes if its declared length is at most
/// `max_bytes`, returning `Ok(None)` immediately without fetching any content
/// chunks for oversized [`FileManifest`] objects.
pub(crate) fn read_file_if_within_limit(
    store: &dyn ObjectStore,
    id: &ObjectId,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut reader = open_file(store, id)?;
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if reader.total_length() > max_u64 {
        return Ok(None);
    }
    let total_len = usize::try_from(reader.total_length())
        .map_err(|_| KernelError::InvalidParams("file cannot fit in memory"))?;
    let mut out = Vec::new();
    out.try_reserve_exact(total_len)
        .map_err(|_| KernelError::InvalidParams("file cannot fit in memory"))?;
    while let Some(chunk) = reader.next_chunk()? {
        if out.len().saturating_add(chunk.len()) > total_len {
            return Err(KernelError::Integrity(id.clone()).into());
        }
        out.extend_from_slice(chunk);
    }
    if out.len() != total_len {
        return Err(KernelError::Integrity(id.clone()).into());
    }
    Ok(Some(out))
}

/// Reads a stored file into an exact-capacity buffer, streaming chunked
/// manifests one chunk at a time to avoid parallel batch-window spikes and
/// vector doubling on large files.
pub fn read_file_compact(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, CliError> {
    let encoded = store.get(id)?;
    if has_tag(&encoded, Blob::TAG) {
        return Ok(Blob::decode(&encoded).map_err(KernelError::from)?.content);
    }
    if has_tag(&encoded, FileManifest::TAG) {
        let reader = open_file(store, id)?;
        let total_len = usize::try_from(reader.total_length())
            .map_err(|_| KernelError::InvalidParams("file cannot fit in memory"))?;
        drop(reader);
        let manifest = FileManifest::decode(&encoded).map_err(KernelError::from)?;
        let bad = || KernelError::Integrity(id.clone());
        let mut out = Vec::new();
        out.try_reserve_exact(total_len)
            .map_err(|_| KernelError::InvalidParams("file cannot fit in memory"))?;
        let mut total: u64 = 0;
        for (chunk_id, expected_len) in &manifest.chunks {
            let chunk_encoded = store.get(chunk_id)?;
            let content =
                decode_content_slice(&chunk_encoded, Chunk::TAG).map_err(KernelError::from)?;
            if u64::try_from(content.len()).ok() != Some(*expected_len) {
                return Err(bad().into());
            }
            total = total.checked_add(*expected_len).ok_or_else(bad)?;
            if total > manifest.total_length {
                return Err(bad().into());
            }
            out.extend_from_slice(content);
        }
        if total != manifest.total_length {
            return Err(bad().into());
        }
        return Ok(out);
    }
    Ok(read_file(store, id)?)
}
