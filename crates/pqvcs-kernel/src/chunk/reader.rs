use std::collections::VecDeque;
use std::fmt;
use std::io;

use crate::encoding::Canonical;
use crate::error::KernelError;
use crate::hash::ObjectId;
use crate::object::{check_object, has_tag, Blob, Chunk, FileManifest, ObjectKind};
use crate::store::ObjectStore;

use super::{
    content_bounds, next_window_len, non_file_object_error, validate_manifest_for_read,
    window_total_bytes, INITIAL_READ_RESERVE_CAP,
};

enum FileReaderState<'a> {
    Blob {
        encoded: Vec<u8>,
        end: usize,
        pos: usize,
    },
    Manifest {
        store: &'a dyn ObjectStore,
        manifest_id: ObjectId,
        manifest: FileManifest,
        next_chunk: usize,
        prefetched: VecDeque<Vec<u8>>,
        prefix_limit: Option<u64>,
        current_encoded: Vec<u8>,
        end: usize,
        pos: usize,
        bytes_read: u64,
    },
}

/// Streams a stored file's verified bytes one [`Blob`] or [`Chunk`] at a time.
///
/// Created by [`open_file`], which validates the [`FileManifest`] upfront with
/// [`check_manifest`](super::check_manifest) before any chunk is fetched. Each
/// chunk is fetched, hash-verified by the store, decoded, and length-checked on
/// demand.
pub struct FileReader<'a> {
    total_length: u64,
    state: FileReaderState<'a>,
}

impl fmt::Debug for FileReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.state {
            FileReaderState::Blob { end, pos, .. } => f
                .debug_struct("FileReader")
                .field("kind", &"Blob")
                .field("total_length", &self.total_length)
                .field("remaining", &end.saturating_sub(*pos))
                .finish(),
            FileReaderState::Manifest {
                manifest_id,
                manifest,
                next_chunk,
                bytes_read,
                ..
            } => f
                .debug_struct("FileReader")
                .field("kind", &"FileManifest")
                .field("manifest_id", manifest_id)
                .field("total_length", &self.total_length)
                .field("next_chunk", next_chunk)
                .field("chunk_count", &manifest.chunks.len())
                .field("bytes_read", bytes_read)
                .finish(),
        }
    }
}

impl FileReader<'_> {
    /// Returns the total declared length of the file in bytes.
    pub fn total_length(&self) -> u64 {
        self.total_length
    }

    /// Ensures the internal buffer holds unread bytes (loading the next chunk
    /// if needed) and returns the remaining unread slice, or `&[]` at EOF.
    fn fill_current(&mut self) -> Result<&[u8], KernelError> {
        match &mut self.state {
            FileReaderState::Blob { encoded, end, pos } => {
                if *pos < *end {
                    Ok(encoded.get(*pos..*end).unwrap_or_default())
                } else {
                    Ok(&[])
                }
            }
            FileReaderState::Manifest {
                store,
                manifest_id,
                manifest,
                next_chunk,
                prefetched,
                prefix_limit,
                current_encoded,
                end,
                pos,
                bytes_read,
            } => {
                if *pos < *end {
                    return Ok(current_encoded.get(*pos..*end).unwrap_or_default());
                }
                let bad = || KernelError::Integrity(manifest_id.clone());
                let Some((chunk_id, expected_len)) = manifest.chunks.get(*next_chunk) else {
                    if *bytes_read == manifest.total_length {
                        return Ok(&[]);
                    }
                    return Err(bad());
                };
                let encoded = if let Some(cached) = prefetched.pop_front() {
                    cached
                } else if *next_chunk == 0 {
                    store.get(chunk_id)?
                } else {
                    let remaining = manifest.chunks.get(*next_chunk..).unwrap_or_default();
                    let bounded = match *prefix_limit {
                        Some(limit) => {
                            let need = limit.saturating_sub(*bytes_read);
                            let mut cover: u64 = 0;
                            let mut count: usize = 0;
                            for (_, len) in remaining {
                                cover = cover.saturating_add(*len);
                                count = count.saturating_add(1);
                                if cover >= need {
                                    break;
                                }
                            }
                            remaining.get(..count).unwrap_or_default()
                        }
                        None => remaining,
                    };
                    let take = next_window_len(bounded, |(_, len)| *len);
                    let Some(window) = bounded.get(..take) else {
                        return Err(bad());
                    };
                    let ids: Vec<&ObjectId> = window.iter().map(|(cid, _)| cid).collect();
                    let window_bytes = window_total_bytes(window);
                    let fetched = store.get_batch_with_bytes(&ids, window_bytes)?;
                    if fetched.len() != window.len() {
                        return Err(bad());
                    }
                    let mut queue = VecDeque::from(fetched);
                    let Some(first) = queue.pop_front() else {
                        return Err(bad());
                    };
                    *prefetched = queue;
                    first
                };
                let (start, payload_end) = content_bounds(&encoded, Chunk::TAG)?;
                let content_len = payload_end.saturating_sub(start);
                if u64::try_from(content_len).ok() != Some(*expected_len) {
                    return Err(bad());
                }
                let new_total = bytes_read.checked_add(*expected_len).ok_or_else(bad)?;
                if new_total > manifest.total_length {
                    return Err(bad());
                }
                *bytes_read = new_total;
                *next_chunk = next_chunk.checked_add(1).ok_or_else(bad)?;
                *current_encoded = encoded;
                *pos = start;
                *end = payload_end;
                Ok(current_encoded.get(*pos..*end).unwrap_or_default())
            }
        }
    }

    fn advance(&mut self, n: usize) {
        match &mut self.state {
            FileReaderState::Blob { pos, .. } | FileReaderState::Manifest { pos, .. } => {
                *pos = pos.saturating_add(n);
            }
        }
    }

    fn remaining_hint(&self) -> usize {
        match &self.state {
            FileReaderState::Blob { end, pos, .. } => end.saturating_sub(*pos),
            FileReaderState::Manifest {
                bytes_read,
                end,
                pos,
                ..
            } => {
                let unread_in_current = u64::try_from(end.saturating_sub(*pos)).unwrap_or(0);
                let consumed = bytes_read.saturating_sub(unread_in_current);
                usize::try_from(self.total_length.saturating_sub(consumed)).unwrap_or(usize::MAX)
            }
        }
    }

    fn read_prefix_inner(&mut self, max_bytes: usize) -> Result<Vec<u8>, KernelError> {
        let reserve = self
            .remaining_hint()
            .min(max_bytes)
            .min(INITIAL_READ_RESERVE_CAP);
        let mut out = Vec::new();
        out.try_reserve(reserve).map_err(|_| {
            KernelError::Io(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "allocation failed while reading file prefix",
            ))
        })?;
        while out.len() < max_bytes {
            let available = self.fill_current()?;
            if available.is_empty() {
                break;
            }
            let need = max_bytes.saturating_sub(out.len());
            let take = available.len().min(need);
            if let Some(slice) = available.get(..take) {
                out.extend_from_slice(slice);
            }
            self.advance(take);
        }
        Ok(out)
    }

    /// Reads at most `max_bytes` unread bytes from the current position without
    /// discarding unread bytes remaining in the active blob or chunk, and
    /// without prefetching chunks beyond the requested prefix.
    pub fn read_prefix(&mut self, max_bytes: usize) -> Result<Vec<u8>, KernelError> {
        if max_bytes == 0 {
            return Ok(Vec::new());
        }
        let prev_limit = match &mut self.state {
            FileReaderState::Blob { .. } => None,
            FileReaderState::Manifest {
                prefix_limit,
                bytes_read,
                end,
                pos,
                ..
            } => {
                let unread = u64::try_from(end.saturating_sub(*pos)).unwrap_or(0);
                let consumed = bytes_read.saturating_sub(unread);
                let new_limit =
                    consumed.saturating_add(u64::try_from(max_bytes).unwrap_or(u64::MAX));
                prefix_limit.replace(new_limit)
            }
        };
        let result = self.read_prefix_inner(max_bytes);
        if let FileReaderState::Manifest { prefix_limit, .. } = &mut self.state {
            *prefix_limit = prev_limit;
        }
        result
    }

    /// Appends all remaining unread bytes from this reader into `out`,
    /// preserving any [`KernelError`] from chunk fetching or verification.
    pub fn read_remaining_into(&mut self, out: &mut Vec<u8>) -> Result<(), KernelError> {
        let remaining_hint = self.remaining_hint();
        if remaining_hint > 0 {
            let reserve = remaining_hint.min(INITIAL_READ_RESERVE_CAP);
            out.try_reserve(reserve).map_err(|_| {
                KernelError::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "allocation failed while reading file",
                ))
            })?;
        }
        while let Some(chunk) = self.next_chunk()? {
            out.try_reserve(chunk.len()).map_err(|_| {
                KernelError::Io(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "allocation failed while reading file",
                ))
            })?;
            out.extend_from_slice(chunk);
        }
        Ok(())
    }

    /// Returns the next verified chunk's bytes (or the remaining unread bytes
    /// of the current chunk / blob), consuming it, or `Ok(None)` at EOF.
    pub fn next_chunk(&mut self) -> Result<Option<&[u8]>, KernelError> {
        if self.fill_current()?.is_empty() {
            return Ok(None);
        }
        match &mut self.state {
            FileReaderState::Blob { encoded, end, pos } => {
                let start = *pos;
                *pos = *end;
                Ok(encoded.get(start..*end))
            }
            FileReaderState::Manifest {
                current_encoded,
                end,
                pos,
                ..
            } => {
                let start = *pos;
                *pos = *end;
                Ok(current_encoded.get(start..*end))
            }
        }
    }
}

impl io::Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let available = self.fill_current().map_err(|err| match err {
            KernelError::Io(io_err) => io_err,
            other => io::Error::other(other),
        })?;
        if available.is_empty() {
            return Ok(0);
        }
        let n = available.len().min(buf.len());
        if let (Some(src), Some(dst)) = (available.get(..n), buf.get_mut(..n)) {
            dst.copy_from_slice(src);
        }
        self.advance(n);
        Ok(n)
    }
}

/// Opens a stored file for chunk-by-chunk streaming reads from an already-fetched
/// canonical root object (`Blob` or `FileManifest`), reading manifest chunks from
/// `store` on demand.
///
/// Validates a [`FileManifest`] upfront with
/// [`check_manifest`](super::check_manifest) and declared length checks before
/// any chunk is fetched.
pub fn open_file_from_encoded<'a>(
    store: &'a dyn ObjectStore,
    id: &ObjectId,
    encoded: Vec<u8>,
) -> Result<FileReader<'a>, KernelError> {
    let open_blob = |encoded: Vec<u8>| -> Result<FileReader<'a>, KernelError> {
        let (start, end) = content_bounds(&encoded, Blob::TAG)?;
        let total_length = u64::try_from(end.saturating_sub(start))
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        Ok(FileReader {
            total_length,
            state: FileReaderState::Blob {
                encoded,
                end,
                pos: start,
            },
        })
    };
    let open_manifest = |encoded: &[u8]| -> Result<FileReader<'a>, KernelError> {
        let manifest = FileManifest::decode(encoded)?;
        validate_manifest_for_read(id, &manifest)?;
        let total_length = manifest.total_length;
        Ok(FileReader {
            total_length,
            state: FileReaderState::Manifest {
                store,
                manifest_id: id.clone(),
                manifest,
                next_chunk: 0,
                prefetched: VecDeque::new(),
                prefix_limit: None,
                current_encoded: Vec::new(),
                end: 0,
                pos: 0,
                bytes_read: 0,
            },
        })
    };
    if has_tag(&encoded, Blob::TAG) {
        return open_blob(encoded);
    }
    if has_tag(&encoded, FileManifest::TAG) {
        return open_manifest(&encoded);
    }
    match check_object(&encoded)? {
        ObjectKind::Blob => open_blob(encoded),
        ObjectKind::FileManifest => open_manifest(&encoded),
        other => Err(non_file_object_error(other)),
    }
}

/// Opens a stored file for chunk-by-chunk streaming reads.
///
/// Validates a [`FileManifest`] upfront with
/// [`check_manifest`](super::check_manifest) and declared length checks before
/// any chunk is fetched. Each chunk is fetched, hash-verified, and decoded on
/// demand as the caller reads from the returned [`FileReader`].
pub fn open_file<'a>(
    store: &'a dyn ObjectStore,
    id: &ObjectId,
) -> Result<FileReader<'a>, KernelError> {
    let encoded = store.get(id)?;
    open_file_from_encoded(store, id, encoded)
}

/// Reads at most `max_bytes` leading bytes of a stored file without fetching
/// chunks beyond the requested prefix.
pub fn read_file_prefix(
    store: &dyn ObjectStore,
    id: &ObjectId,
    max_bytes: usize,
) -> Result<Vec<u8>, KernelError> {
    let mut reader = open_file(store, id)?;
    reader.read_prefix(max_bytes)
}
