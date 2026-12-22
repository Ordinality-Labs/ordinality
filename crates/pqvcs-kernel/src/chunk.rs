//! Content-defined chunking of large files with FastCDC (Requirement 4).
//!
//! Files of at least [`CHUNK_THRESHOLD`] bytes are split with the `fastcdc`
//! crate's `v2020` algorithm (gear seed 0) into [`Chunk`] objects, and a
//! [`FileManifest`] lists them. Smaller files are stored as one [`Blob`].
//! The file's Object_ID is the blob's or the manifest's (Requirement 4.5).
//!
//! Chunk boundaries are part of the format, so `fastcdc` is pinned exactly and
//! a golden vector (`vectors/chunking/`) pins the boundaries for a fixed input.

use std::fmt;
use std::io::{self, Read as _};

use fastcdc::v2020::{self, FastCDC, Normalization, StreamCDC};

use crate::encoding::{Canonical, DomainTag, Encoder};
use crate::error::KernelError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::object::{check_object, decode_content_borrowed, Blob, Chunk, FileManifest, ObjectKind};
use crate::store::ObjectStore;

/// Files of this many bytes or more are chunked (Requirement 4.1, 4.2).
pub const CHUNK_THRESHOLD: u64 = 1 << 20;

/// The chunker ID recorded in every File_Manifest this kernel writes.
pub const CHUNKER_ID: &str = "fastcdc-2020";

/// FastCDC parameters, recorded in every File_Manifest (Requirement 4.8).
///
/// A manifest read from storage may hold any values; [`validate`](Self::validate)
/// says whether this kernel can chunk with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkerParams {
    /// Minimum chunk size in bytes.
    pub min: u32,
    /// Average (target) chunk size in bytes.
    pub avg: u32,
    /// Maximum chunk size in bytes.
    pub max: u32,
    /// FastCDC normalization level, 0 to 3.
    pub normalization: u8,
}

impl Default for ChunkerParams {
    /// 64 KiB minimum, 256 KiB average, 1 MiB maximum, normalization level 1 (Requirement 4.1).
    fn default() -> Self {
        Self {
            min: 64 << 10,
            avg: 256 << 10,
            max: 1 << 20,
            normalization: 1,
        }
    }
}

impl ChunkerParams {
    /// Checks `min <= avg <= max`, the `fastcdc` v2020 limits for each size,
    /// that each size is even, and that the level is 0 to 3.
    pub fn validate(&self) -> Result<(), KernelError> {
        let in_range =
            |v: u32, lo: usize, hi: usize| usize::try_from(v).is_ok_and(|v| (lo..=hi).contains(&v));
        if !in_range(self.min, v2020::MINIMUM_MIN, v2020::MINIMUM_MAX) {
            return Err(KernelError::InvalidParams(
                "chunker min outside 64 B to 1 MiB",
            ));
        }
        if !in_range(self.avg, v2020::AVERAGE_MIN, v2020::AVERAGE_MAX) {
            return Err(KernelError::InvalidParams(
                "chunker avg outside 256 B to 4 MiB",
            ));
        }
        if !in_range(self.max, v2020::MAXIMUM_MIN, v2020::MAXIMUM_MAX) {
            return Err(KernelError::InvalidParams(
                "chunker max outside 1 KiB to 16 MiB",
            ));
        }
        if ![self.min, self.avg, self.max]
            .iter()
            .all(|v| v.is_multiple_of(2))
        {
            return Err(KernelError::InvalidParams("chunker sizes must be even"));
        }
        if !(self.min <= self.avg && self.avg <= self.max) {
            return Err(KernelError::InvalidParams(
                "chunker sizes must satisfy min <= avg <= max",
            ));
        }
        self.level().map(|_| ())
    }

    fn level(&self) -> Result<Normalization, KernelError> {
        match self.normalization {
            0 => Ok(Normalization::Level0),
            1 => Ok(Normalization::Level1),
            2 => Ok(Normalization::Level2),
            3 => Ok(Normalization::Level3),
            _ => Err(KernelError::InvalidParams(
                "chunker normalization level must be 0 to 3",
            )),
        }
    }
}

/// Encodes `content` as a [`Chunk`] without copying it into a `Chunk` first.
fn encode_chunk(content: &[u8]) -> Result<Vec<u8>, KernelError> {
    let mut e = Encoder::new(DomainTag::CHUNK);
    e.bytes(content);
    e.finish()
}

/// Stores encoded bytes and checks the store named them with `alg`.
fn put_with(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    encoded: &[u8],
) -> Result<ObjectId, KernelError> {
    let id = store.put(encoded)?;
    if id.alg() == alg {
        Ok(id)
    } else {
        Err(KernelError::InvalidParams(
            "the store's hash algorithm differs from the one requested",
        ))
    }
}

/// Stores a file and returns its Object_ID.
///
/// Under [`CHUNK_THRESHOLD`] bytes the file is one [`Blob`] (Requirement 4.2).
/// Otherwise it is split with FastCDC under `params` into [`Chunk`]s and a
/// [`FileManifest`] recording the chunker ID, `params` and each chunk's
/// Object_ID and length; the manifest's Object_ID is returned (Requirements
/// 4.1, 4.4, 4.5, 4.8). `params` are validated in both cases.
pub fn store_file(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    data: &[u8],
    params: &ChunkerParams,
) -> Result<ObjectId, KernelError> {
    params.validate()?;
    let level = params.level()?;
    let total_length = u64::try_from(data.len())
        .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
    if total_length < CHUNK_THRESHOLD {
        let mut e = Encoder::new(Blob::TAG);
        e.bytes(data);
        return put_with(store, alg, &e.finish()?);
    }
    // validate() checked every size fits the crate's usize limits.
    let size = |v: u32| usize::try_from(v).map_err(|_| KernelError::InvalidParams("chunker size"));
    let cdc = FastCDC::with_level(
        data,
        size(params.min)?,
        size(params.avg)?,
        size(params.max)?,
        level,
    );
    let mut chunks = Vec::new();
    for c in cdc {
        let end = c
            .offset
            .checked_add(c.length)
            .ok_or(KernelError::InvalidParams("chunk past end of file"))?;
        let content = data
            .get(c.offset..end)
            .ok_or(KernelError::InvalidParams("chunk past end of file"))?;
        let id = put_with(store, alg, &encode_chunk(content)?)?;
        let len = u64::try_from(c.length)
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        chunks.push((id, len));
    }
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: *params,
        total_length,
        chunks,
    };
    put_with(store, alg, &manifest.encode()?)
}

/// Reads up to `limit` bytes from `reader` into a newly allocated buffer,
/// retrying on [`io::ErrorKind::Interrupted`] and handling short reads.
fn read_up_to<R: io::Read>(reader: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    const READ_STEP: usize = 64 << 10;
    let mut out = Vec::new();
    let mut scratch = [0u8; 8192];
    while out.len() < limit {
        let remaining = limit.saturating_sub(out.len());
        let to_read = remaining.min(scratch.len());
        let Some(dst) = scratch.get_mut(..to_read) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(got) = dst.get(..n) {
                    if out.capacity() == out.len() {
                        let grow = remaining.min(READ_STEP);
                        out.reserve(grow.max(n));
                    }
                    out.extend_from_slice(got);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Retries `io::Read::read` when the underlying reader returns `Interrupted`,
/// since `fastcdc::v2020::StreamCDC` surfaces `EINTR` as an I/O error.
struct RetryInterrupted<R>(R);

impl<R: io::Read> io::Read for RetryInterrupted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.0.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}

/// Streams a file from `reader` into `store` and returns its Object_ID and
/// total byte length.
///
/// Buffers at most [`CHUNK_THRESHOLD`] (1 MiB) bytes to decide between storing
/// one [`Blob`] (for files strictly under [`CHUNK_THRESHOLD`]) and streaming
/// [`Chunk`] objects through [`StreamCDC`] followed by a [`FileManifest`].
/// Produces bit-identical chunk boundaries, manifests, and Object_IDs as
/// [`store_file`].
pub fn store_file_reader<R: io::Read>(
    store: &dyn ObjectStore,
    alg: HashAlgorithm,
    mut reader: R,
    params: &ChunkerParams,
) -> Result<(ObjectId, u64), KernelError> {
    params.validate()?;
    let level = params.level()?;
    let threshold = usize::try_from(CHUNK_THRESHOLD)
        .map_err(|_| KernelError::InvalidParams("chunk threshold does not fit in usize"))?;
    let prefix = read_up_to(&mut reader, threshold)?;
    if prefix.len() < threshold {
        let total_length = u64::try_from(prefix.len())
            .map_err(|_| KernelError::InvalidParams("file longer than u64::MAX bytes"))?;
        let mut e = Encoder::new(Blob::TAG);
        e.bytes(&prefix);
        let id = put_with(store, alg, &e.finish()?)?;
        return Ok((id, total_length));
    }
    let size = |v: u32| usize::try_from(v).map_err(|_| KernelError::InvalidParams("chunker size"));
    let chained = io::Cursor::new(prefix).chain(RetryInterrupted(reader));
    let cdc = StreamCDC::with_level(
        chained,
        size(params.min)?,
        size(params.avg)?,
        size(params.max)?,
        level,
    );
    let mut chunks = Vec::new();
    let mut total_length: u64 = 0;
    for chunk_res in cdc {
        let c = chunk_res.map_err(|e| KernelError::Io(io::Error::from(e)))?;
        let id = put_with(store, alg, &encode_chunk(&c.data)?)?;
        let len = u64::try_from(c.length)
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        total_length = total_length
            .checked_add(len)
            .ok_or(KernelError::InvalidParams(
                "file longer than u64::MAX bytes",
            ))?;
        chunks.push((id, len));
    }
    let manifest = FileManifest {
        chunker_id: CHUNKER_ID.to_owned(),
        params: *params,
        total_length,
        chunks,
    };
    let id = put_with(store, alg, &manifest.encode()?)?;
    Ok((id, total_length))
}

/// Checks the parts of a File_Manifest that need no chunk (Requirement 4.9),
/// so that one file has one manifest form a reader accepts:
///
/// - the chunker ID is [`CHUNKER_ID`] and the parameters pass
///   [`ChunkerParams::validate`];
/// - the total length is at least [`CHUNK_THRESHOLD`] (a smaller file is a blob);
/// - every chunk length is greater than zero;
/// - the chunk count is at most `floor(total_length / params.min) + 1`
///   (allowing one final FastCDC chunk shorter than `params.min`).
///
/// Any failure is [`KernelError::InvalidParams`]. The decoder accepts such
/// manifests, so stored objects keep decoding; reading refuses them.
///
/// shortcut: the boundaries are not re-derived with FastCDC, so a manifest
/// with valid parameters but other boundaries still reads (decisions log,
/// Dec 6, 2026); add a re-chunk in `read_file` if canonical boundaries become
/// required.
fn check_manifest(manifest: &FileManifest) -> Result<(), KernelError> {
    if manifest.chunker_id != CHUNKER_ID {
        return Err(KernelError::InvalidParams(
            "manifest names an unknown chunker",
        ));
    }
    manifest.params.validate()?;
    if manifest.total_length < CHUNK_THRESHOLD {
        return Err(KernelError::InvalidParams(
            "manifest for a file under 1 MiB, which must be a blob",
        ));
    }
    if manifest.chunks.iter().any(|(_, len)| *len == 0) {
        return Err(KernelError::InvalidParams("manifest lists an empty chunk"));
    }
    // One final FastCDC chunk may be shorter than the minimum.
    let max_chunks = manifest
        .total_length
        .div_euclid(u64::from(manifest.params.min))
        .saturating_add(1);
    if u64::try_from(manifest.chunks.len()).map_or(true, |n| n > max_chunks) {
        return Err(KernelError::InvalidParams(
            "too many chunks for file length",
        ));
    }
    Ok(())
}

/// Checks that every declared chunk length is at most `manifest.params.max`
/// and that the declared lengths sum to `manifest.total_length` without `u64`
/// overflow.
fn check_manifest_chunk_lengths(
    manifest: &FileManifest,
    mut on_error: impl FnMut(&'static str) -> KernelError,
) -> Result<(), KernelError> {
    let max = u64::from(manifest.params.max);
    let declared = manifest.chunks.iter().try_fold(0_u64, |total, (_, len)| {
        if *len > max {
            return Err(on_error("manifest lists a chunk longer than params.max"));
        }
        total
            .checked_add(*len)
            .ok_or_else(|| on_error("manifest chunk lengths overflow u64"))
    })?;
    if declared != manifest.total_length {
        return Err(on_error(
            "manifest chunk lengths do not sum to total_length",
        ));
    }
    Ok(())
}

/// Checks a decoded manifest's metadata and declared chunk lengths upfront
/// before any chunk is fetched.
fn validate_manifest_for_read(id: &ObjectId, manifest: &FileManifest) -> Result<(), KernelError> {
    check_manifest(manifest)?;
    let bad = || KernelError::Integrity(id.clone());
    check_manifest_chunk_lengths(manifest, |_| bad())
}

/// Decodes a `Blob` or `Chunk` without copying its payload, returning the
/// `(start, end)` byte offsets of the payload inside `encoded`.
fn content_bounds(encoded: &[u8], tag: DomainTag) -> Result<(usize, usize), KernelError> {
    let content = decode_content_borrowed(encoded, tag)?;
    let start = encoded
        .len()
        .checked_sub(content.len())
        .ok_or(KernelError::InvalidParams("decoded payload exceeds input"))?;
    Ok((start, encoded.len()))
}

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
        current_encoded: Vec<u8>,
        end: usize,
        pos: usize,
        bytes_read: u64,
    },
}

/// Streams a stored file's verified bytes one [`Blob`] or [`Chunk`] at a time.
///
/// Created by [`open_file`], which validates the [`FileManifest`] upfront with
/// [`check_manifest`] before any chunk is fetched. Each chunk is fetched,
/// hash-verified by the store, decoded, and length-checked on demand.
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
                let encoded = store.get(chunk_id)?;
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
        match &mut self.state {
            FileReaderState::Blob { pos, .. } | FileReaderState::Manifest { pos, .. } => {
                *pos = pos.saturating_add(n);
            }
        }
        Ok(n)
    }
}

/// Opens a stored file for chunk-by-chunk streaming reads.
///
/// Validates a [`FileManifest`] upfront with [`check_manifest`] and declared
/// length checks before any chunk is fetched. Each chunk is fetched,
/// hash-verified, and decoded on demand as the caller reads from the returned
/// [`FileReader`].
pub fn open_file<'a>(
    store: &'a dyn ObjectStore,
    id: &ObjectId,
) -> Result<FileReader<'a>, KernelError> {
    let encoded = store.get(id)?;
    match check_object(&encoded)? {
        ObjectKind::Blob => {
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
        }
        ObjectKind::Chunk => Err(KernelError::InvalidParams("object is a chunk, not a file")),
        ObjectKind::Tree | ObjectKind::Change | ObjectKind::View | ObjectKind::Conflict => Err(
            KernelError::InvalidParams("object is a history object, not a file"),
        ),
        ObjectKind::GitCommit | ObjectKind::GitSync | ObjectKind::GitLink => Err(
            KernelError::InvalidParams("object is a Git bridge object, not a file"),
        ),
        ObjectKind::AgentChangeWarrant => Err(KernelError::InvalidParams(
            "object is a proof object, not a file",
        )),
        ObjectKind::FileManifest => {
            let manifest = FileManifest::decode(&encoded)?;
            validate_manifest_for_read(id, &manifest)?;
            let total_length = manifest.total_length;
            Ok(FileReader {
                total_length,
                state: FileReaderState::Manifest {
                    store,
                    manifest_id: id.clone(),
                    manifest,
                    next_chunk: 0,
                    current_encoded: Vec::new(),
                    end: 0,
                    pos: 0,
                    bytes_read: 0,
                },
            })
        }
    }
}

/// Streams a stored file's verified bytes directly into `writer`, one chunk at
/// a time, and returns the total number of bytes written.
pub fn read_file_to_writer<W: io::Write>(
    store: &dyn ObjectStore,
    id: &ObjectId,
    writer: &mut W,
) -> Result<u64, KernelError> {
    let mut reader = open_file(store, id)?;
    let mut total: u64 = 0;
    while let Some(chunk) = reader.next_chunk()? {
        writer.write_all(chunk)?;
        let len = u64::try_from(chunk.len())
            .map_err(|_| KernelError::InvalidParams("chunk longer than u64::MAX bytes"))?;
        total = total
            .checked_add(len)
            .ok_or_else(|| KernelError::Integrity(id.clone()))?;
    }
    Ok(total)
}

/// Reads at most `max_bytes` leading bytes of a stored file without fetching
/// chunks beyond the requested prefix.
pub fn read_file_prefix(
    store: &dyn ObjectStore,
    id: &ObjectId,
    max_bytes: usize,
) -> Result<Vec<u8>, KernelError> {
    let mut reader = open_file(store, id)?;
    if max_bytes == 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    while out.len() < max_bytes {
        let Some(chunk) = reader.next_chunk()? else {
            break;
        };
        let need = max_bytes.saturating_sub(out.len());
        let take = chunk.len().min(need);
        if let Some(slice) = chunk.get(..take) {
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

/// Reads a file stored by [`store_file`] and returns its bytes (Requirement 4.6).
///
/// A manifest is first checked as in [`check_manifest`] (Requirement 4.9),
/// before any chunk is fetched. Every object is verified against its
/// Object_ID as it is read. A manifest whose chunk lengths don't match the
/// chunks, or don't add up to its total length, is [`KernelError::Integrity`]
/// for the manifest.
pub fn read_file(store: &dyn ObjectStore, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
    let mut reader = open_file(store, id)?;
    if reader.total_length() > isize::MAX as u64 {
        return Err(KernelError::InvalidParams("file cannot fit in memory"));
    }
    // Grow as chunks arrive: the manifest's lengths are not trusted for allocation.
    let mut out = Vec::new();
    while let Some(chunk) = reader.next_chunk()? {
        out.try_reserve(chunk.len())
            .map_err(|_| KernelError::InvalidParams("file cannot fit in memory"))?;
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

/// Checks one fetched chunk against entry `index` of `manifest`, without the
/// other chunks (Requirement 4.7).
///
/// [`KernelError::Integrity`] (naming the expected chunk) if the bytes don't
/// hash to the entry's Object_ID or the content length differs from the
/// entry's length; [`KernelError::InvalidParams`] if `index` is out of range,
/// the manifest fails [`check_manifest`] (Requirement 4.9), or its declared
/// chunk lengths exceed `params.max` or fail to sum to `total_length`.
pub fn verify_chunk(
    manifest: &FileManifest,
    index: usize,
    chunk_encoded: &[u8],
) -> Result<(), KernelError> {
    check_manifest(manifest)?;
    check_manifest_chunk_lengths(manifest, KernelError::InvalidParams)?;
    let (id, len) = manifest
        .chunks
        .get(index)
        .ok_or(KernelError::InvalidParams("chunk index out of range"))?;
    if ObjectId::of_encoded(id.alg(), chunk_encoded) != *id {
        return Err(KernelError::Integrity(id.clone()));
    }
    let content = decode_content_borrowed(chunk_encoded, Chunk::TAG)?;
    if u64::try_from(content.len()).ok() == Some(*len) {
        Ok(())
    } else {
        Err(KernelError::Integrity(id.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    const MIB: usize = 1 << 20;

    /// Deterministic filler: SHA-384 in counter mode.
    fn filler(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 48);
        let mut i: u64 = 0;
        while out.len() < len {
            out.extend(HashAlgorithm::Sha384.digest(&i.to_be_bytes()));
            i += 1;
        }
        out.truncate(len);
        out
    }

    fn manifest_of(store: &MemoryStore, id: &ObjectId) -> FileManifest {
        FileManifest::decode(&store.get(id).unwrap()).unwrap()
    }

    #[test]
    fn defaults_match_requirement_4_1() {
        let p = ChunkerParams::default();
        assert_eq!(
            (p.min, p.avg, p.max, p.normalization),
            (65_536, 262_144, 1_048_576, 1)
        );
        p.validate().unwrap();
        assert_eq!(CHUNK_THRESHOLD, 1_048_576);
    }

    #[test]
    fn invalid_params_are_rejected() {
        let d = ChunkerParams::default();
        for bad in [
            ChunkerParams { min: 62, ..d },
            ChunkerParams {
                min: (1 << 20) + 2,
                ..d
            },
            ChunkerParams {
                avg: 254,
                min: 64,
                ..d
            },
            ChunkerParams {
                max: (16 << 20) + 2,
                ..d
            },
            ChunkerParams { min: 65_537, ..d },
            ChunkerParams {
                min: d.avg + 2,
                ..d
            },
            ChunkerParams {
                max: d.avg - 2,
                ..d
            },
            ChunkerParams {
                normalization: 4,
                ..d
            },
        ] {
            assert!(
                matches!(bad.validate(), Err(KernelError::InvalidParams(_))),
                "{bad:?}"
            );
            let store = MemoryStore::new(HashAlgorithm::Sha384);
            assert!(store_file(&store, HashAlgorithm::Sha384, b"x", &bad).is_err());
        }
    }

    #[test]
    fn just_under_threshold_is_one_blob() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let data = filler(MIB - 1);
        let id = store_file(
            &store,
            HashAlgorithm::Sha384,
            &data,
            &ChunkerParams::default(),
        )
        .unwrap();
        let blob = Blob {
            content: data.clone(),
        };
        assert_eq!(id, ObjectId::of(HashAlgorithm::Sha384, &blob).unwrap());
        assert_eq!(check_object(&store.get(&id).unwrap()), Ok(ObjectKind::Blob));
        assert_eq!(read_file(&store, &id).unwrap(), data);
    }

    #[test]
    fn exactly_threshold_is_chunked() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let data = filler(MIB);
        let params = ChunkerParams::default();
        let id = store_file(&store, HashAlgorithm::Sha384, &data, &params).unwrap();
        let m = manifest_of(&store, &id);
        assert_eq!(id, ObjectId::of(HashAlgorithm::Sha384, &m).unwrap());
        assert_eq!(m.chunker_id, CHUNKER_ID);
        assert_eq!(m.params, params);
        assert_eq!(m.total_length, MIB as u64);
        assert!(!m.chunks.is_empty());
        assert_eq!(read_file(&store, &id).unwrap(), data);
    }

    #[test]
    fn sha512_store_and_mismatched_algorithm() {
        let store = MemoryStore::new(HashAlgorithm::Sha512);
        let data = filler(2 * MIB);
        let id = store_file(
            &store,
            HashAlgorithm::Sha512,
            &data,
            &ChunkerParams::default(),
        )
        .unwrap();
        assert_eq!(id.alg(), HashAlgorithm::Sha512);
        assert!(manifest_of(&store, &id)
            .chunks
            .iter()
            .all(|(c, _)| c.alg() == HashAlgorithm::Sha512));
        assert_eq!(read_file(&store, &id).unwrap(), data);
        assert!(matches!(
            store_file(
                &store,
                HashAlgorithm::Sha384,
                b"x",
                &ChunkerParams::default()
            ),
            Err(KernelError::InvalidParams(_))
        ));
    }

    #[test]
    fn verify_chunk_accepts_each_chunk_alone_and_rejects_others() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let data = filler(3 * MIB);
        let id = store_file(
            &store,
            HashAlgorithm::Sha384,
            &data,
            &ChunkerParams::default(),
        )
        .unwrap();
        let m = manifest_of(&store, &id);
        assert!(m.chunks.len() > 1);
        for (i, (cid, _)) in m.chunks.iter().enumerate() {
            let enc = store.get(cid).unwrap();
            verify_chunk(&m, i, &enc).unwrap();
            let mut bad = enc.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(matches!(
                verify_chunk(&m, i, &bad),
                Err(KernelError::Integrity(_))
            ));
        }
        let first = store.get(&m.chunks[0].0).unwrap();
        assert!(matches!(
            verify_chunk(&m, 1, &first),
            Err(KernelError::Integrity(_))
        ));
        assert!(matches!(
            verify_chunk(&m, m.chunks.len(), &first),
            Err(KernelError::InvalidParams(_))
        ));
    }

    #[test]
    fn verify_chunk_rejects_a_length_the_chunk_does_not_have() {
        let content = filler(MIB);
        let enc = encode_chunk(&content).unwrap();
        let id = ObjectId::of_encoded(HashAlgorithm::Sha384, &enc);
        let m = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params: ChunkerParams {
                max: 2 * MIB as u32,
                ..ChunkerParams::default()
            },
            total_length: MIB as u64 + 1,
            chunks: vec![(id, MIB as u64 + 1)],
        };
        assert!(matches!(
            verify_chunk(&m, 0, &enc),
            Err(KernelError::Integrity(_))
        ));
    }

    #[test]
    fn read_file_rejects_inconsistent_manifests() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let data = filler(MIB);
        let cid = store.put(&encode_chunk(&data).unwrap()).unwrap();
        let m = MIB as u64;
        let manifest = |chunk_len, total_length| FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params: ChunkerParams::default(),
            total_length,
            chunks: vec![(cid.clone(), chunk_len)],
        };
        let good = store.put(&manifest(m, m).encode().unwrap()).unwrap();
        assert_eq!(read_file(&store, &good).unwrap(), data);
        for (len, total) in [(m - 1, m), (m, m + 1), (m + 1, m)] {
            let id = store.put(&manifest(len, total).encode().unwrap()).unwrap();
            assert!(
                matches!(read_file(&store, &id), Err(KernelError::Integrity(ref i)) if *i == id)
            );
        }
        assert!(matches!(
            read_file(&store, &cid),
            Err(KernelError::InvalidParams(_))
        ));
    }

    #[test]
    fn read_file_checks_repeated_chunk_lengths_before_fetching_chunks() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let params = ChunkerParams::default();
        let len = u64::from(params.max);
        let total_length = (1 << 30) + len;
        let missing = ObjectId::of_encoded(HashAlgorithm::Sha384, b"not present");
        let mut manifest = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params,
            total_length,
            chunks: vec![(missing, len); (total_length / len) as usize],
        };
        let id = store.put(&manifest.encode().unwrap()).unwrap();
        assert!(matches!(
            read_file(&store, &id),
            Err(KernelError::NotFound(ref missing)) if missing == &manifest.chunks[0].0
        ));
        manifest.total_length -= 1;
        let id = store.put(&manifest.encode().unwrap()).unwrap();
        assert!(matches!(
            read_file(&store, &id),
            Err(KernelError::Integrity(ref found)) if found == &id
        ));
    }

    #[test]
    fn manifests_must_have_known_parameters_and_lengths() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let data = filler(MIB);
        let chunk = encode_chunk(&data).unwrap();
        let cid = store.put(&chunk).unwrap();
        let empty = store.put(&encode_chunk(b"").unwrap()).unwrap();
        let m = MIB as u64;
        let good = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params: ChunkerParams::default(),
            total_length: m,
            chunks: vec![(cid.clone(), m)],
        };
        let id = store.put(&good.encode().unwrap()).unwrap();
        assert_eq!(read_file(&store, &id).unwrap(), data);
        verify_chunk(&good, 0, &chunk).unwrap();

        let d = ChunkerParams::default();
        let bad = [
            FileManifest {
                chunker_id: "fastcdc-2016".into(),
                ..good.clone()
            },
            FileManifest {
                params: ChunkerParams {
                    normalization: 4,
                    ..d
                },
                ..good.clone()
            },
            FileManifest {
                params: ChunkerParams {
                    min: d.max + 2,
                    ..d
                },
                ..good.clone()
            },
            // A zero-length chunk, even one that keeps the lengths consistent.
            FileManifest {
                chunks: vec![(empty.clone(), 0), (cid.clone(), m)],
                ..good.clone()
            },
            // Under 1 MiB: such a file is a blob.
            FileManifest {
                total_length: m - 1,
                ..good.clone()
            },
        ];
        for manifest in bad {
            let id = store.put(&manifest.encode().unwrap()).unwrap();
            assert!(
                matches!(read_file(&store, &id), Err(KernelError::InvalidParams(_))),
                "{manifest:?}"
            );
            let last = manifest.chunks.len() - 1;
            assert!(
                matches!(
                    verify_chunk(&manifest, last, &chunk),
                    Err(KernelError::InvalidParams(_))
                ),
                "{manifest:?}"
            );
        }
    }

    /// A reader that yields at most `step` bytes per `read` call and injects
    /// occasional `Interrupted` errors to exercise short-read handling.
    struct ShortReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
        calls: usize,
    }

    impl<'a> ShortReader<'a> {
        fn new(data: &'a [u8], step: usize) -> Self {
            Self {
                data,
                pos: 0,
                step,
                calls: 0,
            }
        }
    }

    impl io::Read for ShortReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(5) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn store_file_reader_matches_store_file_across_boundaries() {
        let params = ChunkerParams::default();
        for size in [0, 1, 17, 8_192, MIB - 1, MIB, MIB + 1, 3 * MIB + 137] {
            let data = filler(size);
            let s1 = MemoryStore::new(HashAlgorithm::Sha384);
            let s2 = MemoryStore::new(HashAlgorithm::Sha384);

            let id_slice = store_file(&s1, HashAlgorithm::Sha384, &data, &params).unwrap();
            let (id_stream, len_stream) = store_file_reader(
                &s2,
                HashAlgorithm::Sha384,
                ShortReader::new(&data, 4099),
                &params,
            )
            .unwrap();

            assert_eq!(id_stream, id_slice, "ObjectId mismatch at size {size}");
            assert_eq!(len_stream, size as u64, "length mismatch at size {size}");
            assert_eq!(
                s2.get(&id_stream).unwrap(),
                s1.get(&id_slice).unwrap(),
                "encoded root object mismatch at size {size}"
            );

            // Verify streaming read helpers on the stored object.
            let mut written = Vec::new();
            let n = read_file_to_writer(&s2, &id_stream, &mut written).unwrap();
            assert_eq!(n, size as u64);
            assert_eq!(written, data);

            let mut reader = open_file(&s2, &id_stream).unwrap();
            assert_eq!(reader.total_length(), size as u64);
            let mut from_read = Vec::new();
            reader.read_to_end(&mut from_read).unwrap();
            assert_eq!(from_read, data);

            for prefix_len in [0, 1, 100, 8_192, MIB + 10] {
                let got = read_file_prefix(&s2, &id_stream, prefix_len).unwrap();
                assert_eq!(got, data[..size.min(prefix_len)]);
            }
        }
    }

    #[test]
    fn streaming_readers_detect_corrupted_chunks_and_bad_manifests() {
        use std::cell::Cell;

        struct CorruptingStore {
            inner: MemoryStore,
            corrupt_target: Option<ObjectId>,
            get_count: Cell<usize>,
        }

        impl ObjectStore for CorruptingStore {
            fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
                self.inner.put(encoded)
            }
            fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
                self.get_count.set(self.get_count.get() + 1);
                if self.corrupt_target.as_ref() == Some(id) {
                    return Err(KernelError::Integrity(id.clone()));
                }
                self.inner.get(id)
            }
            fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
                self.inner.contains(id)
            }
        }

        let inner = MemoryStore::new(HashAlgorithm::Sha384);
        let data = filler(3 * MIB);
        let id = store_file(
            &inner,
            HashAlgorithm::Sha384,
            &data,
            &ChunkerParams::default(),
        )
        .unwrap();
        let manifest = manifest_of(&inner, &id);
        assert!(manifest.chunks.len() >= 3);

        // read_file_prefix only fetches the manifest + first chunk (2 gets total).
        let counting = CorruptingStore {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            corrupt_target: None,
            get_count: Cell::new(0),
        };
        let (counted_id, _) = store_file_reader(
            &counting,
            HashAlgorithm::Sha384,
            io::Cursor::new(&data),
            &ChunkerParams::default(),
        )
        .unwrap();
        let prefix = read_file_prefix(&counting, &counted_id, 8_192).unwrap();
        assert_eq!(prefix, &data[..8_192]);
        assert_eq!(
            counting.get_count.get(),
            2,
            "prefix read should fetch only manifest + first chunk"
        );

        // Corrupted second chunk is detected by open_file and read_file_to_writer.
        let second_chunk_id = manifest.chunks[1].0.clone();
        let corrupt = CorruptingStore {
            inner,
            corrupt_target: Some(second_chunk_id.clone()),
            get_count: Cell::new(0),
        };
        let mut sink = Vec::new();
        assert!(matches!(
            read_file_to_writer(&corrupt, &id, &mut sink),
            Err(KernelError::Integrity(ref bad)) if *bad == second_chunk_id
        ));

        let mut reader = open_file(&corrupt, &id).unwrap();
        assert!(reader.next_chunk().unwrap().is_some());
        assert!(matches!(
            reader.next_chunk(),
            Err(KernelError::Integrity(ref bad)) if *bad == second_chunk_id
        ));

        // Wrong declared chunk length and truncated manifest both return KernelError::Integrity.
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let chunk_data = filler(MIB);
        let cid = store.put(&encode_chunk(&chunk_data).unwrap()).unwrap();
        let wrong_chunk_len = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params: ChunkerParams::default(),
            total_length: MIB as u64 - 1,
            chunks: vec![(cid.clone(), MIB as u64 - 1)],
        };
        let bad_id = store.put(&wrong_chunk_len.encode().unwrap()).unwrap();
        // Wait: total_length = MIB - 1 is under CHUNK_THRESHOLD so InvalidParams;
        // test wrong chunk length above CHUNK_THRESHOLD:
        assert!(matches!(
            open_file(&store, &bad_id),
            Err(KernelError::InvalidParams(_))
        ));

        let cid2 = store.put(&encode_chunk(&filler(MIB / 2)).unwrap()).unwrap();
        let wrong_len_manifest = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params: ChunkerParams::default(),
            total_length: MIB as u64 + (MIB / 2) as u64 + 1,
            chunks: vec![(cid.clone(), MIB as u64), (cid2, (MIB / 2) as u64 + 1)],
        };
        let wrong_len_id = store.put(&wrong_len_manifest.encode().unwrap()).unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            read_file_to_writer(&store, &wrong_len_id, &mut out),
            Err(KernelError::Integrity(ref i)) if *i == wrong_len_id
        ));

        // Truncated manifest (chunks sum < total_length) fails upfront on open_file.
        let truncated_manifest = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params: ChunkerParams::default(),
            total_length: 2 * MIB as u64,
            chunks: vec![(cid, MIB as u64)],
        };
        let trunc_id = store.put(&truncated_manifest.encode().unwrap()).unwrap();
        assert!(matches!(
            open_file(&store, &trunc_id),
            Err(KernelError::Integrity(ref i)) if *i == trunc_id
        ));
    }

    #[test]
    fn read_file_and_verify_chunk_enforce_manifest_bounds() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let params = ChunkerParams::default();
        let min = params.min as usize;
        let max = params.max as usize;

        // 16 chunks of `params.min` (1 MiB) plus one final shorter chunk (100 B)
        // sits right on the `floor(total_length / params.min) + 1` boundary.
        let min_chunk_bytes = encode_chunk(&filler(min)).unwrap();
        let min_cid = store.put(&min_chunk_bytes).unwrap();
        let tail_chunk_bytes = encode_chunk(&filler(100)).unwrap();
        let tail_cid = store.put(&tail_chunk_bytes).unwrap();

        let mut boundary_chunks = vec![(min_cid.clone(), min as u64); 16];
        boundary_chunks.push((tail_cid.clone(), 100));
        let boundary_manifest = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params,
            total_length: MIB as u64 + 100,
            chunks: boundary_chunks,
        };
        let boundary_id = store.put(&boundary_manifest.encode().unwrap()).unwrap();
        assert_eq!(read_file(&store, &boundary_id).unwrap().len(), MIB + 100);
        verify_chunk(&boundary_manifest, 0, &min_chunk_bytes).unwrap();
        verify_chunk(&boundary_manifest, 16, &tail_chunk_bytes).unwrap();

        // One more chunk exceeds `floor(total_length / params.min) + 1`:
        // both read_file and verify_chunk reject with InvalidParams.
        let half_min = (min / 2) as u64;
        let too_many = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params,
            total_length: MIB as u64,
            chunks: vec![(min_cid.clone(), half_min); 32],
        };
        let too_many_id = store.put(&too_many.encode().unwrap()).unwrap();
        assert!(matches!(
            read_file(&store, &too_many_id),
            Err(KernelError::InvalidParams(_))
        ));
        assert!(matches!(
            verify_chunk(&too_many, 0, &min_chunk_bytes),
            Err(KernelError::InvalidParams(_))
        ));

        // A declared chunk length above `params.max`:
        // read_file rejects with Integrity(manifest_id) before fetching chunks;
        // verify_chunk rejects with InvalidParams (not Integrity for the chunk).
        let over_max_chunk = encode_chunk(&filler(max + 1)).unwrap();
        let over_max_cid = store.put(&over_max_chunk).unwrap();
        let over_max = FileManifest {
            chunker_id: CHUNKER_ID.into(),
            params,
            total_length: (max + 1) as u64,
            chunks: vec![(over_max_cid, (max + 1) as u64)],
        };
        let over_max_id = store.put(&over_max.encode().unwrap()).unwrap();
        assert!(matches!(
            read_file(&store, &over_max_id),
            Err(KernelError::Integrity(ref found)) if *found == over_max_id
        ));
        assert!(matches!(
            verify_chunk(&over_max, 0, &over_max_chunk),
            Err(KernelError::InvalidParams(_))
        ));

        // Inconsistent declared length sum (both under-sum and over-sum):
        // read_file rejects with Integrity(manifest_id); verify_chunk rejects with InvalidParams.
        let full_chunk = encode_chunk(&filler(max)).unwrap();
        let full_cid = store.put(&full_chunk).unwrap();
        for (chunk_len, total_length) in
            [(max as u64 - 1, max as u64), (max as u64, max as u64 + 1)]
        {
            let bad_sum = FileManifest {
                chunker_id: CHUNKER_ID.into(),
                params,
                total_length,
                chunks: vec![(full_cid.clone(), chunk_len)],
            };
            let bad_sum_id = store.put(&bad_sum.encode().unwrap()).unwrap();
            assert!(matches!(
                read_file(&store, &bad_sum_id),
                Err(KernelError::Integrity(ref found)) if *found == bad_sum_id
            ));
            assert!(matches!(
                verify_chunk(&bad_sum, 0, &full_chunk),
                Err(KernelError::InvalidParams(_))
            ));
        }

        // Known non-file object kinds (e.g., M2 Tree) fail read_file with InvalidParams.
        let tree = crate::history::Tree::new(vec![]).unwrap();
        let tree_id = store.put(&tree.encode().unwrap()).unwrap();
        assert!(matches!(
            read_file(&store, &tree_id),
            Err(KernelError::InvalidParams(_))
        ));
    }
}
