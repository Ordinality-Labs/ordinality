//! Stat-fingerprint provenance guard and chained per-frame digest helpers for
//! `.ord/opindex.cache` v4 validation.
//!
//! Warm-cache `OpIndex::open` validates `.ord/oplog` in O(1) when the open
//! file handle's provenance stamp (file length, platform file identity, and
//! modification/metadata-change timestamps) matches the settled checkpoint
//! header and the boundary frame matches. When the provenance stamp matches
//! inside the racy-stat window, only the unsettled tail frames after
//! `settled_prefix_offset` are hashed. Any external write, replacement,
//! timestamp change, or unavailable file identity invalidates the stamp and
//! forces a full byte-0 verification scan.
//!
//! Silent storage bit-rot that leaves OS file timestamps and identity
//! unchanged is detected by `ord doctor` and `ord verify` (which unconditionally
//! scan `.ord/oplog` from byte 0 via `OpIndex::open_read_only_uncached`) rather
//! than warm-cache writes.

use std::fs;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::log::frames::{encode_frame, frame_size, Frame};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::StoredRecord;

/// Nanoseconds per second for timestamp granularity checks.
#[cfg(any(unix, windows))]
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Conservative sub-second racy-stat guard (10 ms) covering Linux coarse
/// kernel timer ticks (e.g. 100 Hz / 250 Hz) and macOS/BSD sub-second ticks.
#[cfg(unix)]
const SUBSECOND_RACY_MARGIN_NS: u64 = 10_000_000;

/// Conservative sub-second racy-stat guard (20 ms) covering the default
/// Windows 15.6 ms system timer tick on NTFS/ReFS volumes.
#[cfg(windows)]
const SUBSECOND_RACY_MARGIN_NS: u64 = 20_000_000;

/// Coarse whole-second / non-subsecond racy-stat guard (2 s).
#[cfg(any(unix, windows))]
const COARSE_RACY_MARGIN_NS: u64 = 2_000_000_000;

/// File-identity provenance metadata for `.ord/oplog` recorded in v3
/// checkpoints (`dev` = Unix device / Windows volume serial, `ino` = Unix
/// inode / Windows 64-bit file index, `mtime_ns` = last modification time,
/// `ctime_ns` = Unix metadata-change time / Windows `ChangeTime`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OplogStatFingerprint {
    pub(crate) file_len: u64,
    pub(crate) dev: u64,
    pub(crate) ino: u64,
    pub(crate) mtime_ns: u64,
    pub(crate) ctime_ns: u64,
}

#[cfg(unix)]
fn unix_time_ns(sec: i64, nsec: i64) -> u64 {
    let (Ok(sec), Ok(nsec)) = (u64::try_from(sec), u64::try_from(nsec)) else {
        return 0;
    };
    sec.checked_mul(NANOS_PER_SEC)
        .and_then(|s| s.checked_add(nsec))
        .unwrap_or(0)
}

pub(crate) fn current_time_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

impl OplogStatFingerprint {
    /// Sentinel provenance recorded when platform file identity is unavailable;
    /// always fails [`Self::has_file_identity`] so `OpIndex::open` falls back
    /// to byte-0 streaming verification.
    pub(crate) const fn unavailable() -> Self {
        Self {
            file_len: 0,
            dev: 0,
            ino: 0,
            mtime_ns: 0,
            ctime_ns: 0,
        }
    }

    /// Returns `true` when this provenance stamp carries a valid platform file
    /// identity (non-zero inode on Unix; non-zero volume serial and file index
    /// on Windows).
    pub(crate) const fn has_file_identity(&self) -> bool {
        #[cfg(unix)]
        {
            self.ino != 0
        }
        #[cfg(windows)]
        {
            self.dev != 0 && self.ino != 0
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }

    /// Captures `.ord/oplog` provenance directly from an already-open `File`
    /// handle and its `fstat` metadata (never via a separate path-based `stat`
    /// call). Returns `None` when platform file identity is unavailable.
    pub(crate) fn from_file(file: &fs::File, meta: &fs::Metadata) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = file;
            let stat = Self {
                file_len: meta.len(),
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_ns: unix_time_ns(meta.mtime(), meta.mtime_nsec()),
                ctime_ns: unix_time_ns(meta.ctime(), meta.ctime_nsec()),
            };
            stat.has_file_identity().then_some(stat)
        }
        #[cfg(windows)]
        {
            let _ = meta;
            let prov = crate::windows_file_info::oplog_provenance_from_file(file)
                .ok()
                .flatten()?;
            let stat = Self {
                file_len: prov.file_len,
                dev: prov.volume_serial,
                ino: prov.file_index,
                mtime_ns: prov.mtime_ns,
                ctime_ns: prov.change_time_ns,
            };
            stat.has_file_identity().then_some(stat)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (file, meta);
            None
        }
    }
}

/// Returns `true` when `stat` has a valid file identity and `written_ns` is
/// conservatively past the racy-stat clock-granularity window of `stat`.
pub(crate) fn is_settled(stat: OplogStatFingerprint, written_ns: u64) -> bool {
    if !stat.has_file_identity() || stat.mtime_ns == 0 || written_ns == 0 {
        return false;
    }
    #[cfg(any(unix, windows))]
    {
        let margin = if stat.ctime_ns != 0
            && (!stat.mtime_ns.is_multiple_of(NANOS_PER_SEC)
                || !stat.ctime_ns.is_multiple_of(NANOS_PER_SEC))
        {
            SUBSECOND_RACY_MARGIN_NS
        } else {
            COARSE_RACY_MARGIN_NS
        };
        stat.mtime_ns
            .max(stat.ctime_ns)
            .checked_add(margin)
            .is_some_and(|needed| written_ns >= needed)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Returns `true` when `recorded` carries a valid platform file identity and
/// matches the open file handle's current provenance stamp (ignoring whether
/// `written_ns` is settled past the racy-stat window).
pub(crate) fn stat_matches(
    recorded: OplogStatFingerprint,
    file: &fs::File,
    current_meta: &fs::Metadata,
) -> bool {
    if !recorded.has_file_identity() {
        return false;
    }
    OplogStatFingerprint::from_file(file, current_meta).is_some_and(|current| recorded == current)
}

pub(crate) fn stat_matches_and_settled(
    recorded: OplogStatFingerprint,
    written_ns: u64,
    file: &fs::File,
    current_meta: &fs::Metadata,
) -> bool {
    stat_matches(recorded, file, current_meta) && is_settled(recorded, written_ns)
}

/// Verified chained per-frame digest and the exact `.ord/oplog` byte offset
/// (matching `OpLogFile::end_offset()`) it covers, together with the settled
/// prefix boundary `(settled_prefix_offset, settled_prefix_digest)` that need
/// not be re-hashed when `OplogStatFingerprint` matches inside the racy window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainDigestState {
    pub(crate) oplog_offset: u64,
    pub(crate) digest: Vec<u8>,
    pub(crate) settled_prefix_offset: u64,
    pub(crate) settled_prefix_digest: Vec<u8>,
    pub(crate) needs_settle: bool,
}

/// Validates only the unsettled tail frames in `settled_prefix_offset..end`
/// against `expected_chain_digest` starting from `settled_prefix_digest`.
///
/// Returns `false` if `settled_prefix_offset` is not aligned to a frame
/// boundary, if `settled_prefix_digest` has an invalid length (or is non-zero
/// when `settled_prefix_offset == 0`), or if the tail hash does not match
/// `expected_chain_digest`.
pub(crate) fn verify_unsettled_tail_from_file(
    file: &fs::File,
    alg: HashAlgorithm,
    oplog_offset: u64,
    settled_prefix_offset: u64,
    settled_prefix_digest: &[u8],
    expected_chain_digest: &[u8],
    frames: &[Frame],
) -> bool {
    if settled_prefix_offset > oplog_offset
        || settled_prefix_digest.len() != alg.len()
        || expected_chain_digest.len() != alg.len()
    {
        return false;
    }
    if settled_prefix_offset == 0 {
        if settled_prefix_digest != alg.zero().as_slice() {
            return false;
        }
        return compute_chain_digest_from_file(file, alg, frames)
            .is_some_and(|digest| digest.as_slice() == expected_chain_digest);
    }
    if settled_prefix_offset == oplog_offset {
        return settled_prefix_digest == expected_chain_digest;
    }
    let Ok(tail_start_idx) = frames.binary_search_by_key(&settled_prefix_offset, |f| f.offset)
    else {
        return false;
    };
    let Some(tail_frames) = frames.get(tail_start_idx..) else {
        return false;
    };
    advance_chain_from_file(file, alg, settled_prefix_digest.to_vec(), tail_frames)
        .is_some_and(|digest| digest.as_slice() == expected_chain_digest)
}

/// Advances `chain` over contiguous `frames` by reading each frame's raw
/// on-disk bytes (`u32 BE len || body || u32 BE CRC32C`) from `file`.
pub(crate) fn advance_chain_from_file(
    file: &fs::File,
    alg: HashAlgorithm,
    mut chain: Vec<u8>,
    frames: &[Frame],
) -> Option<Vec<u8>> {
    let Some(first) = frames.first() else {
        return Some(chain);
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    reader.seek(SeekFrom::Start(first.offset)).ok()?;
    let mut expected_offset = first.offset;
    let mut frame_buf = Vec::new();
    for frame in frames {
        if frame.offset != expected_offset {
            return None;
        }
        let total_len = usize::try_from(frame_size(frame.len)).ok()?;
        frame_buf.resize(total_len, 0);
        reader.read_exact(&mut frame_buf).ok()?;
        chain = alg.digest_slices(&[&chain, &frame_buf]);
        expected_offset = frame.offset.checked_add(frame_size(frame.len))?;
    }
    Some(chain)
}

/// Computes the chained per-frame digest over `frames` starting from byte 0
/// (`alg.zero()`).
pub(crate) fn compute_chain_digest_from_file(
    file: &fs::File,
    alg: HashAlgorithm,
    frames: &[Frame],
) -> Option<Vec<u8>> {
    if let Some(first) = frames.first()
        && first.offset != 0
    {
        return None;
    }
    advance_chain_from_file(file, alg, alg.zero(), frames)
}

/// Builds a [`ChainDigestState`] from an already-computed `digest` covering
/// `0..log.end_offset()`, marking the entire prefix settled when `.ord/oplog`'s
/// current `fstat` is already past the racy-stat window.
pub(crate) fn chain_state_from_digest(
    alg: HashAlgorithm,
    log: &OpLogFile,
    digest: Vec<u8>,
) -> Option<ChainDigestState> {
    if digest.len() != alg.len() {
        return None;
    }
    let oplog_offset = log.end_offset();
    let now_settled = log
        .file
        .as_ref()
        .and_then(|file| {
            let meta = file.metadata().ok()?;
            OplogStatFingerprint::from_file(file, &meta)
        })
        .is_some_and(|stat| is_settled(stat, current_time_ns()));
    let (settled_prefix_offset, settled_prefix_digest) = if now_settled {
        (oplog_offset, digest.clone())
    } else {
        (0, alg.zero())
    };
    Some(ChainDigestState {
        oplog_offset,
        digest,
        settled_prefix_offset,
        settled_prefix_digest,
        needs_settle: false,
    })
}

/// Computes the full [`ChainDigestState`] for `log` from byte 0.
pub(crate) fn compute_chain_state(alg: HashAlgorithm, log: &OpLogFile) -> Option<ChainDigestState> {
    let oplog_offset = log.end_offset();
    if log.frames().is_empty() {
        return (oplog_offset == 0).then(|| ChainDigestState {
            oplog_offset: 0,
            digest: alg.zero(),
            settled_prefix_offset: 0,
            settled_prefix_digest: alg.zero(),
            needs_settle: false,
        });
    }
    let file = log.file.as_ref()?;
    let digest = compute_chain_digest_from_file(file, alg, log.frames())?;
    chain_state_from_digest(alg, log, digest)
}

/// Incrementally advances `chain_state` in memory after appending
/// `stored_records` to `.ord/oplog`, without reading the log file back from disk.
pub(crate) fn advance_chain_after_append(
    alg: HashAlgorithm,
    chain_state: &mut Option<ChainDigestState>,
    pre_append_offset: u64,
    new_end_offset: u64,
    stored_records: &[StoredRecord],
) {
    let Some(state) = chain_state.as_mut() else {
        return;
    };
    if state.oplog_offset != pre_append_offset || state.digest.len() != alg.len() {
        *chain_state = None;
        return;
    }
    let mut offset = pre_append_offset;
    for record in stored_records {
        let Ok(body) = record.encode() else {
            *chain_state = None;
            return;
        };
        let Ok((frame_bytes, len)) = encode_frame(&body) else {
            *chain_state = None;
            return;
        };
        state.digest = alg.digest_slices(&[&state.digest, &frame_bytes]);
        let Some(next) = offset.checked_add(frame_size(len)) else {
            *chain_state = None;
            return;
        };
        offset = next;
    }
    if offset == new_end_offset {
        state.oplog_offset = new_end_offset;
        state.needs_settle = false;
    } else {
        *chain_state = None;
    }
}
