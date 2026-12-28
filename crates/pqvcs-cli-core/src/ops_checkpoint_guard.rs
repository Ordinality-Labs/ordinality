//! Stat-fingerprint racy-stat guard and chained per-frame digest helpers for
//! `.ord/opindex.cache` v3 validation.

use std::fs;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::log::frames::{encode_frame, frame_size, Frame};
use pqvcs_kernel::log::OpLogFile;
use pqvcs_kernel::record::StoredRecord;

/// Nanoseconds per second for timestamp granularity checks.
#[cfg(unix)]
const NANOS_PER_SEC: u64 = 1_000_000_000;

/// Conservative sub-second racy-stat guard (10 ms) covering Linux coarse
/// kernel timer ticks (e.g. 100 Hz / 250 Hz) and macOS/BSD sub-second ticks.
#[cfg(unix)]
const SUBSECOND_RACY_MARGIN_NS: u64 = 10_000_000;

/// Coarse whole-second / non-Unix racy-stat guard (2 s).
const COARSE_RACY_MARGIN_NS: u64 = 2_000_000_000;

/// File-identity metadata for `.ord/oplog` recorded in v3 checkpoints.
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

#[cfg(not(unix))]
fn system_time_to_ns(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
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
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                file_len: meta.len(),
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_ns: unix_time_ns(meta.mtime(), meta.mtime_nsec()),
                ctime_ns: unix_time_ns(meta.ctime(), meta.ctime_nsec()),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                file_len: meta.len(),
                dev: 0,
                ino: 0,
                mtime_ns: meta.modified().ok().map_or(0, system_time_to_ns),
                ctime_ns: 0,
            }
        }
    }
}

/// Returns `true` when `written_ns` is conservatively past the racy-stat
/// clock-granularity window of `stat`.
pub(crate) fn is_settled(stat: OplogStatFingerprint, written_ns: u64) -> bool {
    if stat.mtime_ns == 0 || written_ns == 0 {
        return false;
    }
    #[cfg(unix)]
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
    #[cfg(not(unix))]
    {
        stat.mtime_ns
            .checked_add(COARSE_RACY_MARGIN_NS)
            .is_some_and(|needed| written_ns >= needed)
    }
}

pub(crate) fn stat_matches_and_settled(
    recorded: OplogStatFingerprint,
    written_ns: u64,
    current_meta: &fs::Metadata,
) -> bool {
    let current = OplogStatFingerprint::from_metadata(current_meta);
    recorded == current && is_settled(recorded, written_ns)
}

/// Verified chained per-frame digest and the exact `.ord/oplog` byte offset
/// (matching `OpLogFile::end_offset()`) it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChainDigestState {
    pub(crate) oplog_offset: u64,
    pub(crate) digest: Vec<u8>,
    pub(crate) needs_settle: bool,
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

/// Computes the full [`ChainDigestState`] for `log` from byte 0.
pub(crate) fn compute_chain_state(alg: HashAlgorithm, log: &OpLogFile) -> Option<ChainDigestState> {
    let oplog_offset = log.end_offset();
    if log.frames().is_empty() {
        return (oplog_offset == 0).then(|| ChainDigestState {
            oplog_offset: 0,
            digest: alg.zero(),
            needs_settle: false,
        });
    }
    let file = log.file.as_ref()?;
    let digest = compute_chain_digest_from_file(file, alg, log.frames())?;
    Some(ChainDigestState {
        oplog_offset,
        digest,
        needs_settle: false,
    })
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
