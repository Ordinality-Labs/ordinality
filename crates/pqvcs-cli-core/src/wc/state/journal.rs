//! Append-only delta journal (`.ord/wc-state.journal`) for [`super::WcState`].
//!
//! Layout:
//! - Fixed 40-byte header bound to the current base `.ord/wc-state` generation:
//!   - 16-byte magic `b"pqvcs/wcjrn/v1\0\0"`
//!   - `base_len: u64` (big-endian)
//!   - `base_written_ms: u64` (big-endian)
//!   - `base_crc32c: u32` (big-endian)
//!   - `header_crc32c: u32` (CRC32C of the preceding 36 bytes)
//! - One or more checksummed frames:
//!   - `payload_len: u32` (big-endian)
//!   - `payload: [u8; payload_len]`
//!   - `frame_crc32c: u32` (CRC32C of `payload_len || payload`)
//!
//! Payloads:
//! - Kind `1` (`TimestampOnly`): `written_ms: u64` (17 bytes total on disk).
//! - Kind `2` (`Records`): `written_ms: u64`, `upsert_count: u32`, upserts,
//!   `delete_count: u32`, deleted paths.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_kernel::encoding::{Decoder, Encoder};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::tree::TreeStats;

use super::{check_path, invalid, Entry, PathState, WcFingerprint, WcRecord, WcState};

/// The delta journal's file name in `.ord`.
pub(super) const JOURNAL_FILE_NAME: &str = "wc-state.journal";

/// Maximum number of frames in `.ord/wc-state.journal` before compacting into
/// a new atomic `.ord/wc-state`.
pub(super) const JOURNAL_MAX_FRAMES: usize = 256;

/// Denominator for the 10% base-file size threshold (`new_len * 10 > base_len`).
const JOURNAL_MAX_SIZE_RATIO_DENOM: u64 = 10;

/// Fixed 16-byte journal header magic.
const JOURNAL_MAGIC: &[u8; 16] = b"pqvcs/wcjrn/v1\0\0";

/// Fixed journal header size in bytes.
pub(super) const JOURNAL_HEADER_LEN: usize = 40;

const FRAME_KIND_TIMESTAMP_ONLY: u8 = 1;
const FRAME_KIND_RECORDS: u8 = 2;
const FRAME_KIND_RECORDS_WITH_BASE: u8 = 3;
const FRAME_KIND_RECORDS_WITH_BASE_STATS: u8 = 4;
const FRAME_KIND_RECORDS_WITH_BASE_STATS_UPPER: u8 = 5;

pub(super) fn encode_base_tree_stats(e: &mut Encoder, stats: TreeStats) {
    e.u64(stats.entries() as u64);
    e.u64(stats.path_bytes() as u64);
    e.u64(stats.max_depth() as u64);
    if !stats.max_depth_exact() {
        e.u64(0);
    }
}

pub(super) fn decode_state(
    code: u64,
    entry: Option<Entry>,
    disk: Option<ObjectId>,
    reason: Vec<u8>,
) -> Result<PathState, DecodeError> {
    let bad = || invalid("wc-state record");
    let has_reason = matches!(code, 2 | 3);
    if has_reason == reason.is_empty() {
        return Err(bad());
    }
    Ok(match (code, entry, disk) {
        (1, Some(e), None)
            if matches!(
                e.kind,
                EntryKind::File | EntryKind::Executable | EntryKind::Symlink | EntryKind::Submodule
            ) =>
        {
            PathState::Normal(e)
        }
        (2, Some(entry), None) => PathState::Unmaterialized { entry, reason },
        (3, wanted, Some(disk)) => PathState::Pending {
            wanted,
            disk,
            reason,
        },
        (4, Some(e), None) if e.kind == EntryKind::Symlink => {
            PathState::SymlinkAsFile { target: e.target }
        }
        (5, Some(e), written) if e.kind == EntryKind::Conflict => PathState::ConflictWritten {
            conflict: e.target,
            written,
        },
        _ => return Err(bad()),
    })
}

pub(super) fn decode_base_tree_stats(d: &mut Decoder<'_>) -> Result<TreeStats, DecodeError> {
    let entries = usize::try_from(d.u64()?).map_err(|_| invalid("wc-state base_tree_stats"))?;
    let path_bytes = usize::try_from(d.u64()?).map_err(|_| invalid("wc-state base_tree_stats"))?;
    let max_depth = usize::try_from(d.u64()?).map_err(|_| invalid("wc-state base_tree_stats"))?;
    let max_depth_exact = if d.is_empty() {
        true
    } else if d.u64()? == 0 {
        false
    } else {
        return Err(invalid("wc-state base_tree_stats"));
    };
    TreeStats::from_verified_parts_with_exact(entries, path_bytes, max_depth, max_depth_exact)
        .ok_or_else(|| invalid("wc-state base_tree_stats"))
}

/// Smallest encoded upsert in a delta frame (48 bytes + 1-byte fingerprint flag).
const MIN_JOURNAL_UPSERT_LEN: usize = 49;

/// Smallest encoded delete path in a delta frame (4-byte length prefix + 1 byte).
const MIN_JOURNAL_DELETE_LEN: usize = 5;

/// A working-copy state delta to append to `.ord/wc-state.journal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WcStateDelta {
    /// Only `written_ms` changed (e.g. a clean scan crossing `FAST_PATH_MARGIN_NS`).
    TimestampOnly {
        /// New `written_ms` timestamp.
        written_ms: u64,
    },
    /// Added/modified records and/or removed paths, together with the new `written_ms`
    /// and optional bound `base_tree` + `summary_flags`.
    Records {
        /// New `written_ms` timestamp.
        written_ms: u64,
        /// Paths whose records were added or modified.
        upserts: Vec<(Vec<u8>, WcRecord)>,
        /// Paths whose records were removed.
        deletes: Vec<Vec<u8>>,
        /// Updated bound root tree, or `None` to clear the binding.
        base_tree: Option<ObjectId>,
        /// Updated summary flags (ignored when `base_tree` is `None`).
        summary_flags: u64,
        /// Verified root [`TreeStats`] for `base_tree` (ignored when `base_tree` is `None`).
        base_tree_stats: Option<TreeStats>,
    },
}

/// Metadata tracking the on-disk base `.ord/wc-state` generation and active
/// `.ord/wc-state.journal` size/frame count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct JournalMeta {
    pub(super) base_len: u64,
    pub(super) base_uncompressed_len: u64,
    pub(super) base_written_ms: u64,
    pub(super) base_crc32c: Option<u32>,
    pub(super) journal_exists: bool,
    pub(super) journal_len: u64,
    pub(super) journal_frames: usize,
    pub(super) needs_compaction: bool,
}

/// Outcome of replaying a matching `.ord/wc-state.journal` onto a base state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct JournalReplay {
    pub(super) valid_len: u64,
    pub(super) frames: usize,
    pub(super) truncated_tail: bool,
}

impl JournalMeta {
    pub(super) fn should_compact(&self, frame_len: usize) -> bool {
        if self.needs_compaction {
            return true;
        }
        let added = u64::try_from(frame_len).unwrap_or(u64::MAX);
        let new_len = if self.journal_exists {
            self.journal_len.saturating_add(added)
        } else {
            (JOURNAL_HEADER_LEN as u64).saturating_add(added)
        };
        let new_frames = if self.journal_exists {
            self.journal_frames.saturating_add(1)
        } else {
            1
        };
        let compaction_basis = self.base_uncompressed_len.max(self.base_len);
        new_frames > JOURNAL_MAX_FRAMES
            || new_len.saturating_mul(JOURNAL_MAX_SIZE_RATIO_DENOM) > compaction_basis
    }
}

/// Resolves the base snapshot's CRC32C for a new journal header.
///
/// Returns `Ok(Some(crc))` when `meta.base_crc32c` is already cached or when
/// `base_path` exists on disk with length equal to `meta.base_len`. Returns
/// `Ok(None)` when the base file is missing or its length changed externally,
/// signaling the caller to fall back to atomic base compaction.
pub(super) fn resolve_base_crc32c(
    base_path: &Path,
    meta: JournalMeta,
) -> Result<Option<u32>, CliError> {
    if let Some(crc) = meta.base_crc32c {
        return Ok(Some(crc));
    }
    let bytes = match fs::read(base_path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CliError::io(base_path, e)),
    };
    if bytes.len() as u64 != meta.base_len {
        return Ok(None);
    }
    Ok(Some(pqvcs_kernel::crc32c(&bytes)))
}

/// Encodes the 40-byte journal header bound to the current base snapshot.
pub(super) fn encode_header(
    base_len: u64,
    base_written_ms: u64,
    base_crc32c: u32,
) -> [u8; JOURNAL_HEADER_LEN] {
    let mut hdr = [0u8; JOURNAL_HEADER_LEN];
    hdr[..16].copy_from_slice(JOURNAL_MAGIC);
    hdr[16..24].copy_from_slice(&base_len.to_be_bytes());
    hdr[24..32].copy_from_slice(&base_written_ms.to_be_bytes());
    hdr[32..36].copy_from_slice(&base_crc32c.to_be_bytes());
    let crc = pqvcs_kernel::crc32c(&hdr[..36]);
    hdr[36..40].copy_from_slice(&crc.to_be_bytes());
    hdr
}

/// Encodes one checksummed journal frame (`payload_len || payload || crc32c`).
pub(super) fn encode_frame(delta: &WcStateDelta) -> Result<Vec<u8>, KernelError> {
    let mut payload = Vec::new();
    match delta {
        WcStateDelta::TimestampOnly { written_ms } => {
            payload.push(FRAME_KIND_TIMESTAMP_ONLY);
            payload.extend_from_slice(&written_ms.to_be_bytes());
        }
        WcStateDelta::Records {
            written_ms,
            upserts,
            deletes,
            base_tree,
            summary_flags,
            base_tree_stats,
        } => {
            payload.push(match (base_tree, base_tree_stats) {
                (Some(_), Some(stats)) if stats.max_depth_exact() => {
                    FRAME_KIND_RECORDS_WITH_BASE_STATS
                }
                (Some(_), Some(_)) => FRAME_KIND_RECORDS_WITH_BASE_STATS_UPPER,
                (Some(_), None) => FRAME_KIND_RECORDS_WITH_BASE,
                (None, _) => FRAME_KIND_RECORDS,
            });
            payload.extend_from_slice(&written_ms.to_be_bytes());
            put_u32_len(&mut payload, upserts.len())?;
            for (path, rec) in upserts {
                put_bytes(&mut payload, path)?;
                payload.extend_from_slice(&rec.state.code().to_be_bytes());
                let entry = rec.state.entry_ref();
                payload
                    .extend_from_slice(&entry.map_or(0u64, |(kind, _)| kind.code()).to_be_bytes());
                put_opt_id(&mut payload, entry.map(|(_, target)| target))?;
                let disk = match &rec.state {
                    PathState::Pending { disk, .. } => Some(disk),
                    PathState::ConflictWritten { written, .. } => written.as_ref(),
                    _ => None,
                };
                put_opt_id(&mut payload, disk)?;
                payload.extend_from_slice(&rec.size.to_be_bytes());
                payload.extend_from_slice(&rec.mtime_ns.to_be_bytes());
                match &rec.state {
                    PathState::Unmaterialized { reason, .. }
                    | PathState::Pending { reason, .. } => put_bytes(&mut payload, reason)?,
                    _ => put_bytes(&mut payload, b"")?,
                }
                match rec.fingerprint {
                    Some(WcFingerprint::Unix {
                        dev,
                        ino,
                        ctime_ns,
                        mode,
                    }) => {
                        payload.push(1);
                        payload.extend_from_slice(&dev.to_be_bytes());
                        payload.extend_from_slice(&ino.to_be_bytes());
                        payload.extend_from_slice(&ctime_ns.to_be_bytes());
                        payload.extend_from_slice(&mode.to_be_bytes());
                    }
                    Some(WcFingerprint::Windows {
                        volume_serial,
                        file_index,
                        creation_time_ns,
                        file_attributes,
                    }) => {
                        payload.push(2);
                        payload.extend_from_slice(&volume_serial.to_be_bytes());
                        payload.extend_from_slice(&file_index.to_be_bytes());
                        payload.extend_from_slice(&creation_time_ns.to_be_bytes());
                        payload.extend_from_slice(&file_attributes.to_be_bytes());
                    }
                    None => payload.push(0),
                }
            }
            put_u32_len(&mut payload, deletes.len())?;
            for path in deletes {
                put_bytes(&mut payload, path)?;
            }
            if let Some(tree) = base_tree {
                put_opt_id(&mut payload, Some(tree))?;
                let flags = *summary_flags & WcState::KNOWN_SUMMARY_FLAGS;
                payload.extend_from_slice(&flags.to_be_bytes());
                if let Some(stats) = base_tree_stats {
                    payload.extend_from_slice(&(stats.entries() as u64).to_be_bytes());
                    payload.extend_from_slice(&(stats.path_bytes() as u64).to_be_bytes());
                    payload.extend_from_slice(&(stats.max_depth() as u64).to_be_bytes());
                }
            }
        }
    }
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| KernelError::InvalidParams("wc-state journal frame exceeds u32"))?;
    let mut frame = Vec::with_capacity(payload.len().saturating_add(8));
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.extend_from_slice(&payload);
    let crc = pqvcs_kernel::crc32c(&frame);
    frame.extend_from_slice(&crc.to_be_bytes());
    Ok(frame)
}

/// Validates and replays `bytes` onto `state`.
///
/// Returns:
/// - `Ok(Some(JournalReplay))` when the journal matches the base generation.
///   All complete CRC32C-verified frames are replayed; if trailing bytes after
///   the 40-byte header are incomplete or fail the final frame's CRC32C check,
///   those tail bytes are discarded and `truncated_tail` is set to `true`.
/// - `Ok(None)` when the journal has a valid checksummed header bound to a
///   different (superseded) base generation.
/// - `Err(_)` on header corruption (truncated header, bad magic, bad header
///   CRC, empty journal), mid-journal frame checksum mismatch, or invalid
///   payload inside a checksum-valid frame.
pub(super) fn replay_journal(
    state: &mut WcState,
    base_len: u64,
    base_written_ms: u64,
    base_crc32c: u32,
    bytes: &[u8],
) -> Result<Option<JournalReplay>, DecodeError> {
    replay_journal_filtered(
        state,
        base_len,
        base_written_ms,
        base_crc32c,
        bytes,
        |_, _| true,
    )
}

#[derive(Default)]
struct JournalCoalescer<'a> {
    mutations: BTreeMap<&'a [u8], Option<WcRecord>>,
    latest_written_ms: Option<u64>,
    latest_base_tree: Option<(Option<ObjectId>, u64, Option<TreeStats>)>,
}

/// Validates and replays `bytes` onto `state`, retaining only upserts for
/// which `include_record(path, state_code)` returns `true` and deletes for
/// paths present in `state.records` (or matching `include_record(path, 2)`,
/// or added by an earlier frame in the same journal).
pub(super) fn replay_journal_filtered(
    state: &mut WcState,
    base_len: u64,
    base_written_ms: u64,
    base_crc32c: u32,
    bytes: &[u8],
    mut include_record: impl FnMut(&[u8], u64) -> bool,
) -> Result<Option<JournalReplay>, DecodeError> {
    let Some((hdr, mut rest)) = bytes.split_at_checked(JOURNAL_HEADER_LEN) else {
        return Err(DecodeError::Truncated);
    };
    let Some((magic, after_magic)) = hdr.split_at_checked(16) else {
        return Err(DecodeError::Truncated);
    };
    if magic != JOURNAL_MAGIC {
        return Err(invalid("wc-state journal magic"));
    }
    let Some((hdr_body, hdr_crc_slice)) = hdr.split_at_checked(36) else {
        return Err(DecodeError::Truncated);
    };
    let hdr_crc_arr: [u8; 4] = hdr_crc_slice
        .try_into()
        .map_err(|_| DecodeError::Truncated)?;
    if pqvcs_kernel::crc32c(hdr_body) != u32::from_be_bytes(hdr_crc_arr) {
        return Err(invalid("wc-state journal header checksum"));
    }
    let mut hdr_reader = Reader { rest: after_magic };
    let hdr_base_len = hdr_reader.u64()?;
    let hdr_base_written_ms = hdr_reader.u64()?;
    let hdr_base_crc32c = hdr_reader.u32()?;
    if (hdr_base_len, hdr_base_written_ms, hdr_base_crc32c)
        != (base_len, base_written_ms, base_crc32c)
    {
        return Ok(None);
    }

    if rest.is_empty() {
        return Err(invalid("wc-state journal empty"));
    }
    let mut frames = 0usize;
    let mut valid_len = JOURNAL_HEADER_LEN as u64;
    let mut truncated_tail = false;
    let mut coalescer = JournalCoalescer::default();
    while !rest.is_empty() {
        let Some((len_slice, after_len)) = rest.split_at_checked(4) else {
            truncated_tail = true;
            break;
        };
        let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
            truncated_tail = true;
            break;
        };
        let Ok(payload_len) = usize::try_from(u32::from_be_bytes(len_arr)) else {
            truncated_tail = true;
            break;
        };
        let Some((payload, after_payload)) = after_len.split_at_checked(payload_len) else {
            truncated_tail = true;
            break;
        };
        let Some((crc_slice, next_rest)) = after_payload.split_at_checked(4) else {
            truncated_tail = true;
            break;
        };
        let Ok(crc_arr) = <[u8; 4]>::try_from(crc_slice) else {
            truncated_tail = true;
            break;
        };
        let expected_crc = u32::from_be_bytes(crc_arr);
        let Some(covered_len) = payload_len.checked_add(4) else {
            truncated_tail = true;
            break;
        };
        let Some(covered) = rest.get(..covered_len) else {
            truncated_tail = true;
            break;
        };
        if pqvcs_kernel::crc32c(covered) != expected_crc {
            if next_rest.is_empty() {
                truncated_tail = true;
                break;
            }
            return Err(invalid("wc-state journal frame checksum"));
        }
        decode_frame_into_coalescer(state, payload, &mut include_record, &mut coalescer)?;
        rest = next_rest;
        valid_len = bytes.len().saturating_sub(rest.len()) as u64;
        frames = frames.saturating_add(1);
    }

    let mut upserts = Vec::new();
    let mut deletes = Vec::new();
    for (path, op) in coalescer.mutations {
        match op {
            Some(rec) => upserts.push((path.to_vec(), rec)),
            None => {
                if state.records.contains_key(path) {
                    deletes.push(path.to_vec());
                }
            }
        }
    }
    if !upserts.is_empty() || !deletes.is_empty() {
        state.records.apply_delta_trusted(&upserts, &deletes);
    }
    if let Some(written_ms) = coalescer.latest_written_ms {
        state.written_ms = written_ms;
    }
    if let Some((base_tree, summary_flags, base_tree_stats)) = coalescer.latest_base_tree {
        state.set_base_tree_with_stats(base_tree, summary_flags, base_tree_stats);
    }

    Ok(Some(JournalReplay {
        valid_len,
        frames,
        truncated_tail,
    }))
}

fn decode_frame_into_coalescer<'a>(
    state: &WcState,
    payload: &'a [u8],
    include_record: &mut impl FnMut(&[u8], u64) -> bool,
    coalescer: &mut JournalCoalescer<'a>,
) -> Result<(), DecodeError> {
    let mut r = Reader { rest: payload };
    let kind = r.u8()?;
    match kind {
        FRAME_KIND_TIMESTAMP_ONLY => {
            let written_ms = r.u64()?;
            r.finish()?;
            coalescer.latest_written_ms = Some(written_ms);
            Ok(())
        }
        FRAME_KIND_RECORDS
        | FRAME_KIND_RECORDS_WITH_BASE
        | FRAME_KIND_RECORDS_WITH_BASE_STATS
        | FRAME_KIND_RECORDS_WITH_BASE_STATS_UPPER => {
            let written_ms = r.u64()?;
            let upsert_count = r.count(MIN_JOURNAL_UPSERT_LEN)?;
            let mut frame_upserts = Vec::new();
            for _ in 0..upsert_count {
                let path = r.bytes()?;
                check_path(path)?;
                let code = r.u64()?;
                let kind_code = r.u64()?;
                let target = r.opt_id()?;
                let disk = r.opt_id()?;
                let size = r.u64()?;
                let mtime_ns = r.u64()?;
                let reason = r.bytes()?;
                let entry = match (EntryKind::from_code(kind_code), target) {
                    (Some(kind), Some(target)) => Some(Entry { kind, target }),
                    (None, None) if kind_code == 0 => None,
                    _ => return Err(invalid("wc-state entry")),
                };
                let keep = include_record(path, code);
                let path_state = if keep {
                    Some(decode_state(code, entry, disk, reason.to_vec())?)
                } else {
                    if matches!(code, 2 | 3) == reason.is_empty() {
                        return Err(invalid("wc-state record"));
                    }
                    None
                };
                let fingerprint = match r.u8()? {
                    0 => None,
                    1 => Some(WcFingerprint::Unix {
                        dev: r.u64()?,
                        ino: r.u64()?,
                        ctime_ns: r.u64()?,
                        mode: r.u32()?,
                    }),
                    2 => Some(WcFingerprint::Windows {
                        volume_serial: r.u32()?,
                        file_index: r.u64()?,
                        creation_time_ns: r.u64()?,
                        file_attributes: r.u32()?,
                    }),
                    _ => return Err(invalid("wc-state fingerprint")),
                };
                if let Some(path_state) = path_state {
                    frame_upserts.push((
                        path,
                        WcRecord {
                            state: path_state,
                            size,
                            mtime_ns,
                            fingerprint,
                        },
                    ));
                }
            }
            let delete_count = r.count(MIN_JOURNAL_DELETE_LEN)?;
            let mut frame_deletes = Vec::new();
            for _ in 0..delete_count {
                let path = r.bytes()?;
                check_path(path)?;
                let has_pending_upsert = matches!(coalescer.mutations.get(path), Some(Some(_)));
                if include_record(path, 2) || state.records.contains_key(path) || has_pending_upsert
                {
                    frame_deletes.push(path);
                }
            }
            let (base_tree, summary_flags, base_tree_stats) = if kind
                == FRAME_KIND_RECORDS_WITH_BASE
                || kind == FRAME_KIND_RECORDS_WITH_BASE_STATS
                || kind == FRAME_KIND_RECORDS_WITH_BASE_STATS_UPPER
            {
                let Some(tree_id) = r.opt_id()? else {
                    return Err(invalid("wc-state base_tree"));
                };
                let flags = r.u64()?;
                if flags & !WcState::KNOWN_SUMMARY_FLAGS != 0 {
                    return Err(invalid("wc-state summary_flags"));
                }
                let stats = if kind == FRAME_KIND_RECORDS_WITH_BASE_STATS
                    || kind == FRAME_KIND_RECORDS_WITH_BASE_STATS_UPPER
                {
                    let entries = usize::try_from(r.u64()?)
                        .map_err(|_| invalid("wc-state base_tree_stats"))?;
                    let path_bytes = usize::try_from(r.u64()?)
                        .map_err(|_| invalid("wc-state base_tree_stats"))?;
                    let max_depth = usize::try_from(r.u64()?)
                        .map_err(|_| invalid("wc-state base_tree_stats"))?;
                    let max_depth_exact = kind == FRAME_KIND_RECORDS_WITH_BASE_STATS;
                    Some(
                        TreeStats::from_verified_parts_with_exact(
                            entries,
                            path_bytes,
                            max_depth,
                            max_depth_exact,
                        )
                        .ok_or_else(|| invalid("wc-state base_tree_stats"))?,
                    )
                } else {
                    None
                };
                (Some(tree_id), flags, stats)
            } else {
                (None, 0, None)
            };
            r.finish()?;
            // Apply deletes before upserts to match `apply_delta_trusted`'s
            // within-frame precedence while preserving cross-frame last-write-wins.
            for path in frame_deletes {
                coalescer.mutations.insert(path, None);
            }
            for (path, rec) in frame_upserts {
                coalescer.mutations.insert(path, Some(rec));
            }
            coalescer.latest_written_ms = Some(written_ms);
            coalescer.latest_base_tree = Some((base_tree, summary_flags, base_tree_stats));
            Ok(())
        }
        _ => Err(invalid("wc-state journal frame kind")),
    }
}

fn put_u32_len(buf: &mut Vec<u8>, len: usize) -> Result<(), KernelError> {
    let n = u32::try_from(len)
        .map_err(|_| KernelError::InvalidParams("wc-state journal length exceeds u32"))?;
    buf.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), KernelError> {
    put_u32_len(buf, bytes.len())?;
    buf.extend_from_slice(bytes);
    Ok(())
}

fn put_opt_id(buf: &mut Vec<u8>, id: Option<&ObjectId>) -> Result<(), KernelError> {
    match id {
        Some(id) => {
            put_bytes(buf, id.alg().name().as_bytes())?;
            put_bytes(buf, id.digest())
        }
        None => put_bytes(buf, b""),
    }
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .rest
            .split_at_checked(n)
            .ok_or(DecodeError::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        self.take(1)?.first().copied().ok_or(DecodeError::Truncated)
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DecodeError::Truncated)?;
        Ok(u64::from_be_bytes(b))
    }

    fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.u32()?).map_err(|_| DecodeError::LengthExceedsInput)?;
        let (head, tail) = self
            .rest
            .split_at_checked(len)
            .ok_or(DecodeError::LengthExceedsInput)?;
        self.rest = tail;
        Ok(head)
    }

    fn count(&mut self, min_item_len: usize) -> Result<usize, DecodeError> {
        let count = usize::try_from(self.u32()?).map_err(|_| DecodeError::CountExceedsInput)?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or(DecodeError::CountExceedsInput)?;
        if needed > self.rest.len() {
            return Err(DecodeError::CountExceedsInput);
        }
        Ok(count)
    }

    fn opt_id(&mut self) -> Result<Option<ObjectId>, DecodeError> {
        let name = self.bytes()?;
        if name.is_empty() {
            return Ok(None);
        }
        let alg = HashAlgorithm::from_name(name).ok_or(invalid("object id algorithm"))?;
        let digest = self.bytes()?;
        ObjectId::from_digest(alg, digest)
            .map(Some)
            .map_err(|_| invalid("object id digest"))
    }

    fn finish(self) -> Result<(), DecodeError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }
}
