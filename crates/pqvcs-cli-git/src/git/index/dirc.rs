//! Shared DIRC v2/v3/v4 Git index reader, writer, staged-tree hasher, and
//! in-memory target-tree merger.
//!
//! This module provides one validated DIRC v2/v3/v4 parser shared by
//! staged-tree capture, in-process index reset, and targeted stat refresh.
//! Non-standard index layouts (unknown lowercase mandatory extensions such as
//! `"link"` and `"sdir"`, mode `0o040000`, non-zero merge stages,
//! intent-to-add entries, or malformed data) return `None` for Git fallback.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{git_index_checksum, git_object_id, GitId, GitObjectType, ObjectFormat};

use crate::git::objects::{tree_body, GitTreeEntry, LooseWriter};

use super::{empty_tree, IndexSnapshot};

mod rebuild;
mod v4;
pub(super) use rebuild::build_replacement_entries;
#[doc(hidden)]
pub use rebuild::build_replacement_index;

/// Maximum directory nesting depth handled in process before falling back to Git.
pub(crate) const MAX_TREE_DEPTH: usize = 256;

#[cfg(debug_assertions)]
std::thread_local! {
    static DIRC_OBJECT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DIRC_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DIRC_SERIALIZES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(debug_assertions)]
fn record_dirc_object_read() {
    DIRC_OBJECT_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
fn record_dirc_parse() {
    DIRC_PARSES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(debug_assertions)]
fn record_dirc_serialize() {
    DIRC_SERIALIZES.with(|count| count.set(count.get().saturating_add(1)));
}

/// Resets and returns the number of Git object reads performed by
/// [`build_replacement_index`] on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_dirc_object_read_count() -> usize {
    DIRC_OBJECT_READS.with(|count| count.replace(0))
}

/// Resets and returns the number of full DIRC parses performed on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_dirc_parse_count() -> usize {
    DIRC_PARSES.with(|count| count.replace(0))
}

/// Resets and returns the number of DIRC serializations performed on the current thread.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn take_dirc_serialize_count() -> usize {
    DIRC_SERIALIZES.with(|count| count.replace(0))
}

/// Cached filesystem stat metadata stored in a DIRC v2/v3 index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(hidden)]
pub struct StatFields {
    pub ctime_sec: u32,
    pub ctime_nsec: u32,
    pub mtime_sec: u32,
    pub mtime_nsec: u32,
    pub dev: u32,
    pub ino: u32,
    pub uid: u32,
    pub gid: u32,
    pub file_size: u32,
}

impl StatFields {
    pub(crate) const ZERO: Self = Self {
        ctime_sec: 0,
        ctime_nsec: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        dev: 0,
        ino: 0,
        uid: 0,
        gid: 0,
        file_size: 0,
    };

    pub(super) fn is_zeroed(&self) -> bool {
        *self == Self::ZERO
    }

    #[cfg(unix)]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        Some(Self {
            ctime_sec: u32::try_from(meta.ctime()).ok()?,
            ctime_nsec: u32::try_from(meta.ctime_nsec()).ok()?,
            mtime_sec: u32::try_from(meta.mtime()).ok()?,
            mtime_nsec: u32::try_from(meta.mtime_nsec()).ok()?,
            dev: meta.dev() as u32,
            ino: meta.ino() as u32,
            uid: meta.uid(),
            gid: meta.gid(),
            file_size: meta.size() as u32,
        })
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    pub(crate) fn from_unix_stat(st: &rustix::fs::Stat) -> Option<Self> {
        Some(Self {
            ctime_sec: u32::try_from(st.st_ctime).ok()?,
            ctime_nsec: u32::try_from(st.st_ctime_nsec).ok()?,
            mtime_sec: u32::try_from(st.st_mtime).ok()?,
            mtime_nsec: u32::try_from(st.st_mtime_nsec).ok()?,
            dev: st.st_dev as u32,
            ino: st.st_ino as u32,
            uid: st.st_uid as u32,
            gid: st.st_gid as u32,
            file_size: st.st_size as u32,
        })
    }

    #[cfg(not(unix))]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        stat_fields_from_mtime(meta.modified().ok()?, meta.len())
    }

    #[doc(hidden)]
    pub fn smudge_if_racy(&mut self, index_write_sec: u32) {
        if self.mtime_sec >= index_write_sec {
            self.file_size = 0;
        }
    }

    pub(super) fn read_from(buf: &[u8], offset: usize) -> Option<Self> {
        Some(Self {
            ctime_sec: read_u32_be(buf, offset)?,
            ctime_nsec: read_u32_be(buf, offset.checked_add(4)?)?,
            mtime_sec: read_u32_be(buf, offset.checked_add(8)?)?,
            mtime_nsec: read_u32_be(buf, offset.checked_add(12)?)?,
            dev: read_u32_be(buf, offset.checked_add(16)?)?,
            ino: read_u32_be(buf, offset.checked_add(20)?)?,
            // offset + 24..28 is mode.
            uid: read_u32_be(buf, offset.checked_add(28)?)?,
            gid: read_u32_be(buf, offset.checked_add(32)?)?,
            file_size: read_u32_be(buf, offset.checked_add(36)?)?,
        })
    }

    pub(super) fn write_into(&self, buf: &mut [u8], offset: usize) -> Option<()> {
        write_u32_be(buf, offset, self.ctime_sec)?;
        write_u32_be(buf, offset.checked_add(4)?, self.ctime_nsec)?;
        write_u32_be(buf, offset.checked_add(8)?, self.mtime_sec)?;
        write_u32_be(buf, offset.checked_add(12)?, self.mtime_nsec)?;
        write_u32_be(buf, offset.checked_add(16)?, self.dev)?;
        write_u32_be(buf, offset.checked_add(20)?, self.ino)?;
        // offset + 24..28 is mode; preserve it verbatim.
        write_u32_be(buf, offset.checked_add(28)?, self.uid)?;
        write_u32_be(buf, offset.checked_add(32)?, self.gid)?;
        write_u32_be(buf, offset.checked_add(36)?, self.file_size)?;
        Some(())
    }

    fn extend_into(&self, out: &mut Vec<u8>, mode: u32) {
        out.extend_from_slice(&self.ctime_sec.to_be_bytes());
        out.extend_from_slice(&self.ctime_nsec.to_be_bytes());
        out.extend_from_slice(&self.mtime_sec.to_be_bytes());
        out.extend_from_slice(&self.mtime_nsec.to_be_bytes());
        out.extend_from_slice(&self.dev.to_be_bytes());
        out.extend_from_slice(&self.ino.to_be_bytes());
        out.extend_from_slice(&mode.to_be_bytes());
        out.extend_from_slice(&self.uid.to_be_bytes());
        out.extend_from_slice(&self.gid.to_be_bytes());
        out.extend_from_slice(&self.file_size.to_be_bytes());
    }
}

#[cfg(any(not(unix), debug_assertions))]
#[doc(hidden)]
pub fn stat_fields_from_mtime(mtime: SystemTime, file_size: u64) -> Option<StatFields> {
    let mtime = mtime.duration_since(UNIX_EPOCH).ok()?;
    let mtime_sec = u32::try_from(mtime.as_secs()).ok()?;
    let mtime_nsec = mtime.subsec_nanos();
    // Git for Windows `mingw_lstat` sets `st_ctime` from `ftLastWriteTime`
    // (same as `st_mtime`) rather than file creation time, and filesystems
    // that omit creation timestamps still have a valid modification time.
    Some(StatFields {
        ctime_sec: mtime_sec,
        ctime_nsec: mtime_nsec,
        mtime_sec,
        mtime_nsec,
        dev: 0,
        ino: 0,
        uid: 0,
        gid: 0,
        file_size: file_size as u32,
    })
}

pub(super) fn system_time_to_u32_secs(time: SystemTime) -> u32 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u32::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes: [u8; 2] = buf.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn read_u32_be(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(offset..end)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn write_u32_be(buf: &mut [u8], offset: usize, value: u32) -> Option<()> {
    let end = offset.checked_add(4)?;
    buf.get_mut(offset..end)?
        .copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// Returns the DIRC header version of a prior [`IndexSnapshot`], preferring
/// `snapshot.parsed` when present and falling back to the raw 4-byte header
/// version field when `snapshot.bytes` starts with `DIRC`.
pub(super) fn prior_dirc_version(snapshot: &IndexSnapshot) -> Option<u32> {
    if let Some(validated) = snapshot.parsed.as_deref() {
        return Some(validated.version);
    }
    let bytes = snapshot.bytes.as_deref()?;
    if bytes.get(0..4) != Some(b"DIRC".as_slice()) {
        return None;
    }
    read_u32_be(bytes, 4)
}

/// A borrowed entry parsed from a validated DIRC v2/v3/v4 index buffer.
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct DircEntryRef<'a> {
    pub(super) offset: usize,
    pub stat: StatFields,
    pub mode: u32,
    pub oid: &'a [u8],
    pub(super) stage: u8,
    pub(super) assume_valid: bool,
    pub(super) skip_worktree: bool,
    pub(super) intent_to_add: bool,
    pub path: Cow<'a, [u8]>,
}

/// A validated DIRC v2/v3/v4 index parsed from raw bytes.
#[derive(Debug)]
#[doc(hidden)]
pub struct ParsedDirc<'a> {
    pub(super) format: ObjectFormat,
    pub(super) body_end: usize,
    pub entries: Vec<DircEntryRef<'a>>,
    pub tree_extension: Option<&'a [u8]>,
    pub(super) has_non_zero_stage: bool,
    pub(super) has_intent_to_add: bool,
}

/// An owned DIRC v2/v3/v4 entry ready for serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct DircEntry {
    pub stat: StatFields,
    pub mode: u32,
    pub oid: Vec<u8>,
    pub skip_worktree: bool,
    pub path: Vec<u8>,
}

/// Offset-backed entry parsed from a validated DIRC v2/v3/v4 index buffer.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedDircEntry {
    pub(super) offset: usize,
    pub(super) stat: StatFields,
    pub(super) mode: u32,
    pub(super) oid_range: Range<usize>,
    pub(super) stage: u8,
    pub(super) assume_valid: bool,
    pub(super) skip_worktree: bool,
    pub(super) intent_to_add: bool,
    pub(super) path_range: Range<usize>,
}

/// Offset-backed validated DIRC v2/v3/v4 index with its verified trailing checksum.
///
/// Stores byte ranges into the original index buffer (for v2/v3) or into
/// `path_arena` (for v4 prefix-compressed paths) so it can be cached on
/// [`IndexSnapshot`] without self-referential lifetimes and reused across
/// staged-tree capture, `last-index-state` validation, and replacement index
/// construction.
#[derive(Debug, Clone)]
pub(crate) struct ValidatedDirc {
    pub(super) format: ObjectFormat,
    pub(super) version: u32,
    pub(super) body_end: usize,
    pub(super) checksum: Vec<u8>,
    pub(super) entries: Vec<ValidatedDircEntry>,
    pub(super) path_arena: Vec<u8>,
    pub(super) tree_extension_range: Option<Range<usize>>,
    pub(super) has_non_zero_stage: bool,
    pub(super) has_assume_valid: bool,
    pub(super) has_intent_to_add: bool,
}

impl ValidatedDirc {
    /// Materializes a borrowed [`ParsedDirc`] view backed by `buf` (and
    /// `self.path_arena` for DIRC v4 entries).
    pub(super) fn as_parsed<'a>(&'a self, buf: &'a [u8]) -> Option<ParsedDirc<'a>> {
        if buf.len() != self.body_end.checked_add(self.checksum.len())? {
            return None;
        }
        let path_source = if self.version == 4 {
            self.path_arena.as_slice()
        } else {
            buf
        };
        let mut entries = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            entries.push(DircEntryRef {
                offset: entry.offset,
                stat: entry.stat,
                mode: entry.mode,
                oid: buf.get(entry.oid_range.clone())?,
                stage: entry.stage,
                assume_valid: entry.assume_valid,
                skip_worktree: entry.skip_worktree,
                intent_to_add: entry.intent_to_add,
                path: Cow::Borrowed(path_source.get(entry.path_range.clone())?),
            });
        }
        let tree_extension = match &self.tree_extension_range {
            Some(range) => Some(buf.get(range.clone())?),
            None => None,
        };
        Some(ParsedDirc {
            format: self.format,
            body_end: self.body_end,
            entries,
            tree_extension,
            has_non_zero_stage: self.has_non_zero_stage,
            has_intent_to_add: self.has_intent_to_add,
        })
    }

    /// Consumes `self` into a [`ParsedDirc`] borrowing v2/v3 paths zero-copy
    /// from `buf` and taking owned slices from `path_arena` for DIRC v4.
    fn into_parsed<'a>(self, buf: &'a [u8]) -> Option<ParsedDirc<'a>> {
        if buf.len() != self.body_end.checked_add(self.checksum.len())? {
            return None;
        }
        let mut entries = Vec::with_capacity(self.entries.len());
        for entry in self.entries {
            let path = if self.version == 4 {
                Cow::Owned(self.path_arena.get(entry.path_range)?.to_vec())
            } else {
                Cow::Borrowed(buf.get(entry.path_range)?)
            };
            entries.push(DircEntryRef {
                offset: entry.offset,
                stat: entry.stat,
                mode: entry.mode,
                oid: buf.get(entry.oid_range)?,
                stage: entry.stage,
                assume_valid: entry.assume_valid,
                skip_worktree: entry.skip_worktree,
                intent_to_add: entry.intent_to_add,
                path,
            });
        }
        let tree_extension = match self.tree_extension_range {
            Some(range) => Some(buf.get(range)?),
            None => None,
        };
        Some(ParsedDirc {
            format: self.format,
            body_end: self.body_end,
            entries,
            tree_extension,
            has_non_zero_stage: self.has_non_zero_stage,
            has_intent_to_add: self.has_intent_to_add,
        })
    }

    /// Extracts sorted `skip_worktree` paths from `buf`, returning `None` if
    /// buffer lengths do not match or if non-zero merge stages / intent-to-add
    /// entries require falling back to `git ls-files -z -t`.
    pub(super) fn sparse_paths(&self, buf: &[u8]) -> Option<Vec<Vec<u8>>> {
        if self.has_non_zero_stage || self.has_intent_to_add {
            return None;
        }
        if buf.len() != self.body_end.checked_add(self.checksum.len())? {
            return None;
        }
        let path_source = if self.version == 4 {
            self.path_arena.as_slice()
        } else {
            buf
        };
        let mut paths = BTreeSet::new();
        for entry in &self.entries {
            if entry.skip_worktree {
                paths.insert(path_source.get(entry.path_range.clone())?.to_vec());
            }
        }
        Some(paths.into_iter().collect())
    }
}

/// Verifies the trailing DIRC checksum of a Git index buffer (v2, v3, or v4)
/// and returns the verified trailing checksum slice when valid.
pub(super) fn verify_dirc_checksum(format: ObjectFormat, buf: &[u8]) -> Option<&[u8]> {
    let oid_len = format.digest_len();
    let min_len = 12usize.checked_add(oid_len)?;
    if buf.len() < min_len || buf.get(0..4) != Some(b"DIRC".as_slice()) {
        return None;
    }
    let body_end = buf.len().checked_sub(oid_len)?;
    let (body_slice, checksum_slice) = (buf.get(..body_end)?, buf.get(body_end..)?);
    if git_index_checksum(format, body_slice).as_slice() != checksum_slice {
        return None;
    }
    Some(checksum_slice)
}

/// Parses and validates a DIRC v2/v3/v4 index buffer into an offset-backed
/// [`ValidatedDirc`] with its verified trailing checksum.
pub(super) fn parse_dirc_validated(format: ObjectFormat, buf: &[u8]) -> Option<ValidatedDirc> {
    #[cfg(debug_assertions)]
    record_dirc_parse();

    let oid_len = format.digest_len();
    let min_len = 12usize.checked_add(oid_len)?;
    if buf.len() < min_len {
        return None;
    }
    if buf.get(0..4) != Some(b"DIRC".as_slice()) {
        return None;
    }
    let version = read_u32_be(buf, 4)?;
    if version != 2 && version != 3 && version != 4 {
        return None;
    }
    let num_entries = usize::try_from(read_u32_be(buf, 8)?).ok()?;
    let body_end = buf.len().checked_sub(oid_len)?;
    let checksum_slice = verify_dirc_checksum(format, buf)?;

    let oid_and_fixed = 40usize.checked_add(oid_len)?;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(num_entries.min(4096));
    let mut path_arena = Vec::new();
    let mut prev_v4_path_range = 0usize..0usize;
    let mut has_non_zero_stage = false;
    let mut has_assume_valid = false;
    let mut has_intent_to_add = false;

    for _ in 0..num_entries {
        let entry_start = pos;
        let flags_offset = entry_start.checked_add(oid_and_fixed)?;
        let flags_end = flags_offset.checked_add(2)?;
        if flags_end > body_end {
            return None;
        }
        let flags = read_u16_be(buf, flags_offset)?;
        let extended = (flags & 0x4000) != 0;
        if extended && version < 3 {
            return None;
        }
        let (extended_flags, name_start) = if extended {
            let ext_end = flags_offset.checked_add(4)?;
            if ext_end > body_end {
                return None;
            }
            (read_u16_be(buf, flags_end)?, ext_end)
        } else {
            (0u16, flags_end)
        };
        if name_start >= body_end {
            return None;
        }
        let flag_name_len = usize::from(flags & 0x0FFF);
        let (path_range, next_pos) = if version == 4 {
            let (range, next_pos) = v4::decode_v4_path(
                buf,
                name_start,
                body_end,
                flag_name_len,
                &prev_v4_path_range,
                &mut path_arena,
            )?;
            prev_v4_path_range = range.clone();
            (range, next_pos)
        } else {
            let name_end = if flag_name_len < 0x0FFF {
                let end = name_start.checked_add(flag_name_len)?;
                if end >= body_end || buf.get(end) != Some(&0) {
                    return None;
                }
                end
            } else {
                let tail = buf.get(name_start..body_end)?;
                let rel = tail.iter().position(|&b| b == 0)?;
                name_start.checked_add(rel)?
            };
            let path = buf.get(name_start..name_end)?;
            if path.is_empty() || path.starts_with(b"/") {
                return None;
            }
            let raw_len = name_end.checked_sub(entry_start)?;
            let padded_len = raw_len.checked_add(8).map(|n| n & !7)?;
            let next_pos = entry_start.checked_add(padded_len)?;
            let padding = buf.get(name_end..next_pos)?;
            if next_pos > body_end || !padding.iter().all(|&b| b == 0) {
                return None;
            }
            (name_start..name_end, next_pos)
        };

        let stat = StatFields::read_from(buf, entry_start)?;
        let mode = read_u32_be(buf, entry_start.checked_add(24)?)?;
        if mode & 0o170000 == 0o040000 {
            return None;
        }
        let oid_start = entry_start.checked_add(40)?;
        let stage = ((flags >> 12) & 0x3) as u8;
        let assume_valid = (flags & 0x8000) != 0;
        let skip_worktree = (extended_flags & 0x4000) != 0;
        let intent_to_add = (extended_flags & 0x2000) != 0;
        if stage != 0 {
            has_non_zero_stage = true;
        }
        if assume_valid {
            has_assume_valid = true;
        }
        if intent_to_add {
            has_intent_to_add = true;
        }
        entries.push(ValidatedDircEntry {
            offset: entry_start,
            stat,
            mode,
            oid_range: oid_start..flags_offset,
            stage,
            assume_valid,
            skip_worktree,
            intent_to_add,
            path_range,
        });
        pos = next_pos;
    }

    let mut tree_extension_range = None;
    let mut saw_tree_extension = false;
    while pos < body_end {
        let ext_sig_end = pos.checked_add(4)?;
        let ext_hdr_end = pos.checked_add(8)?;
        if ext_hdr_end > body_end {
            return None;
        }
        let sig = buf.get(pos..ext_sig_end)?;
        let ext_size = usize::try_from(read_u32_be(buf, ext_sig_end)?).ok()?;
        let next_pos = ext_hdr_end.checked_add(ext_size)?;
        if next_pos > body_end {
            return None;
        }
        if sig == b"TREE" {
            if saw_tree_extension {
                tree_extension_range = None;
            } else {
                tree_extension_range = Some(ext_hdr_end..next_pos);
                saw_tree_extension = true;
            }
        } else if sig.first().is_some_and(u8::is_ascii_lowercase) {
            return None;
        }
        pos = next_pos;
    }
    if pos != body_end {
        return None;
    }

    Some(ValidatedDirc {
        format,
        version,
        body_end,
        checksum: checksum_slice.to_vec(),
        entries,
        path_arena,
        tree_extension_range,
        has_non_zero_stage,
        has_assume_valid,
        has_intent_to_add,
    })
}

/// Parses a DIRC v2/v3/v4 buffer into an owned [`ValidatedDirc`] when the
/// caller may or may not know `ObjectFormat`.
pub(super) fn parse_dirc_validated_auto(
    buf: &[u8],
    expected_format: Option<ObjectFormat>,
) -> Option<ValidatedDirc> {
    if let Some(format) = expected_format {
        return parse_dirc_validated(format, buf);
    }
    parse_dirc_validated(ObjectFormat::Sha1, buf)
        .or_else(|| parse_dirc_validated(ObjectFormat::Sha256, buf))
}

/// Parses and validates a DIRC v2/v3/v4 index buffer for `format`, rejecting
/// unknown lowercase mandatory extensions (e.g. `"link"`, `"sdir"`),
/// mode `0o040000`, bad checksums, and malformed layouts.
#[doc(hidden)]
pub fn parse_dirc(format: ObjectFormat, buf: &[u8]) -> Option<ParsedDirc<'_>> {
    parse_dirc_validated(format, buf)?.into_parsed(buf)
}

/// Serializes `entries` into a valid DIRC v2/v3/v4 index with trailing
/// checksum and no `TREE` or `REUC` extensions, returning both the serialized
/// bytes and the trailing DIRC checksum. Writes DIRC version 4 when
/// `target_version == Some(4)`, DIRC version 3 when any entry sets
/// `skip_worktree`, and DIRC version 2 otherwise. Entries are sorted in raw
/// path byte order.
pub(crate) fn serialize_dirc_with_checksum(
    format: ObjectFormat,
    entries: &[DircEntry],
    target_version: Option<u32>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    #[cfg(debug_assertions)]
    record_dirc_serialize();

    let oid_len = format.digest_len();
    let num_entries = u32::try_from(entries.len()).ok()?;
    let mut sorted: Vec<&DircEntry> = entries.iter().collect();
    sorted.sort_by(|left, right| left.path.cmp(&right.path));
    let version: u32 = if target_version == Some(4) {
        4
    } else if sorted.iter().any(|entry| entry.skip_worktree) {
        3
    } else {
        2
    };

    let mut out = Vec::with_capacity(
        12usize
            .saturating_add(oid_len)
            .saturating_add(sorted.len().saturating_mul(64)),
    );
    out.extend_from_slice(b"DIRC");
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&num_entries.to_be_bytes());

    let mut prev_path: &[u8] = &[];
    for entry in sorted {
        if entry.oid.len() != oid_len
            || entry.path.is_empty()
            || entry.path.starts_with(b"/")
            || entry.path.contains(&0)
        {
            return None;
        }
        if !prev_path.is_empty() && prev_path == entry.path.as_slice() {
            return None;
        }

        let entry_start = out.len();
        entry.stat.extend_into(&mut out, entry.mode);
        out.extend_from_slice(&entry.oid);
        let mut flags = entry.path.len().min(0x0FFF) as u16;
        if entry.skip_worktree {
            flags |= 0x4000;
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&0x4000u16.to_be_bytes());
        } else {
            out.extend_from_slice(&flags.to_be_bytes());
        }
        if version == 4 {
            v4::encode_v4_path(prev_path, &entry.path, &mut out)?;
        } else {
            out.extend_from_slice(&entry.path);
            let raw_len = out.len().checked_sub(entry_start)?;
            let rem = raw_len & 7;
            let pad = 8usize.checked_sub(rem)?;
            out.resize(out.len().checked_add(pad)?, 0);
        }
        prev_path = entry.path.as_slice();
    }

    let checksum = git_index_checksum(format, &out);
    out.extend_from_slice(&checksum);
    Some((out, checksum))
}

/// Serializes `entries` into a valid DIRC v2/v3 index with trailing checksum
/// and no `TREE` or `REUC` extensions. Entries are sorted in raw path byte
/// order.
#[doc(hidden)]
pub fn serialize_dirc(format: ObjectFormat, entries: &[DircEntry]) -> Option<Vec<u8>> {
    serialize_dirc_with_checksum(format, entries, None).map(|(buf, _)| buf)
}

/// Computes the staged root tree ID in process for a snapshot, or returns `None`
/// if the caller should fall back to `git write-tree`.
pub(super) fn compute_staged_tree_for_snapshot(
    snapshot: &IndexSnapshot,
    expected_format: Option<ObjectFormat>,
) -> Option<GitId> {
    let Some(bytes) = snapshot.bytes.as_deref() else {
        return expected_format.map(empty_tree);
    };
    let parsed = match snapshot.parsed.as_deref() {
        Some(validated) if expected_format.is_none_or(|fmt| validated.format == fmt) => {
            validated.as_parsed(bytes)?
        }
        _ => return None,
    };
    compute_staged_tree(&parsed)
}

/// Writes the staged Git tree hierarchy in process for a snapshot through
/// `writer`, returning `Ok(Some(root_id))` when every tree object (including
/// the empty tree for an empty or absent index) was staged in `writer`, or
/// `Ok(None)` if the caller should fall back to `git write-tree`.
///
/// Always walks `parsed.entries` rather than trusting a `TREE` cache-tree
/// extension so every tree object is guaranteed present in `.git/objects/`
/// after `writer.flush()`.
pub(super) fn write_staged_tree_for_snapshot(
    snapshot: &IndexSnapshot,
    expected_format: Option<ObjectFormat>,
    writer: &LooseWriter,
) -> Result<Option<GitId>, CliError> {
    let Some(bytes) = snapshot.bytes.as_deref() else {
        if expected_format.is_none() {
            return Ok(None);
        }
        let id = writer.write(GitObjectType::Tree, &[])?;
        return Ok(Some(id));
    };
    let parsed = match snapshot.parsed.as_deref() {
        Some(validated) if expected_format.is_none_or(|fmt| validated.format == fmt) => {
            let Some(parsed) = validated.as_parsed(bytes) else {
                return Ok(None);
            };
            parsed
        }
        _ => return Ok(None),
    };
    if parsed.has_non_zero_stage || parsed.has_intent_to_add {
        return Ok(None);
    }
    if parsed.entries.is_empty() {
        let id = writer.write(GitObjectType::Tree, &[])?;
        return Ok(Some(id));
    }
    hash_entries_as_tree(parsed.format, &parsed.entries, Some(writer))
}

/// Computes the staged root tree ID from a validated DIRC v2/v3 index.
///
/// Uses the root `TREE` cache-tree extension when it covers all entries, or
/// hashes hierarchical `GitTreeEntry` lists with `tree_body` and `git_object_id`.
#[doc(hidden)]
pub fn compute_staged_tree(parsed: &ParsedDirc<'_>) -> Option<GitId> {
    if parsed.has_non_zero_stage || parsed.has_intent_to_add {
        return None;
    }
    if parsed.entries.is_empty() {
        return Some(empty_tree(parsed.format));
    }
    if let Some(tree_ext) = parsed.tree_extension
        && let Some(root_id) =
            parse_valid_root_cache_tree(parsed.format, tree_ext, parsed.entries.len())
    {
        return Some(root_id);
    }
    hash_entries_as_tree(parsed.format, &parsed.entries, None)
        .ok()
        .flatten()
}

fn parse_ascii_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse::<usize>().ok()
}

/// Parses the root entry of a Git `TREE` cache-tree extension.
///
/// Returns `Some(GitId)` only when the root path is empty, the entry count is
/// non-negative and equals `expected_entries`, and the root tree OID is present.
fn parse_valid_root_cache_tree(
    format: ObjectFormat,
    payload: &[u8],
    expected_entries: usize,
) -> Option<GitId> {
    // Root node path component is empty, terminated by NUL.
    let rest = payload.strip_prefix(b"\0")?;
    let space = rest.iter().position(|&b| b == b' ')?;
    let count_bytes = rest.get(..space)?;
    let entry_count = parse_ascii_usize(count_bytes)?;
    if entry_count != expected_entries {
        return None;
    }
    let after_space = rest.get(space.checked_add(1)?..)?;
    let newline = after_space.iter().position(|&b| b == b'\n')?;
    let subtree_count = parse_ascii_usize(after_space.get(..newline)?)?;
    let after_newline = after_space.get(newline.checked_add(1)?..)?;
    let oid_len = format.digest_len();
    let oid_bytes = after_newline.get(..oid_len)?;
    if subtree_count == 0 && after_newline.len() != oid_len {
        return None;
    }
    GitId::new(format, oid_bytes).ok()
}

#[derive(Default)]
struct TreeNode {
    files: BTreeMap<Vec<u8>, GitTreeEntry>,
    dirs: BTreeMap<Vec<u8>, TreeNode>,
}

pub(crate) fn is_valid_index_leaf_mode(mode: u32) -> bool {
    matches!(mode, 0o100644 | 0o100755 | 0o120000 | 0o160000)
}

fn hash_entries_as_tree(
    format: ObjectFormat,
    entries: &[DircEntryRef<'_>],
    writer: Option<&LooseWriter>,
) -> Result<Option<GitId>, CliError> {
    let mut root = TreeNode::default();
    for entry in entries {
        if !is_valid_index_leaf_mode(entry.mode) {
            return Ok(None);
        }
        let Ok(id) = GitId::new(format, entry.oid) else {
            return Ok(None);
        };
        let mut parts = entry.path.split(|&b| b == b'/');
        let mut components: Vec<&[u8]> = Vec::new();
        for part in &mut parts {
            if part.is_empty() || part == b"." || part == b".." {
                return Ok(None);
            }
            components.push(part);
        }
        let Some((leaf, dir_parts)) = components.split_last() else {
            return Ok(None);
        };
        if dir_parts.len() > MAX_TREE_DEPTH {
            return Ok(None);
        }
        let mut node = &mut root;
        for dir in dir_parts {
            if node.files.contains_key(*dir) {
                return Ok(None);
            }
            node = node.dirs.entry((*dir).to_vec()).or_default();
        }
        if node.dirs.contains_key(*leaf) || node.files.contains_key(*leaf) {
            return Ok(None);
        }
        node.files.insert(
            (*leaf).to_vec(),
            GitTreeEntry {
                mode: u64::from(entry.mode),
                name: (*leaf).to_vec(),
                id,
            },
        );
    }
    hash_tree_node(format, &root, 0, writer)
}

fn hash_tree_node(
    format: ObjectFormat,
    node: &TreeNode,
    depth: usize,
    writer: Option<&LooseWriter>,
) -> Result<Option<GitId>, CliError> {
    if depth > MAX_TREE_DEPTH {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(node.files.len().saturating_add(node.dirs.len()));
    for file in node.files.values() {
        entries.push(file.clone());
    }
    let Some(next_depth) = depth.checked_add(1) else {
        return Ok(None);
    };
    for (name, child) in &node.dirs {
        let Some(child_id) = hash_tree_node(format, child, next_depth, writer)? else {
            return Ok(None);
        };
        entries.push(GitTreeEntry {
            mode: 0o040000,
            name: name.clone(),
            id: child_id,
        });
    }
    let Ok(body) = tree_body(&entries) else {
        return Ok(None);
    };
    let id = match writer {
        Some(writer) => writer.write(GitObjectType::Tree, &body)?,
        None => git_object_id(format, GitObjectType::Tree, &body),
    };
    Ok(Some(id))
}
