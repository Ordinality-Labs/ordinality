//! In-process Git index (`DIRC` v2/v3) tree-hash computation and tree reset.
//!
//! Eliminates `git write-tree` and `git read-tree --reset` subprocesses on
//! standard `RefStorage::Files` repositories while falling back automatically
//! to Git for DIRC v4, split-index (`link`), sparse-directory (`sdir`),
//! conflicted entries, intent-to-add entries, submodules (`0o160000`), or
//! non-loose/deflated changed trees.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::git::{git_index_checksum, git_object_id, GitId, GitObjectType, ObjectFormat};

use crate::git::binary::Git;
use crate::git::objects::{parse_tree, read_loose_stored_object, tree_body, GitTreeEntry};

/// Parsed DIRC v2/v3 index entry (stage 0, non-submodule, non-sparse).
#[derive(Clone)]
struct ParsedEntry<'a> {
    /// Raw 40-byte stat + mode block (`ctime`, `mtime`, `dev`, `ino`, `mode`,
    /// `uid`, `gid`, `file_size`).
    stat_block: [u8; 40],
    mode: u32,
    oid: &'a [u8],
    path: &'a [u8],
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

fn system_time_to_u32_secs(time: SystemTime) -> u32 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u32::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Parses a DIRC v2/v3 index buffer, verifying its trailing checksum and
/// rejecting unsupported versions, extensions (`link`, `sdir`), conflicts
/// (`stage != 0`), intent-to-add, skip-worktree, or submodules (`0o160000`).
fn parse_dirc<'a>(buf: &'a [u8], format: ObjectFormat) -> Option<Vec<ParsedEntry<'a>>> {
    let oid_len = format.digest_len();
    let min_len = 12usize.checked_add(oid_len)?;
    if buf.len() < min_len || buf.get(0..4) != Some(b"DIRC".as_slice()) {
        return None;
    }
    let version = read_u32_be(buf, 4)?;
    if version != 2 && version != 3 {
        return None;
    }
    let num_entries = usize::try_from(read_u32_be(buf, 8)?).ok()?;
    let body_end = buf.len().checked_sub(oid_len)?;
    let body = buf.get(..body_end)?;
    let checksum = buf.get(body_end..)?;
    if git_index_checksum(format, body).as_slice() != checksum {
        return None;
    }

    let oid_and_fixed = 40usize.checked_add(oid_len)?;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(num_entries.min(4096));
    for _ in 0..num_entries {
        let entry_start = pos;
        let flags_offset = entry_start.checked_add(oid_and_fixed)?;
        let flags_end = flags_offset.checked_add(2)?;
        if flags_end > body_end {
            return None;
        }
        let flags = read_u16_be(buf, flags_offset)?;
        let stage = (flags >> 12) & 0x3;
        if stage != 0 {
            return None;
        }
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
        // Reject skip-worktree (0x4000) and intent-to-add (0x2000).
        if (extended_flags & 0x6000) != 0 {
            return None;
        }
        if name_start >= body_end {
            return None;
        }
        let flag_name_len = usize::from(flags & 0x0FFF);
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
        if path.is_empty() || path.starts_with(b"/") || path.ends_with(b"/") {
            return None;
        }
        let raw_len = name_end.checked_sub(entry_start)?;
        let padded_len = raw_len.checked_add(8).map(|n| n & !7)?;
        let next_pos = entry_start.checked_add(padded_len)?;
        let padding = buf.get(name_end..next_pos)?;
        if next_pos > body_end || !padding.iter().all(|&b| b == 0) {
            return None;
        }
        let stat_slice = buf.get(entry_start..entry_start.checked_add(40)?)?;
        let stat_block: [u8; 40] = stat_slice.try_into().ok()?;
        let mode = read_u32_be(buf, entry_start.checked_add(24)?)?;
        // Reject submodules (gitlinks) and sparse directory entries.
        if !matches!(mode, 0o100644 | 0o100755 | 0o120000) {
            return None;
        }
        let oid = buf.get(entry_start.checked_add(40)?..flags_offset)?;
        entries.push(ParsedEntry {
            stat_block,
            mode,
            oid,
            path,
        });
        pos = next_pos;
    }

    // Walk extensions to reject split-index ("link") and sparse-dir ("sdir").
    while pos < body_end {
        let ext_sig_end = pos.checked_add(4)?;
        let ext_hdr_end = pos.checked_add(8)?;
        if ext_hdr_end > body_end {
            return None;
        }
        let sig = buf.get(pos..ext_sig_end)?;
        if sig == b"link" || sig == b"sdir" {
            return None;
        }
        let ext_size = usize::try_from(read_u32_be(buf, ext_sig_end)?).ok()?;
        let next_pos = ext_hdr_end.checked_add(ext_size)?;
        if next_pos > body_end {
            return None;
        }
        pos = next_pos;
    }
    if pos != body_end {
        return None;
    }

    Some(entries)
}

/// Computes the Git tree ID of `entries[start..end]` under directory prefix
/// `prefix`, optionally recording every directory's `(GitId, start..end)` range
/// into `dir_map` for O(1) subtree reuse during in-process index resets.
type SubtreeMap = HashMap<Vec<u8>, (GitId, usize, usize)>;

fn compute_subtree_hash<'a>(
    entries: &[ParsedEntry<'a>],
    start: usize,
    end: usize,
    prefix: &[u8],
    format: ObjectFormat,
    mut dir_map: Option<&mut SubtreeMap>,
) -> Option<GitId> {
    let mut tree_entries = Vec::new();
    let mut i = start;
    while i < end {
        let entry = entries.get(i)?;
        let rel = if prefix.is_empty() {
            entry.path
        } else {
            entry.path.strip_prefix(prefix)?.strip_prefix(b"/")?
        };
        if let Some(slash) = rel.iter().position(|&b| b == b'/') {
            let dir_name = rel.get(..slash)?;
            let mut sub_prefix = Vec::with_capacity(
                prefix
                    .len()
                    .saturating_add(1)
                    .saturating_add(dir_name.len()),
            );
            if !prefix.is_empty() {
                sub_prefix.extend_from_slice(prefix);
                sub_prefix.push(b'/');
            }
            sub_prefix.extend_from_slice(dir_name);
            let sub_start = i;
            i = i.saturating_add(1);
            while i < end {
                let p = entries.get(i)?.path;
                if p.len() > sub_prefix.len()
                    && p.starts_with(&sub_prefix)
                    && p.get(sub_prefix.len()) == Some(&b'/')
                {
                    i = i.saturating_add(1);
                } else {
                    break;
                }
            }
            let sub_id = compute_subtree_hash(
                entries,
                sub_start,
                i,
                &sub_prefix,
                format,
                dir_map.as_deref_mut(),
            )?;
            if let Some(map) = dir_map.as_deref_mut() {
                map.insert(sub_prefix, (sub_id.clone(), sub_start, i));
            }
            tree_entries.push(GitTreeEntry {
                mode: 0o040000,
                name: dir_name.to_vec(),
                id: sub_id,
            });
        } else {
            let id = GitId::new(format, entry.oid).ok()?;
            tree_entries.push(GitTreeEntry {
                mode: u64::from(entry.mode),
                name: rel.to_vec(),
                id,
            });
            i = i.saturating_add(1);
        }
    }
    let body = tree_body(&tree_entries).ok()?;
    Some(git_object_id(format, GitObjectType::Tree, &body))
}

/// Computes the Git tree ID corresponding to a DIRC v2/v3 index buffer without
/// spawning `git write-tree` or writing any objects. Returns `None` if the
/// index uses an unsupported version, extension, stage, or mode.
pub(super) fn compute_index_tree_id(bytes: &[u8], format: ObjectFormat) -> Option<GitId> {
    let entries = parse_dirc(bytes, format)?;
    compute_subtree_hash(&entries, 0, entries.len(), b"", format, None)
}

/// Builds an empty DIRC v2 index buffer with a valid trailing checksum.
pub(super) fn build_empty_dirc(format: ObjectFormat) -> Vec<u8> {
    let oid_len = format.digest_len();
    let mut buf = Vec::with_capacity(12usize.saturating_add(oid_len));
    buf.extend_from_slice(b"DIRC");
    buf.extend_from_slice(&2u32.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    let checksum = git_index_checksum(format, &buf);
    buf.extend_from_slice(&checksum);
    buf
}

struct TargetEntry {
    path: Vec<u8>,
    oid: Vec<u8>,
    stat_block: [u8; 40],
}

fn smudge_stat_block_if_racy(stat_block: &mut [u8; 40], index_write_sec: u32) {
    let mtime_sec =
        u32::from_be_bytes([stat_block[8], stat_block[9], stat_block[10], stat_block[11]]);
    if mtime_sec >= index_write_sec {
        stat_block[36..40].copy_from_slice(&0u32.to_be_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_tree_entries(
    git: &Git,
    format: ObjectFormat,
    tree_id: &GitId,
    prefix: &[u8],
    old_entries: &[ParsedEntry<'_>],
    old_by_path: &HashMap<&[u8], usize>,
    old_subtrees: &HashMap<Vec<u8>, (GitId, usize, usize)>,
    index_write_sec: u32,
    out: &mut Vec<TargetEntry>,
) -> Option<()> {
    // Fast path: if this entire subtree matches the old index, carry over all
    // its entries directly without reading or decompressing Git tree objects.
    if !prefix.is_empty() {
        if let Some((old_id, start, end)) = old_subtrees.get(prefix) {
            if old_id == tree_id {
                for old in old_entries.get(*start..*end)? {
                    let mut stat_block = old.stat_block;
                    smudge_stat_block_if_racy(&mut stat_block, index_write_sec);
                    out.push(TargetEntry {
                        path: old.path.to_vec(),
                        oid: old.oid.to_vec(),
                        stat_block,
                    });
                }
                return Some(());
            }
        }
    }

    let (kind, body) = read_loose_stored_object(git, tree_id)?;
    if kind != GitObjectType::Tree {
        return None;
    }
    let parsed = parse_tree(format, &body).ok()?;
    for entry in parsed {
        let mut full_path = Vec::with_capacity(
            prefix
                .len()
                .saturating_add(1)
                .saturating_add(entry.name.len()),
        );
        if !prefix.is_empty() {
            full_path.extend_from_slice(prefix);
            full_path.push(b'/');
        }
        full_path.extend_from_slice(&entry.name);
        match entry.mode {
            0o040000 => {
                collect_tree_entries(
                    git,
                    format,
                    &entry.id,
                    &full_path,
                    old_entries,
                    old_by_path,
                    old_subtrees,
                    index_write_sec,
                    out,
                )?;
            }
            0o100644 | 0o100755 | 0o120000 => {
                let mode = u32::try_from(entry.mode).ok()?;
                let mut stat_block = [0u8; 40];
                if let Some(&old_idx) = old_by_path.get(full_path.as_slice()) {
                    let old = old_entries.get(old_idx)?;
                    if old.mode == mode && old.oid == entry.id.bytes() {
                        stat_block = old.stat_block;
                        smudge_stat_block_if_racy(&mut stat_block, index_write_sec);
                    }
                }
                // Always write canonical mode into stat_block[24..28].
                stat_block[24..28].copy_from_slice(&mode.to_be_bytes());
                out.push(TargetEntry {
                    path: full_path,
                    oid: entry.id.bytes().to_vec(),
                    stat_block,
                });
            }
            // Submodule (0o160000) or unknown mode: fall back to git read-tree.
            _ => return None,
        }
    }
    Some(())
}

/// Builds a replacement DIRC v2 index buffer for `target_tree`, preserving stat
/// fields from unchanged entries in `expected_bytes` (with racy-git smudging)
/// and zeroing stat fields for added/modified entries so
/// `refresh::refresh_zeroed_entries` can refresh only changed files in process.
///
/// Returns `None` if `expected_bytes` uses an unsupported index format/feature,
/// or if any changed tree object cannot be read in process (e.g. packed or
/// deflated trees or submodules), signaling the caller to fall back to
/// `git read-tree --reset`.
pub(super) fn build_reset_dirc(
    git: &Git,
    format: ObjectFormat,
    target_tree: &GitId,
    expected_bytes: Option<&[u8]>,
    index_write_time: SystemTime,
) -> Option<Vec<u8>> {
    let index_write_sec = system_time_to_u32_secs(index_write_time);
    let old_entries = match expected_bytes {
        Some(bytes) => parse_dirc(bytes, format)?,
        None => Vec::new(),
    };
    let mut old_by_path: HashMap<&[u8], usize> = HashMap::with_capacity(old_entries.len());
    for (idx, entry) in old_entries.iter().enumerate() {
        old_by_path.insert(entry.path, idx);
    }
    let mut old_subtrees: HashMap<Vec<u8>, (GitId, usize, usize)> = HashMap::new();
    if !old_entries.is_empty() {
        compute_subtree_hash(
            &old_entries,
            0,
            old_entries.len(),
            b"",
            format,
            Some(&mut old_subtrees),
        )?;
    }

    let mut target_entries = Vec::with_capacity(old_entries.len().max(16));
    collect_tree_entries(
        git,
        format,
        target_tree,
        b"",
        &old_entries,
        &old_by_path,
        &old_subtrees,
        index_write_sec,
        &mut target_entries,
    )?;

    // DIRC index entries must be sorted strictly by raw path bytes.
    target_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let num_entries = u32::try_from(target_entries.len()).ok()?;
    let oid_len = format.digest_len();
    let est_entry = 40usize.saturating_add(oid_len).saturating_add(24);
    let est_total = 12usize
        .saturating_add(target_entries.len().saturating_mul(est_entry))
        .saturating_add(oid_len);
    let mut buf = Vec::with_capacity(est_total);
    buf.extend_from_slice(b"DIRC");
    buf.extend_from_slice(&2u32.to_be_bytes());
    buf.extend_from_slice(&num_entries.to_be_bytes());

    for entry in &target_entries {
        let entry_start = buf.len();
        buf.extend_from_slice(&entry.stat_block);
        buf.extend_from_slice(&entry.oid);
        let flags = u16::try_from(entry.path.len().min(0x0FFF)).ok()?;
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&entry.path);
        // DIRC v2/v3 pads each entry with 1..=8 NUL bytes to an 8-byte boundary.
        let raw_len = buf.len().checked_sub(entry_start)?;
        let padded_len = raw_len.checked_add(8)? & !7;
        buf.resize(entry_start.checked_add(padded_len)?, 0);
    }

    let checksum = git_index_checksum(format, &buf);
    buf.extend_from_slice(&checksum);
    Some(buf)
}
