//! Targeted in-process stat refresh for DIRC v2/v3 Git index files.
//!
//! After `git read-tree --reset`, entries unchanged since the previous index
//! already carry valid stat metadata, while newly added or modified entries
//! have zeroed stat fields. When the index uses DIRC v2/v3 without split-index,
//! we verify plain/CRLF/text zeroed entries in process and verify only zeroed
//! delegated entries (`filter`, `ident`, `working-tree-encoding`) with targeted
//! `git hash-object` calls, recomputing the trailing index checksum instead of
//! spawning a full-tree `git update-index -q --refresh`.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pqvcs_kernel::git::{git_index_checksum, git_object_id, GitObjectType, ObjectFormat};

use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::{self, Cleaned};

/// Upper bound on file size read in process for blob-OID verification.
/// Larger files are left with zeroed stat fields so Git checks them on demand.
const MAX_IN_PROCESS_REFRESH_BYTES: u64 = 64 * 1024 * 1024;

/// Outcome of attempting an in-process targeted stat refresh on a temporary
/// Git index buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TargetedRefresh {
    /// The index was verified in process and required no byte changes.
    Unchanged,
    /// One or more zeroed entries were refreshed in place and the trailing
    /// checksum was recomputed.
    Updated,
    /// The index format, split-index extension, or Git attributes/filters
    /// require falling back to `git update-index -q --refresh`.
    FallbackToGit,
}

struct ZeroedEntry {
    offset: usize,
    mode: u32,
    oid: Vec<u8>,
    path: Vec<u8>,
}

struct StatFields {
    ctime_sec: u32,
    ctime_nsec: u32,
    mtime_sec: u32,
    mtime_nsec: u32,
    dev: u32,
    ino: u32,
    uid: u32,
    gid: u32,
    file_size: u32,
}

impl StatFields {
    #[cfg(unix)]
    fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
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

    #[cfg(not(unix))]
    fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        stat_fields_from_mtime(meta.modified().ok()?, meta.len())
    }

    fn smudge_if_racy(&mut self, index_write_sec: u32) {
        if self.mtime_sec >= index_write_sec {
            self.file_size = 0;
        }
    }

    fn write_into(&self, buf: &mut [u8], offset: usize) -> Option<()> {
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
}

#[cfg(any(not(unix), test))]
fn stat_fields_from_mtime(mtime: SystemTime, file_size: u64) -> Option<StatFields> {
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

fn system_time_to_u32_secs(time: SystemTime) -> u32 {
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

/// Attempts to refresh zeroed stat entries in a DIRC v2/v3 index buffer in
/// place. Returns [`TargetedRefresh::FallbackToGit`] whenever DIRC v4,
/// split-index, malformed data, unreadable/missing tracked attribute files, or
/// delegated Git filters (`filter`, `ident`, `working-tree-encoding`) apply to
/// a zeroed path.
pub(super) fn refresh_zeroed_entries(
    git: &Git,
    cfg: &GitConfig,
    buf: &mut [u8],
    index_write_time: SystemTime,
) -> TargetedRefresh {
    let index_write_sec = system_time_to_u32_secs(index_write_time);
    let oid_len = match cfg.object_format {
        ObjectFormat::Sha1 => 20usize,
        ObjectFormat::Sha256 => 32usize,
    };
    let Some(min_len) = 12usize.checked_add(oid_len) else {
        return TargetedRefresh::FallbackToGit;
    };
    if buf.len() < min_len {
        return TargetedRefresh::FallbackToGit;
    }
    if buf.get(0..4) != Some(b"DIRC".as_slice()) {
        return TargetedRefresh::FallbackToGit;
    }
    let Some(version) = read_u32_be(buf, 4) else {
        return TargetedRefresh::FallbackToGit;
    };
    if version != 2 && version != 3 {
        return TargetedRefresh::FallbackToGit;
    }
    let Some(num_entries_u32) = read_u32_be(buf, 8) else {
        return TargetedRefresh::FallbackToGit;
    };
    let Ok(num_entries) = usize::try_from(num_entries_u32) else {
        return TargetedRefresh::FallbackToGit;
    };
    let Some(body_end) = buf.len().checked_sub(oid_len) else {
        return TargetedRefresh::FallbackToGit;
    };
    let (Some(body_slice), Some(checksum_slice)) = (buf.get(..body_end), buf.get(body_end..))
    else {
        return TargetedRefresh::FallbackToGit;
    };
    if git_index_checksum(cfg.object_format, body_slice).as_slice() != checksum_slice {
        return TargetedRefresh::FallbackToGit;
    }

    let Some(oid_and_fixed) = 40usize.checked_add(oid_len) else {
        return TargetedRefresh::FallbackToGit;
    };
    let mut pos = 12usize;
    let mut zeroed = Vec::new();
    let mut tracked_attr_dirs = HashSet::new();
    for _ in 0..num_entries {
        let entry_start = pos;
        let Some(flags_offset) = entry_start.checked_add(oid_and_fixed) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Some(flags_end) = flags_offset.checked_add(2) else {
            return TargetedRefresh::FallbackToGit;
        };
        if flags_end > body_end {
            return TargetedRefresh::FallbackToGit;
        }
        let Some(flags) = read_u16_be(buf, flags_offset) else {
            return TargetedRefresh::FallbackToGit;
        };
        let extended = (flags & 0x4000) != 0;
        if extended && version < 3 {
            return TargetedRefresh::FallbackToGit;
        }
        let (extended_flags, name_start) = if extended {
            let Some(ext_end) = flags_offset.checked_add(4) else {
                return TargetedRefresh::FallbackToGit;
            };
            if ext_end > body_end {
                return TargetedRefresh::FallbackToGit;
            }
            let Some(ext) = read_u16_be(buf, flags_end) else {
                return TargetedRefresh::FallbackToGit;
            };
            (ext, ext_end)
        } else {
            (0u16, flags_end)
        };
        if name_start >= body_end {
            return TargetedRefresh::FallbackToGit;
        }
        let flag_name_len = usize::from(flags & 0x0FFF);
        let name_end = if flag_name_len < 0x0FFF {
            let Some(end) = name_start.checked_add(flag_name_len) else {
                return TargetedRefresh::FallbackToGit;
            };
            if end >= body_end || buf.get(end) != Some(&0) {
                return TargetedRefresh::FallbackToGit;
            }
            end
        } else {
            let Some(tail) = buf.get(name_start..body_end) else {
                return TargetedRefresh::FallbackToGit;
            };
            let Some(rel) = tail.iter().position(|&b| b == 0) else {
                return TargetedRefresh::FallbackToGit;
            };
            let Some(end) = name_start.checked_add(rel) else {
                return TargetedRefresh::FallbackToGit;
            };
            end
        };
        let Some(name) = buf.get(name_start..name_end) else {
            return TargetedRefresh::FallbackToGit;
        };
        if name.is_empty() || name.starts_with(b"/") {
            return TargetedRefresh::FallbackToGit;
        }
        if let Some(dir) = tracked_gitattributes_dir(name, cfg.ignorecase) {
            tracked_attr_dirs.insert(dir);
        }
        let Some(raw_len) = name_end.checked_sub(entry_start) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Some(padded_len) = raw_len.checked_add(8).map(|n| n & !7) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Some(next_pos) = entry_start.checked_add(padded_len) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Some(padding) = buf.get(name_end..next_pos) else {
            return TargetedRefresh::FallbackToGit;
        };
        if next_pos > body_end || !padding.iter().all(|&b| b == 0) {
            return TargetedRefresh::FallbackToGit;
        }

        let stage = (flags >> 12) & 0x3;
        let assume_valid = (flags & 0x8000) != 0;
        let skip_worktree = (extended_flags & 0x4000) != 0;
        let intent_to_add = (extended_flags & 0x2000) != 0;
        let (Some(stat_head_end), Some(stat_tail_start), Some(stat_tail_end)) = (
            entry_start.checked_add(24),
            entry_start.checked_add(28),
            entry_start.checked_add(40),
        ) else {
            return TargetedRefresh::FallbackToGit;
        };
        let (Some(stat_head), Some(stat_tail)) = (
            buf.get(entry_start..stat_head_end),
            buf.get(stat_tail_start..stat_tail_end),
        ) else {
            return TargetedRefresh::FallbackToGit;
        };
        let stat_zeroed = stat_head.iter().all(|&b| b == 0) && stat_tail.iter().all(|&b| b == 0);
        if stat_zeroed && stage == 0 && !assume_valid && !skip_worktree && !intent_to_add {
            let Some(mode) = read_u32_be(buf, stat_head_end) else {
                return TargetedRefresh::FallbackToGit;
            };
            let Some(oid_slice) = buf.get(stat_tail_end..flags_offset) else {
                return TargetedRefresh::FallbackToGit;
            };
            zeroed.push(ZeroedEntry {
                offset: entry_start,
                mode,
                oid: oid_slice.to_vec(),
                path: name.to_vec(),
            });
        }
        pos = next_pos;
    }

    // Walk extensions to reject split-index ("link") and verify layout.
    while pos < body_end {
        let Some(ext_sig_end) = pos.checked_add(4) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Some(ext_hdr_end) = pos.checked_add(8) else {
            return TargetedRefresh::FallbackToGit;
        };
        if ext_hdr_end > body_end {
            return TargetedRefresh::FallbackToGit;
        }
        if buf.get(pos..ext_sig_end) == Some(b"link".as_slice()) {
            return TargetedRefresh::FallbackToGit;
        }
        let Some(ext_size_u32) = read_u32_be(buf, ext_sig_end) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Ok(ext_size) = usize::try_from(ext_size_u32) else {
            return TargetedRefresh::FallbackToGit;
        };
        let Some(next_pos) = ext_hdr_end.checked_add(ext_size) else {
            return TargetedRefresh::FallbackToGit;
        };
        if next_pos > body_end {
            return TargetedRefresh::FallbackToGit;
        }
        pos = next_pos;
    }
    if pos != body_end {
        return TargetedRefresh::FallbackToGit;
    }

    if zeroed.is_empty() {
        return TargetedRefresh::Unchanged;
    }

    // Collect ancestor directories of all zeroed entries and load working-tree
    // attributes (core.attributesFile, root/ancestor .gitattributes, and
    // $GIT_DIR/info/attributes).
    let mut ancestor_dirs: Vec<&[u8]> = Vec::new();
    for entry in &zeroed {
        for (offset, &byte) in entry.path.iter().enumerate() {
            if byte == b'/' {
                if let Some(dir) = entry.path.get(..offset) {
                    ancestor_dirs.push(dir);
                }
            }
        }
    }
    let Ok(attrs) = Attributes::from_work_tree(git, cfg, ancestor_dirs, &tracked_attr_dirs) else {
        return TargetedRefresh::FallbackToGit;
    };

    // Resolve attributes for every zeroed regular file before mutating `buf`.
    let mut regular_attrs = Vec::with_capacity(zeroed.len());
    for entry in &zeroed {
        if matches!(entry.mode, 0o100644 | 0o100755) {
            let Ok(path_attrs) = attrs.for_path(&entry.path) else {
                return TargetedRefresh::FallbackToGit;
            };
            regular_attrs.push(Some(path_attrs));
        } else {
            regular_attrs.push(None);
        }
    }

    let root = git.work_tree();
    let mut updated = false;
    let mut delegated_candidates: Vec<(&ZeroedEntry, PathBuf, fs::Metadata)> = Vec::new();
    for (entry, path_attrs) in zeroed.iter().zip(regular_attrs.iter()) {
        let Some(rel) = relative_index_path(&entry.path) else {
            continue;
        };
        let wt_path = root.join(rel);
        match entry.mode {
            0o100644 | 0o100755 => {
                let Some(path_attrs) = path_attrs.as_ref() else {
                    continue;
                };
                let Ok(meta) = fs::symlink_metadata(&wt_path) else {
                    continue;
                };
                if !meta.file_type().is_file() || meta.len() > MAX_IN_PROCESS_REFRESH_BYTES {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let is_exec = meta.permissions().mode() & 0o100 != 0;
                    if is_exec != (entry.mode == 0o100755) {
                        continue;
                    }
                }
                if convert::asks_git(path_attrs) {
                    delegated_candidates.push((entry, wt_path, meta));
                    continue;
                }
                let Ok(contents) = fs::read(&wt_path) else {
                    continue;
                };
                let cleaned = match convert::clean(path_attrs, cfg, &contents, None) {
                    Ok(Cleaned::Bytes(bytes)) => bytes,
                    Ok(Cleaned::AskGit) => {
                        delegated_candidates.push((entry, wt_path, meta));
                        continue;
                    }
                    Err(_) => return TargetedRefresh::FallbackToGit,
                };
                let actual = git_object_id(cfg.object_format, GitObjectType::Blob, &cleaned);
                let mut matches_index = actual.bytes() == entry.oid.as_slice();
                if !matches_index && convert::needs_parent(path_attrs, cfg, &contents) {
                    let raw = git_object_id(cfg.object_format, GitObjectType::Blob, &contents);
                    matches_index = raw.bytes() == entry.oid.as_slice();
                }
                if !matches_index {
                    continue;
                }
                if let Some(mut stat) = StatFields::from_metadata(&meta) {
                    stat.smudge_if_racy(index_write_sec);
                    if stat.write_into(buf, entry.offset).is_some() {
                        updated = true;
                    }
                }
            }
            0o120000 =>
            {
                #[cfg(unix)]
                if cfg.symlinks {
                    use std::os::unix::ffi::OsStrExt;
                    let Ok(meta) = fs::symlink_metadata(&wt_path) else {
                        continue;
                    };
                    if !meta.file_type().is_symlink() {
                        continue;
                    }
                    let Ok(target) = fs::read_link(&wt_path) else {
                        continue;
                    };
                    let actual = git_object_id(
                        cfg.object_format,
                        GitObjectType::Blob,
                        target.as_os_str().as_bytes(),
                    );
                    if actual.bytes() != entry.oid.as_slice() {
                        continue;
                    }
                    if let Some(mut stat) = StatFields::from_metadata(&meta) {
                        stat.smudge_if_racy(index_write_sec);
                        if stat.write_into(buf, entry.offset).is_some() {
                            updated = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !delegated_candidates.is_empty() {
        let Some(matched_indices) =
            verify_delegated_entries(git, cfg.object_format, &delegated_candidates)
        else {
            return TargetedRefresh::FallbackToGit;
        };
        for idx in matched_indices {
            if let Some((entry, _, meta)) = delegated_candidates.get(idx) {
                if let Some(mut stat) = StatFields::from_metadata(meta) {
                    stat.smudge_if_racy(index_write_sec);
                    if stat.write_into(buf, entry.offset).is_some() {
                        updated = true;
                    }
                }
            }
        }
    }

    if updated {
        let Some(body) = buf.get(..body_end) else {
            return TargetedRefresh::FallbackToGit;
        };
        let checksum = git_index_checksum(cfg.object_format, body);
        let Some(dest) = buf.get_mut(body_end..) else {
            return TargetedRefresh::FallbackToGit;
        };
        dest.copy_from_slice(&checksum);
        TargetedRefresh::Updated
    } else {
        TargetedRefresh::Unchanged
    }
}

fn tracked_gitattributes_dir(name: &[u8], ignore_case: bool) -> Option<Vec<u8>> {
    if ignore_case {
        if name.eq_ignore_ascii_case(b".gitattributes") {
            return Some(Vec::new());
        }
        let slash = name.iter().rposition(|&b| b == b'/')?;
        let base = name.get(slash.checked_add(1)?..)?;
        if base.eq_ignore_ascii_case(b".gitattributes") {
            return Some(name.get(..slash)?.to_ascii_lowercase());
        }
        return None;
    }
    if name == b".gitattributes" {
        return Some(Vec::new());
    }
    name.strip_suffix(b"/.gitattributes").map(<[u8]>::to_vec)
}

fn relative_index_path(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    let path = {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Path::new(OsStr::from_bytes(bytes))
    };
    #[cfg(not(unix))]
    let path = Path::new(std::str::from_utf8(bytes).ok()?);

    if path.as_os_str().is_empty() {
        return None;
    }
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => return None,
        }
    }
    Some(path.to_path_buf())
}

fn is_safe_stdin_path(path: &[u8]) -> bool {
    !path.is_empty()
        && !path.starts_with(b"-")
        && !path
            .iter()
            .any(|&b| matches!(b, 0 | b'\r' | b'\n' | b'\\' | b'"'))
}

fn parse_hex_oid(format: ObjectFormat, line: &[u8]) -> Option<Vec<u8>> {
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    let expected_len = match format {
        ObjectFormat::Sha1 => 20,
        ObjectFormat::Sha256 => 32,
    };
    let decoded = hex::decode(trimmed).ok()?;
    (decoded.len() == expected_len).then_some(decoded)
}

fn os_str_from_bytes(bytes: &[u8]) -> Option<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(OsStr::from_bytes(bytes))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(OsStr::new)
    }
}

/// Verifies zeroed delegated entries (`filter`, `ident`, `working-tree-encoding`)
/// against their working-tree files using read-only `git hash-object` calls on
/// only those zeroed paths. Returns the indices into `candidates` whose hashed
/// blob OID matches the index entry, or `None` if Git fails and the caller
/// should fall back to `git update-index -q --refresh`.
fn verify_delegated_entries(
    git: &Git,
    format: ObjectFormat,
    candidates: &[(&ZeroedEntry, PathBuf, fs::Metadata)],
) -> Option<Vec<usize>> {
    let mut batch_indices = Vec::new();
    let mut single_indices = Vec::new();
    for (idx, (entry, _, _)) in candidates.iter().enumerate() {
        if is_safe_stdin_path(&entry.path) {
            batch_indices.push(idx);
        } else {
            single_indices.push(idx);
        }
    }

    let mut matched = Vec::new();

    if !batch_indices.is_empty() {
        let mut stdin = Vec::new();
        for &idx in &batch_indices {
            let (entry, _, _) = candidates.get(idx)?;
            stdin.extend_from_slice(&entry.path);
            stdin.push(b'\n');
        }
        let stdout = git
            .run(
                &[OsStr::new("hash-object"), OsStr::new("--stdin-paths")],
                &stdin,
            )
            .ok()?;
        let lines: Vec<&[u8]> = stdout
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        if lines.len() != batch_indices.len() {
            return None;
        }
        for (&idx, line) in batch_indices.iter().zip(lines.iter()) {
            let oid = parse_hex_oid(format, line)?;
            let (entry, _, _) = candidates.get(idx)?;
            if oid.as_slice() == entry.oid.as_slice() {
                matched.push(idx);
            }
        }
    }

    for idx in single_indices {
        let (entry, wt_path, _) = candidates.get(idx)?;
        let Ok(contents) = fs::read(wt_path) else {
            continue;
        };
        let path_arg = os_str_from_bytes(&entry.path)?;
        let stdout = git
            .run(
                &[
                    OsStr::new("hash-object"),
                    OsStr::new("--stdin"),
                    OsStr::new("--path"),
                    path_arg,
                ],
                &contents,
            )
            .ok()?;
        let trimmed = stdout.strip_suffix(b"\n").unwrap_or(&stdout);
        let oid = parse_hex_oid(format, trimmed)?;
        if oid.as_slice() == entry.oid.as_slice() {
            matched.push(idx);
        }
    }

    Some(matched)
}

#[cfg(test)]
mod tests;
