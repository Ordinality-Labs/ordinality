//! Targeted in-process stat refresh for DIRC v2/v3 Git index files.
//!
//! After `git read-tree --reset`, entries unchanged since the previous index
//! already carry valid stat metadata, while newly added or modified entries
//! have zeroed stat fields. When the index uses DIRC v2/v3 without split-index
//! and no Git clean/smudge filters or CRLF conversions can apply, we can
//! refresh only the zeroed entries in process and recompute the trailing index
//! checksum instead of spawning a full-tree `git update-index -q --refresh`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::git::{git_index_checksum, git_object_id, GitObjectType, ObjectFormat};

use crate::git::binary::Git;
use crate::git::config::{AutoCrlf, GitConfig};

/// Upper bound on file size read in process for blob-OID verification.
/// Larger files are left with zeroed stat fields so Git checks them on demand.
const MAX_IN_PROCESS_REFRESH_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum attribute file size scanned for active rules; larger files fall back
/// to Git.
const MAX_ATTR_SCAN_BYTES: u64 = 1024 * 1024;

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
        use std::time::UNIX_EPOCH;
        let ctime = meta.created().ok()?.duration_since(UNIX_EPOCH).ok()?;
        let mtime = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        Some(Self {
            ctime_sec: u32::try_from(ctime.as_secs()).ok()?,
            ctime_nsec: ctime.subsec_nanos(),
            mtime_sec: u32::try_from(mtime.as_secs()).ok()?,
            mtime_nsec: mtime.subsec_nanos(),
            dev: 0,
            ino: 0,
            uid: 0,
            gid: 0,
            file_size: meta.len() as u32,
        })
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
/// split-index, malformed data, `core.autocrlf`, or active attribute rules
/// could affect conversion or index layout.
pub(super) fn refresh_zeroed_entries(
    git: &Git,
    cfg: &GitConfig,
    buf: &mut [u8],
) -> TargetedRefresh {
    if !matches!(cfg.autocrlf, AutoCrlf::False) {
        return TargetedRefresh::FallbackToGit;
    }
    if let Some(attr_file) = &cfg.attributes_file {
        if file_has_attribute_rules(&git.work_tree().join(attr_file)) {
            return TargetedRefresh::FallbackToGit;
        }
    }
    if file_has_attribute_rules(&git.common_dir().join("info").join("attributes")) {
        return TargetedRefresh::FallbackToGit;
    }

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
        if name == b".gitattributes" || name.ends_with(b"/.gitattributes") {
            return TargetedRefresh::FallbackToGit;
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

    // Check for untracked `.gitattributes` files in ancestor directories of
    // any zeroed entry before trusting raw working-tree bytes.
    let mut checked_dirs = HashSet::new();
    let root = git.work_tree();
    if dir_has_gitattributes(root, &mut checked_dirs) {
        return TargetedRefresh::FallbackToGit;
    }
    for entry in &zeroed {
        let Some(rel) = relative_index_path(&entry.path) else {
            return TargetedRefresh::FallbackToGit;
        };
        let mut cur = rel.parent();
        while let Some(dir) = cur {
            if dir.as_os_str().is_empty() {
                break;
            }
            if dir_has_gitattributes(&root.join(dir), &mut checked_dirs) {
                return TargetedRefresh::FallbackToGit;
            }
            cur = dir.parent();
        }
    }

    let mut updated = false;
    for entry in &zeroed {
        let Some(rel) = relative_index_path(&entry.path) else {
            continue;
        };
        let wt_path = root.join(rel);
        match entry.mode {
            0o100644 | 0o100755 => {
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
                let Ok(contents) = fs::read(&wt_path) else {
                    continue;
                };
                let actual = git_object_id(cfg.object_format, GitObjectType::Blob, &contents);
                if actual.bytes() != entry.oid.as_slice() {
                    continue;
                }
                if let Some(stat) = StatFields::from_metadata(&meta) {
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
                    if let Some(stat) = StatFields::from_metadata(&meta) {
                        if stat.write_into(buf, entry.offset).is_some() {
                            updated = true;
                        }
                    }
                }
            }
            _ => {}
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

fn dir_has_gitattributes(dir: &Path, checked: &mut HashSet<PathBuf>) -> bool {
    if !checked.insert(dir.to_path_buf()) {
        return false;
    }
    file_has_attribute_rules(&dir.join(".gitattributes"))
}

/// Returns `true` if `path` exists and may contain Git attribute rules (or
/// cannot be inspected safely, erring on the side of falling back to Git).
fn file_has_attribute_rules(path: &Path) -> bool {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    if !meta.is_file() || meta.len() > MAX_ATTR_SCAN_BYTES {
        return true;
    }
    if meta.len() == 0 {
        return false;
    }
    let Ok(bytes) = fs::read(path) else {
        return true;
    };
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
    bytes.split(|&b| b == b'\n').any(|line| {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        let first = trimmed.iter().find(|&&b| b != b' ' && b != b'\t');
        matches!(first, Some(&b) if b != b'#')
    })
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
