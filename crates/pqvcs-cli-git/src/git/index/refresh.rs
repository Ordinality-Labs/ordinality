//! Targeted in-process stat refresh for DIRC v2/v3 Git index files.
//!
//! After `git read-tree --reset`, entries unchanged since the previous index
//! already carry valid stat metadata, while newly added or modified entries
//! have zeroed stat fields. When the index uses DIRC v2/v3 without split-index,
//! we verify plain/CRLF/text zeroed entries in process and verify only zeroed
//! delegated entries (`filter`, `ident`, `working-tree-encoding`) with targeted
//! `git hash-object` calls, recomputing the trailing index checksum instead of
//! spawning a full-tree `git update-index -q --refresh`.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use pqvcs_kernel::git::{git_index_checksum, git_object_id, GitObjectType, ObjectFormat};

use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::{self, Cleaned};
use crate::git::export::VerifiedExportStat;

#[cfg(debug_assertions)]
#[doc(hidden)]
pub use super::dirc::stat_fields_from_mtime;
use super::dirc::{parse_dirc, system_time_to_u32_secs, DircEntry, StatFields};

/// Upper bound on file size read in process for blob-OID verification.
/// Larger files are left with zeroed stat fields so Git checks them on demand.
const MAX_IN_PROCESS_REFRESH_BYTES: u64 = 64 * 1024 * 1024;

/// Outcome of attempting an in-process targeted stat refresh on a temporary
/// Git index buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum TargetedRefresh {
    /// The index was verified in process and required no byte changes.
    Unchanged,
    /// One or more zeroed entries were refreshed in place and the trailing
    /// checksum was recomputed.
    Updated,
    /// The index format, split-index extension, or Git attributes/filters
    /// require falling back to `git update-index -q --refresh`.
    FallbackToGit,
}

struct ZeroedTarget<'a> {
    /// Entry byte offset in a raw DIRC buffer, or slice index in `&mut [DircEntry]`.
    slot: usize,
    mode: u32,
    oid: &'a [u8],
    path: &'a [u8],
}

/// Attempts to refresh zeroed stat entries directly on in-memory [`DircEntry`]
/// items before serialization. Returns [`TargetedRefresh::FallbackToGit`]
/// whenever unreadable/missing tracked attribute files or failing delegated
/// filters require falling back to Git.
#[doc(hidden)]
pub fn refresh_dirc_entries(
    git: &Git,
    cfg: &GitConfig,
    entries: &mut [DircEntry],
    index_write_time: SystemTime,
    export_hints: Option<&HashMap<Vec<u8>, VerifiedExportStat>>,
) -> TargetedRefresh {
    let mut tracked_attr_dirs = HashSet::new();
    let mut zeroed = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(dir) = tracked_gitattributes_dir(&entry.path, cfg.ignorecase) {
            tracked_attr_dirs.insert(dir);
        }
        if entry.stat.is_zeroed() && !entry.skip_worktree {
            zeroed.push(ZeroedTarget {
                slot: idx,
                mode: entry.mode,
                oid: entry.oid.as_slice(),
                path: entry.path.as_slice(),
            });
        }
    }

    if zeroed.is_empty() {
        return TargetedRefresh::Unchanged;
    }

    let Some(updates) = compute_zeroed_stat_updates(
        git,
        cfg,
        &tracked_attr_dirs,
        &zeroed,
        index_write_time,
        export_hints,
    ) else {
        return TargetedRefresh::FallbackToGit;
    };

    if updates.is_empty() {
        return TargetedRefresh::Unchanged;
    }

    for (idx, stat) in updates {
        if let Some(entry) = entries.get_mut(idx) {
            entry.stat = stat;
        }
    }
    TargetedRefresh::Updated
}

/// Attempts to refresh zeroed stat entries in a DIRC v2/v3 index buffer in
/// place. Returns [`TargetedRefresh::FallbackToGit`] whenever DIRC v4,
/// split-index, malformed data, unreadable/missing tracked attribute files, or
/// delegated Git filters (`filter`, `ident`, `working-tree-encoding`) apply to
/// a zeroed path.
#[doc(hidden)]
pub fn refresh_zeroed_entries(
    git: &Git,
    cfg: &GitConfig,
    buf: &mut [u8],
    index_write_time: SystemTime,
) -> TargetedRefresh {
    let Some(parsed) = parse_dirc(cfg.object_format, buf) else {
        return TargetedRefresh::FallbackToGit;
    };
    let body_end = parsed.body_end;

    let mut zeroed = Vec::new();
    let mut tracked_attr_dirs = HashSet::new();
    for entry in &parsed.entries {
        if let Some(dir) = tracked_gitattributes_dir(entry.path, cfg.ignorecase) {
            tracked_attr_dirs.insert(dir);
        }
        if entry.stat.is_zeroed()
            && entry.stage == 0
            && !entry.assume_valid
            && !entry.skip_worktree
            && !entry.intent_to_add
        {
            zeroed.push(ZeroedTarget {
                slot: entry.offset,
                mode: entry.mode,
                oid: entry.oid,
                path: entry.path,
            });
        }
    }

    if zeroed.is_empty() {
        return TargetedRefresh::Unchanged;
    }

    let Some(updates) = compute_zeroed_stat_updates(
        git,
        cfg,
        &tracked_attr_dirs,
        &zeroed,
        index_write_time,
        None,
    ) else {
        return TargetedRefresh::FallbackToGit;
    };
    drop(zeroed);
    drop(parsed);

    let mut updated = false;
    for (offset, stat) in updates {
        if stat.write_into(buf, offset).is_some() {
            updated = true;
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

/// Computes refreshed [`StatFields`] for matching zeroed targets without
/// mutating caller state. Returns `None` when Git fallback is required.
fn compute_zeroed_stat_updates(
    git: &Git,
    cfg: &GitConfig,
    tracked_attr_dirs: &HashSet<Vec<u8>>,
    zeroed: &[ZeroedTarget<'_>],
    index_write_time: SystemTime,
    export_hints: Option<&HashMap<Vec<u8>, VerifiedExportStat>>,
) -> Option<Vec<(usize, StatFields)>> {
    let index_write_sec = system_time_to_u32_secs(index_write_time);

    // Collect ancestor directories of all zeroed entries and load working-tree
    // attributes (core.attributesFile, root/ancestor .gitattributes, and
    // $GIT_DIR/info/attributes).
    let mut ancestor_dirs: Vec<&[u8]> = Vec::new();
    for entry in zeroed {
        for (offset, &byte) in entry.path.iter().enumerate() {
            if byte == b'/'
                && let Some(dir) = entry.path.get(..offset)
            {
                ancestor_dirs.push(dir);
            }
        }
    }
    let attrs = Attributes::from_work_tree(git, cfg, ancestor_dirs, tracked_attr_dirs).ok()?;

    // Resolve attributes for every zeroed regular file before computing updates.
    let mut regular_attrs = Vec::with_capacity(zeroed.len());
    for entry in zeroed {
        if matches!(entry.mode, 0o100644 | 0o100755) {
            let path_attrs = attrs.for_path(entry.path).ok()?;
            regular_attrs.push(Some(path_attrs));
        } else {
            regular_attrs.push(None);
        }
    }

    let root = git.work_tree();
    let mut updates = Vec::new();
    let mut delegated_candidates: Vec<(&ZeroedTarget<'_>, PathBuf, fs::Metadata)> = Vec::new();
    for (entry, path_attrs) in zeroed.iter().zip(regular_attrs.iter()) {
        let Some(rel) = relative_index_path(entry.path) else {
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
                if let Some(hint) = export_hints.and_then(|hints| hints.get(entry.path))
                    && hint.mode == entry.mode
                    && hint.oid.bytes() == entry.oid
                    && let Some(mut stat) = StatFields::from_metadata(&meta)
                    && stat == hint.stat
                {
                    stat.smudge_if_racy(index_write_sec);
                    updates.push((entry.slot, stat));
                    continue;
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
                    Err(_) => return None,
                };
                let actual = git_object_id(cfg.object_format, GitObjectType::Blob, &cleaned);
                let mut matches_index = actual.bytes() == entry.oid;
                if !matches_index && convert::needs_parent(path_attrs, cfg, &contents) {
                    let raw = git_object_id(cfg.object_format, GitObjectType::Blob, &contents);
                    matches_index = raw.bytes() == entry.oid;
                }
                if !matches_index {
                    continue;
                }
                if let Some(mut stat) = StatFields::from_metadata(&meta) {
                    stat.smudge_if_racy(index_write_sec);
                    updates.push((entry.slot, stat));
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
                    if actual.bytes() != entry.oid {
                        continue;
                    }
                    if let Some(mut stat) = StatFields::from_metadata(&meta) {
                        stat.smudge_if_racy(index_write_sec);
                        updates.push((entry.slot, stat));
                    }
                }
            }
            _ => {}
        }
    }

    if !delegated_candidates.is_empty() {
        let matched_indices =
            verify_delegated_entries(git, cfg.object_format, &delegated_candidates)?;
        for idx in matched_indices {
            if let Some((entry, _, meta)) = delegated_candidates.get(idx)
                && let Some(mut stat) = StatFields::from_metadata(meta)
            {
                stat.smudge_if_racy(index_write_sec);
                updates.push((entry.slot, stat));
            }
        }
    }

    Some(updates)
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
    candidates: &[(&ZeroedTarget<'_>, PathBuf, fs::Metadata)],
) -> Option<Vec<usize>> {
    let mut batch_indices = Vec::new();
    let mut single_indices = Vec::new();
    for (idx, (entry, _, _)) in candidates.iter().enumerate() {
        if is_safe_stdin_path(entry.path) {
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
            stdin.extend_from_slice(entry.path);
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
            if oid.as_slice() == entry.oid {
                matched.push(idx);
            }
        }
    }

    for idx in single_indices {
        let (entry, wt_path, _) = candidates.get(idx)?;
        let Ok(contents) = fs::read(wt_path) else {
            continue;
        };
        let path_arg = os_str_from_bytes(entry.path)?;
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
        if oid.as_slice() == entry.oid {
            matched.push(idx);
        }
    }

    Some(matched)
}
