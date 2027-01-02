//! Targeted in-process stat refresh for DIRC v2/v3/v4 Git index files.
//!
//! After `git read-tree --reset`, entries unchanged since the previous index
//! already carry valid stat metadata, while newly added or modified entries
//! have zeroed stat fields. When the index uses DIRC v2/v3/v4 without
//! split-index, we verify plain/CRLF/text zeroed entries in process and verify
//! only zeroed delegated entries (`filter`, `ident`, `working-tree-encoding`)
//! with targeted `git hash-object` calls, recomputing the trailing index
//! checksum instead of spawning a full-tree `git update-index -q --refresh`.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::time::SystemTime;

use pqvcs_cli_core::helpers::os_str_from_bytes;
use pqvcs_kernel::git::{git_index_checksum, git_object_id, GitObjectType, ObjectFormat};

use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::{self, Cleaned};
use crate::git::export::VerifiedExportStat;
#[cfg(unix)]
use crate::git::worktree_resolver::SafeSymlink;
#[cfg(debug_assertions)]
#[doc(hidden)]
pub use crate::git::worktree_resolver::{
    take_regular_file_open_count, take_regular_file_stat_count,
};
use crate::git::worktree_resolver::{SafeOpen, SafeRead, SafeStat, WorktreeResolver};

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
    let mut tracked_attr_paths: Vec<&[u8]> = Vec::new();
    let mut zeroed = Vec::new();
    let mut all_entries_ascii = true;
    let mut entries_sorted = true;
    let mut prev_path: Option<&[u8]> = None;
    for (idx, entry) in entries.iter().enumerate() {
        let path = entry.path.as_slice();
        if cfg.ignorecase {
            if all_entries_ascii && !path.is_ascii() {
                all_entries_ascii = false;
            }
            if entries_sorted
                && let Some(prev) = prev_path
                && prev > path
            {
                entries_sorted = false;
            }
            prev_path = Some(path);
        }
        if let Some(dir) = tracked_gitattributes_dir(path, cfg.ignorecase) {
            tracked_attr_dirs.insert(dir);
            if cfg.ignorecase {
                tracked_attr_paths.push(path);
            }
        }
        if entry.stat.is_zeroed() && !entry.skip_worktree {
            zeroed.push(ZeroedTarget {
                slot: idx,
                mode: entry.mode,
                oid: entry.oid.as_slice(),
                path,
            });
        }
    }

    if zeroed.is_empty() {
        return TargetedRefresh::Unchanged;
    }
    if cfg.ignorecase
        && has_scoped_case_collision(
            entries.len(),
            |idx| {
                entries
                    .get(idx)
                    .map_or(&[][..], |entry| entry.path.as_slice())
            },
            all_entries_ascii,
            entries_sorted,
            &zeroed,
            &tracked_attr_paths,
        )
    {
        return TargetedRefresh::FallbackToGit;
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

/// Attempts to refresh zeroed stat entries in a DIRC v2/v3/v4 index buffer in
/// place. Returns [`TargetedRefresh::FallbackToGit`] whenever split-index,
/// malformed data, unreadable/missing tracked attribute files, or delegated
/// Git filters (`filter`, `ident`, `working-tree-encoding`) apply to a zeroed
/// path.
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
    let mut tracked_attr_paths: Vec<&[u8]> = Vec::new();
    let mut all_entries_ascii = true;
    let mut entries_sorted = true;
    let mut prev_path: Option<&[u8]> = None;
    for entry in &parsed.entries {
        let path: &[u8] = entry.path.as_ref();
        if cfg.ignorecase {
            if all_entries_ascii && !path.is_ascii() {
                all_entries_ascii = false;
            }
            if entries_sorted
                && let Some(prev) = prev_path
                && prev > path
            {
                entries_sorted = false;
            }
            prev_path = Some(path);
        }
        if let Some(dir) = tracked_gitattributes_dir(path, cfg.ignorecase) {
            tracked_attr_dirs.insert(dir);
            if cfg.ignorecase {
                tracked_attr_paths.push(path);
            }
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
                path,
            });
        }
    }

    if zeroed.is_empty() {
        return TargetedRefresh::Unchanged;
    }
    if cfg.ignorecase
        && has_scoped_case_collision(
            parsed.entries.len(),
            |idx| {
                parsed
                    .entries
                    .get(idx)
                    .map_or(&[][..], |entry| entry.path.as_ref())
            },
            all_entries_ascii,
            entries_sorted,
            &zeroed,
            &tracked_attr_paths,
        )
    {
        return TargetedRefresh::FallbackToGit;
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
    drop(tracked_attr_paths);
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
    let mut resolver = WorktreeResolver::new(git.work_tree(), cfg.ignorecase);
    let attrs =
        Attributes::from_work_tree(git, cfg, ancestor_dirs, tracked_attr_dirs, &mut resolver)
            .ok()?;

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

    let mut updates = Vec::new();
    let mut delegated_candidates: Vec<(&ZeroedTarget<'_>, StatFields)> = Vec::new();
    for (entry, path_attrs) in zeroed.iter().zip(regular_attrs.iter()) {
        match entry.mode {
            0o100644 | 0o100755 => {
                let Some(path_attrs) = path_attrs.as_ref() else {
                    continue;
                };
                let matching_hint = export_hints
                    .and_then(|hints| hints.get(entry.path))
                    .filter(|hint| hint.mode == entry.mode && hint.oid.bytes() == entry.oid);
                let asks_git = convert::asks_git(path_attrs);
                if matching_hint.is_some() || asks_git {
                    let SafeStat::Regular {
                        mut stat,
                        len,
                        #[cfg(unix)]
                        is_executable,
                    } = resolver.stat_regular_file(entry.path)
                    else {
                        continue;
                    };
                    if len > MAX_IN_PROCESS_REFRESH_BYTES {
                        continue;
                    }
                    #[cfg(unix)]
                    if is_executable != (entry.mode == 0o100755) {
                        continue;
                    }
                    if let Some(hint) = matching_hint
                        && stat == hint.stat
                    {
                        stat.smudge_if_racy(index_write_sec);
                        updates.push((entry.slot, stat));
                        continue;
                    }
                    if asks_git {
                        delegated_candidates.push((entry, stat));
                        continue;
                    }
                }
                let SafeOpen::File(opened) = resolver.open_regular_file(entry.path) else {
                    continue;
                };
                let meta = opened.metadata();
                if meta.len() > MAX_IN_PROCESS_REFRESH_BYTES {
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
                let Some(mut stat) = StatFields::from_metadata(meta) else {
                    continue;
                };
                let SafeRead::Bytes(contents) = opened.read_bounded(MAX_IN_PROCESS_REFRESH_BYTES)
                else {
                    continue;
                };
                let cleaned = match convert::clean(path_attrs, cfg, &contents, None) {
                    Ok(Cleaned::Bytes(bytes)) => bytes,
                    Ok(Cleaned::AskGit) => {
                        delegated_candidates.push((entry, stat));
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
                stat.smudge_if_racy(index_write_sec);
                updates.push((entry.slot, stat));
            }
            0o120000 =>
            {
                #[cfg(unix)]
                if cfg.symlinks {
                    let SafeSymlink::Symlink { mut stat, target } =
                        resolver.read_symlink(entry.path)
                    else {
                        continue;
                    };
                    let actual = git_object_id(cfg.object_format, GitObjectType::Blob, &target);
                    if actual.bytes() != entry.oid {
                        continue;
                    }
                    stat.smudge_if_racy(index_write_sec);
                    updates.push((entry.slot, stat));
                }
            }
            _ => {}
        }
    }

    if !delegated_candidates.is_empty() {
        let matched_indices =
            verify_delegated_entries(git, cfg.object_format, &delegated_candidates, &mut resolver)?;
        for idx in matched_indices {
            if let Some((entry, stat)) = delegated_candidates.get(idx) {
                let mut stat = *stat;
                stat.smudge_if_racy(index_write_sec);
                updates.push((entry.slot, stat));
            }
        }
    }

    Some(updates)
}

fn has_scoped_case_collision<'a, F>(
    entry_count: usize,
    path_at: F,
    all_entries_ascii: bool,
    entries_sorted: bool,
    zeroed: &[ZeroedTarget<'a>],
    tracked_attr_paths: &[&'a [u8]],
) -> bool
where
    F: Fn(usize) -> &'a [u8],
{
    let target_count = zeroed.len().saturating_add(tracked_attr_paths.len());
    if all_entries_ascii
        && entries_sorted
        && target_count > 0
        && target_count.saturating_mul(8) <= entry_count
    {
        return has_scoped_case_collision_sorted_ascii(
            entry_count,
            &path_at,
            zeroed
                .iter()
                .map(|entry| entry.path)
                .chain(tracked_attr_paths.iter().copied()),
        );
    }
    has_scoped_case_collision_linear(
        (0..entry_count).map(&path_at),
        zeroed
            .iter()
            .map(|entry| entry.path)
            .chain(tracked_attr_paths.iter().copied()),
        target_count,
    )
}

fn has_scoped_case_collision_linear<'a>(
    all_paths: impl Iterator<Item = &'a [u8]>,
    targets: impl Iterator<Item = &'a [u8]>,
    target_cap: usize,
) -> bool {
    let mut target_folded: HashMap<Vec<u8>, &'a [u8]> = HashMap::with_capacity(target_cap);
    for path in targets {
        let folded = folded_index_key(path);
        if let Some(&existing) = target_folded.get(&folded) {
            if existing != path {
                return true;
            }
        } else {
            target_folded.insert(folded, path);
        }
    }

    let mut scratch = Vec::new();
    for path in all_paths {
        fold_index_key_into(path, &mut scratch);
        if let Some(&target_path) = target_folded.get(scratch.as_slice())
            && target_path != path
        {
            return true;
        }
    }
    false
}

/// Zero-allocation `O(K * L * log N)` ASCII case-collision check against a
/// byte-sorted slice of ASCII paths.
fn has_scoped_case_collision_sorted_ascii<'a, F>(
    entry_count: usize,
    path_at: &F,
    targets: impl Iterator<Item = &'a [u8]>,
) -> bool
where
    F: Fn(usize) -> &'a [u8],
{
    if entry_count == 0 {
        return false;
    }
    for target in targets {
        if has_ascii_case_collision_in_sorted(entry_count, path_at, target) {
            return true;
        }
    }
    false
}

fn has_ascii_case_collision_in_sorted<'a, F>(entry_count: usize, path_at: &F, target: &[u8]) -> bool
where
    F: Fn(usize) -> &'a [u8],
{
    has_ascii_case_collision_range(path_at, target, 0, entry_count, 0, false)
}

fn partition_point_range(
    mut lo: usize,
    mut hi: usize,
    mut pred: impl FnMut(usize) -> bool,
) -> usize {
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) >> 1);
        if pred(mid) {
            lo = mid.saturating_add(1);
        } else {
            hi = mid;
        }
    }
    lo
}

fn byte_subrange<'a, F>(path_at: &F, lo: usize, hi: usize, pos: usize, want: u8) -> (usize, usize)
where
    F: Fn(usize) -> &'a [u8],
{
    let sub_lo = partition_point_range(lo, hi, |idx| path_at(idx).get(pos) < Some(&want));
    let sub_hi = partition_point_range(sub_lo, hi, |idx| path_at(idx).get(pos) <= Some(&want));
    (sub_lo, sub_hi)
}

fn has_ascii_case_collision_range<'a, F>(
    path_at: &F,
    target: &[u8],
    mut lo: usize,
    mut hi: usize,
    mut pos: usize,
    mut differs_so_far: bool,
) -> bool
where
    F: Fn(usize) -> &'a [u8],
{
    loop {
        let count = hi.saturating_sub(lo);
        if count == 0 {
            return false;
        }
        if count == 1 {
            let candidate = path_at(lo);
            return candidate.len() == target.len()
                && candidate != target
                && candidate.eq_ignore_ascii_case(target);
        }
        let Some(&byte) = target.get(pos) else {
            // Every path in `[lo, hi)` shares the prefix of length `target.len()`
            // and is sorted, so any path of exact length `target.len()` is at `lo`.
            return differs_so_far && path_at(lo).len() == target.len();
        };
        let next_pos = pos.saturating_add(1);
        if byte.is_ascii_alphabetic() {
            let upper = byte.to_ascii_uppercase();
            let lower = byte.to_ascii_lowercase();
            let (u_lo, u_hi) = byte_subrange(path_at, lo, hi, pos, upper);
            let (l_lo, l_hi) = byte_subrange(path_at, u_hi, hi, pos, lower);
            let u_len = u_hi.saturating_sub(u_lo);
            let l_len = l_hi.saturating_sub(l_lo);
            let u_diff = differs_so_far || upper != byte;
            let l_diff = differs_so_far || lower != byte;
            match (u_len, l_len) {
                (0, 0) => return false,
                (_, 0) => {
                    lo = u_lo;
                    hi = u_hi;
                    pos = next_pos;
                    differs_so_far = u_diff;
                }
                (0, _) => {
                    lo = l_lo;
                    hi = l_hi;
                    pos = next_pos;
                    differs_so_far = l_diff;
                }
                // Heavy-light recursion: recurse on the smaller subrange and
                // tail-loop on the larger subrange to cap stack depth at O(log N).
                _ if u_len <= l_len => {
                    if has_ascii_case_collision_range(path_at, target, u_lo, u_hi, next_pos, u_diff)
                    {
                        return true;
                    }
                    lo = l_lo;
                    hi = l_hi;
                    pos = next_pos;
                    differs_so_far = l_diff;
                }
                _ => {
                    if has_ascii_case_collision_range(path_at, target, l_lo, l_hi, next_pos, l_diff)
                    {
                        return true;
                    }
                    lo = u_lo;
                    hi = u_hi;
                    pos = next_pos;
                    differs_so_far = u_diff;
                }
            }
        } else {
            let (sub_lo, sub_hi) = byte_subrange(path_at, lo, hi, pos, byte);
            lo = sub_lo;
            hi = sub_hi;
            pos = next_pos;
        }
    }
}

fn folded_index_key(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    fold_index_key_into(path, &mut out);
    out
}

fn fold_index_key_into(path: &[u8], out: &mut Vec<u8>) {
    out.clear();
    if path.is_ascii() {
        out.reserve(path.len());
        out.extend(path.iter().map(u8::to_ascii_lowercase));
        return;
    }
    match std::str::from_utf8(path) {
        Ok(text) => out.extend_from_slice(text.to_lowercase().as_bytes()),
        Err(_) => {
            out.reserve(path.len());
            out.extend(path.iter().map(u8::to_ascii_lowercase));
        }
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

fn verify_delegated_batch_chunk(
    git: &Git,
    format: ObjectFormat,
    candidates: &[(&ZeroedTarget<'_>, StatFields)],
    chunk: &[usize],
) -> Option<Vec<usize>> {
    let mut stdin = Vec::new();
    for &idx in chunk {
        let (entry, _) = candidates.get(idx)?;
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
    if lines.len() != chunk.len() {
        return None;
    }
    let mut matched = Vec::new();
    for (&idx, line) in chunk.iter().zip(lines.iter()) {
        let oid = parse_hex_oid(format, line)?;
        let (entry, _) = candidates.get(idx)?;
        if oid.as_slice() == entry.oid {
            matched.push(idx);
        }
    }
    Some(matched)
}

/// Verifies zeroed delegated entries (`filter`, `ident`, `working-tree-encoding`)
/// against their working-tree files using read-only `git hash-object` calls on
/// only those zeroed paths. Returns the indices into `candidates` whose hashed
/// blob OID matches the index entry, or `None` if Git fails and the caller
/// should fall back to `git update-index -q --refresh`.
fn verify_delegated_entries(
    git: &Git,
    format: ObjectFormat,
    candidates: &[(&ZeroedTarget<'_>, StatFields)],
    resolver: &mut WorktreeResolver,
) -> Option<Vec<usize>> {
    let mut batch_indices = Vec::new();
    let mut single_indices = Vec::new();
    for (idx, (entry, _)) in candidates.iter().enumerate() {
        if is_safe_stdin_path(entry.path) {
            batch_indices.push(idx);
        } else {
            single_indices.push(idx);
        }
    }

    let mut matched = Vec::new();

    if !batch_indices.is_empty() {
        let worker_count =
            convert::filter_worker_count(batch_indices.len(), convert::MIN_ITEMS_PER_CLEAN_WORKER);
        if worker_count == 1 {
            matched.extend(verify_delegated_batch_chunk(
                git,
                format,
                candidates,
                &batch_indices,
            )?);
        } else {
            let env_snapshot = pqvcs_cli_core::env::snapshot_overrides();
            let chunk_size = batch_indices.len().div_ceil(worker_count).max(1);
            let chunks: Vec<&[usize]> = batch_indices.chunks(chunk_size).collect();
            let worker_results: Vec<Option<Vec<usize>>> = std::thread::scope(|scope| {
                let handles: Vec<_> = chunks
                    .into_iter()
                    .map(|chunk| {
                        let env_snapshot = &env_snapshot;
                        scope.spawn(move || {
                            env_snapshot.apply_scoped(|| {
                                verify_delegated_batch_chunk(git, format, candidates, chunk)
                            })
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().ok().flatten())
                    .collect()
            });
            for chunk_matched in worker_results {
                matched.extend(chunk_matched?);
            }
        }
    }

    for idx in single_indices {
        let (entry, _) = candidates.get(idx)?;
        let SafeRead::Bytes(contents) =
            resolver.read_regular_file(entry.path, MAX_IN_PROCESS_REFRESH_BYTES)
        else {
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

#[cfg(test)]
mod tests;
