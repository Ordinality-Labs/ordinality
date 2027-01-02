//! Fast-path `RefStorage::Files` state reader.
//!
//! Scans loose refs before reading `packed-refs` so a concurrent
//! `git pack-refs` (which atomically replaces `packed-refs` before unlinking
//! loose ref files) can never cause a ref to disappear from the snapshot.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_cli_core::helpers::{os_bytes, os_str_from_bytes};
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::mapping::Mapping;
use super::loose_commit::{inspect_tag_object, object_is_commit, LazyPackStore, LooseTagTarget};
use super::txn::{evict_folded_ref, find_folded_ref, fold_ref_key};
use super::{
    byte_lines, is_managed_ref_name, packed_refs, parse_git_id, valid_ref_name, FastRead, GitState,
    LooseRefBudget, MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES,
};

#[allow(clippy::too_many_arguments)]
fn scan_loose_dir(
    dir: &Path,
    prefix: &[u8],
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    folding: NameFolding,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
    mut allowed_symref: Option<(&[u8], &mut Option<Vec<u8>>)>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::GitData("Git loose ref is not a regular file"));
        }
        Ok(_) => return Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(CliError::io(dir, e)),
    }

    let mut stack = vec![(dir.to_path_buf(), prefix.to_vec(), 0usize)];
    while let Some((current_dir, current_prefix, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => return Err(CliError::io(current_dir.as_path(), e)),
        };
        for entry in entries {
            if !budget.take_entry() {
                return Ok(true);
            }
            let entry = entry.map_err(|e| CliError::io(current_dir.as_path(), e))?;
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(true);
                }
                Err(e) => return Err(CliError::io(path.as_path(), e)),
            };
            let os = entry.file_name();
            let Some(name) = os_bytes(&os) else {
                return Ok(true);
            };
            let mut ref_name = current_prefix.clone();
            ref_name.push(b'/');
            ref_name.extend_from_slice(&name);
            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if !budget.allows_depth(next_depth) {
                    return Ok(true);
                }
                stack.push((path, ref_name, next_depth));
            } else if file_type.is_file() {
                if let Some((allowed_name, slot)) = allowed_symref.as_mut()
                    && ref_name.as_slice() == *allowed_name
                {
                    let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                        Ok(BoundedFile::Bytes(data)) => data,
                        Ok(BoundedFile::NotFound) => return Ok(true),
                        Ok(BoundedFile::NotRegular) => {
                            return Err(CliError::GitData("Git loose ref is not a regular file"));
                        }
                        Ok(BoundedFile::TooLarge) => {
                            return Err(CliError::GitData("Git loose ref exceeds size limit"));
                        }
                        Err(e) => return Err(CliError::io(path.as_path(), e)),
                    };
                    if let Some(rest) = data.strip_prefix(b"ref:") {
                        let target = trim_ascii_whitespace(rest);
                        if !valid_ref_name(target) {
                            return Ok(true);
                        }
                        **slot = Some(target.to_vec());
                        continue;
                    }
                    let lines = byte_lines(&data);
                    let Some(line) = lines.first() else {
                        return Ok(true);
                    };
                    if lines.len() != 1 {
                        return Ok(true);
                    }
                    let Some(id) = parse_git_id(format, line) else {
                        return Ok(true);
                    };
                    if let Some(folded) = folded_keys.as_deref_mut() {
                        evict_folded_ref(folding, folded, &ref_name, refs, None);
                    }
                    refs.insert(ref_name, id);
                    continue;
                }
                if !is_managed_ref_name(&ref_name) {
                    continue;
                }
                if !valid_ref_name(&ref_name) {
                    return Ok(true);
                }
                let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                    Ok(BoundedFile::Bytes(data)) => data,
                    Ok(BoundedFile::NotFound) => return Ok(true),
                    Ok(BoundedFile::NotRegular) => {
                        return Err(CliError::GitData("Git loose ref is not a regular file"));
                    }
                    Ok(BoundedFile::TooLarge) => {
                        return Err(CliError::GitData("Git loose ref exceeds size limit"));
                    }
                    Err(e) => return Err(CliError::io(path.as_path(), e)),
                };
                if data.starts_with(b"ref:") {
                    return Ok(true);
                }
                let lines = byte_lines(&data);
                let Some(line) = lines.first() else {
                    return Ok(true);
                };
                if lines.len() != 1 {
                    return Ok(true);
                }
                let Some(id) = parse_git_id(format, line) else {
                    return Ok(true);
                };
                if let Some(folded) = folded_keys.as_deref_mut() {
                    evict_folded_ref(folding, folded, &ref_name, refs, None);
                }
                refs.insert(ref_name, id);
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(false)
}

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((first, rest)) = data.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    while let Some((last, rest)) = data.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    data
}

type LooseTagEntry = (Vec<u8>, GitId);

fn scan_loose_tag_entries(
    git_dir: &Path,
    format: ObjectFormat,
    budget: &mut LooseRefBudget,
) -> Result<Option<Vec<LooseTagEntry>>, CliError> {
    let dir = git_dir.join("refs").join("tags");
    let has_loose_tags_dir = match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => true,
        Ok(meta) if meta.is_file() => false,
        Ok(_) => {
            return Err(CliError::GitData("Git loose ref is not a regular file"));
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            false
        }
        Err(e) => return Err(CliError::io(dir.as_path(), e)),
    };
    if !has_loose_tags_dir {
        return Ok(Some(Vec::new()));
    }

    let mut loose_tags = Vec::new();
    let mut stack = vec![(dir, b"refs/tags".to_vec(), 0usize)];
    while let Some((current_dir, current_prefix, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => return Err(CliError::io(current_dir.as_path(), e)),
        };
        for entry in entries {
            if !budget.take_entry() {
                return Ok(None);
            }
            let entry = entry.map_err(|e| CliError::io(current_dir.as_path(), e))?;
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(file_type) => file_type,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(CliError::io(path.as_path(), e)),
            };
            let os = entry.file_name();
            let Some(name) = os_bytes(&os) else {
                return Ok(None);
            };
            let mut ref_name = current_prefix.clone();
            ref_name.push(b'/');
            ref_name.extend_from_slice(&name);
            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if !budget.allows_depth(next_depth) {
                    return Ok(None);
                }
                stack.push((path, ref_name, next_depth));
            } else if file_type.is_file() {
                if !is_managed_ref_name(&ref_name) {
                    continue;
                }
                if !valid_ref_name(&ref_name) {
                    return Ok(None);
                }
                let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                    Ok(BoundedFile::Bytes(data)) => data,
                    Ok(BoundedFile::NotFound) => return Ok(None),
                    Ok(BoundedFile::NotRegular) => {
                        return Err(CliError::GitData("Git loose ref is not a regular file"));
                    }
                    Ok(BoundedFile::TooLarge) => {
                        return Err(CliError::GitData("Git loose ref exceeds size limit"));
                    }
                    Err(e) => return Err(CliError::io(path.as_path(), e)),
                };
                if data.starts_with(b"ref:") {
                    return Ok(None);
                }
                let lines = byte_lines(&data);
                let Some(line) = lines.first() else {
                    return Ok(None);
                };
                if lines.len() != 1 {
                    return Ok(None);
                }
                let Some(id) = parse_git_id(format, line) else {
                    return Ok(None);
                };
                loose_tags.push((ref_name, id));
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(Some(loose_tags))
}

fn is_verified_commit(
    git_dir: &Path,
    id: &GitId,
    known_commits: &HashSet<GitId>,
    mapping: Option<&Mapping>,
    packs: &mut LazyPackStore<'_>,
) -> bool {
    known_commits.contains(id)
        || mapping.is_some_and(|m| m.revision_for_git(id).is_some())
        || object_is_commit(git_dir, id, packs)
}

#[allow(clippy::too_many_arguments)]
fn resolve_and_verify_tags(
    git_dir: &Path,
    format: ObjectFormat,
    loose_tags: Vec<(Vec<u8>, GitId)>,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    folding: NameFolding,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
    raw_tag_oids: &mut BTreeMap<Vec<u8>, GitId>,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
) -> Result<bool, CliError> {
    let has_packed_tags = refs
        .range::<[u8], _>((
            std::ops::Bound::Included(b"refs/tags/".as_slice()),
            std::ops::Bound::Unbounded,
        ))
        .next()
        .is_some_and(|(name, _)| name.starts_with(b"refs/tags/"));
    if loose_tags.is_empty() && !has_packed_tags {
        return Ok(false);
    }

    let mut known_commits: HashSet<GitId> = refs
        .iter()
        .filter(|(name, _)| !name.starts_with(b"refs/tags/"))
        .map(|(_, id)| id.clone())
        .collect();
    if let Some(sync) = sync_point {
        known_commits.extend(sync.refs().iter().map(|(_, id)| id.clone()));
        known_commits.extend(sync.all_heads().filter_map(|(_, h)| match h {
            HeadState::Detached(id) => Some(id.clone()),
            _ => None,
        }));
    }

    let mut packs = LazyPackStore::new(git_dir, format);

    for (ref_name, id) in loose_tags {
        let (commit_id, raw_tag_oid) = if known_commits.contains(&id)
            || mapping.is_some_and(|m| m.revision_for_git(&id).is_some())
        {
            (id, None)
        } else {
            match inspect_tag_object(git_dir, format, &id, &mut packs) {
                Some(LooseTagTarget::Commit) => (id, None),
                Some(LooseTagTarget::PeeledCommit(peeled)) => {
                    if !is_verified_commit(git_dir, &peeled, &known_commits, mapping, &mut packs) {
                        return Ok(true);
                    }
                    (peeled, Some(id))
                }
                None => return Ok(true),
            }
        };
        known_commits.insert(commit_id.clone());
        if let Some(folded) = folded_keys.as_deref_mut() {
            evict_folded_ref(folding, folded, &ref_name, refs, Some(raw_tag_oids));
        }
        if let Some(raw_oid) = raw_tag_oid {
            raw_tag_oids.insert(ref_name.clone(), raw_oid);
        } else {
            raw_tag_oids.remove(&ref_name);
        }
        refs.insert(ref_name, commit_id);
    }

    for (_, id) in refs
        .range::<[u8], _>((
            std::ops::Bound::Included(b"refs/tags/".as_slice()),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(name, _)| name.starts_with(b"refs/tags/"))
    {
        if !is_verified_commit(git_dir, id, &known_commits, mapping, &mut packs) {
            return Ok(true);
        }
        known_commits.insert(id.clone());
    }
    Ok(false)
}

fn parse_files_head(
    data: &[u8],
    format: ObjectFormat,
    refs: &BTreeMap<Vec<u8>, GitId>,
    folding: NameFolding,
) -> Option<HeadState> {
    let lines = byte_lines(data);
    if lines.len() != 1 {
        return None;
    }
    let line = lines.first()?;
    if let Some(target) = line.strip_prefix(b"ref: ") {
        if !valid_ref_name(target) || !is_managed_ref_name(target) {
            return None;
        }
        if refs.contains_key(target) {
            Some(HeadState::Attached(target.to_vec()))
        } else if folding.any() {
            if let Some(canonical) = find_folded_ref(refs, target, folding) {
                Some(HeadState::Attached(canonical.clone()))
            } else {
                Some(HeadState::Unborn(target.to_vec()))
            }
        } else {
            Some(HeadState::Unborn(target.to_vec()))
        }
    } else {
        parse_git_id(format, line).map(HeadState::Detached)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read_files_state_with_limits(
    git_dir: &Path,
    common_dir: &Path,
    format: ObjectFormat,
    folding: NameFolding,
    max_packed_refs_bytes: u64,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    budget: &mut LooseRefBudget,
) -> Result<FastRead, CliError> {
    #[cfg(debug_assertions)]
    super::counters::record_files_state_scan();

    let mut loose_refs = BTreeMap::new();
    let mut loose_folded = folding.any().then(BTreeMap::new);
    if scan_loose_dir(
        &common_dir.join("refs").join("heads"),
        b"refs/heads",
        format,
        &mut loose_refs,
        folding,
        loose_folded.as_mut(),
        None,
        budget,
    )? || scan_loose_dir(
        &common_dir.join("refs").join("ord").join("parked"),
        b"refs/ord/parked",
        format,
        &mut loose_refs,
        folding,
        loose_folded.as_mut(),
        None,
        budget,
    )? || scan_loose_dir(
        &common_dir.join("refs").join("remotes"),
        b"refs/remotes",
        format,
        &mut loose_refs,
        folding,
        loose_folded.as_mut(),
        None,
        budget,
    )? {
        return Ok(FastRead::Fallback);
    }
    let Some(loose_tags) = scan_loose_tag_entries(common_dir, format, budget)? else {
        return Ok(FastRead::Fallback);
    };

    let packed_path = common_dir.join("packed-refs");
    let (mut refs, mut raw_tag_oids) = match read_bounded(&packed_path, max_packed_refs_bytes) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, format) {
            Ok(maps) => maps,
            Err(()) => return Ok(FastRead::Fallback),
        },
        Ok(BoundedFile::NotFound) => (BTreeMap::new(), BTreeMap::new()),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git packed-refs is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => return Ok(FastRead::Fallback),
        Err(e) => return Err(CliError::io(packed_path.as_path(), e)),
    };
    let mut folded_keys = if folding.any() {
        let mut map: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
        for name in refs.keys() {
            map.entry(fold_ref_key(folding, name))
                .or_default()
                .push(name.clone());
        }
        Some(map)
    } else {
        None
    };

    for (ref_name, id) in loose_refs {
        if let Some(folded) = folded_keys.as_mut() {
            evict_folded_ref(
                folding,
                folded,
                &ref_name,
                &mut refs,
                Some(&mut raw_tag_oids),
            );
        }
        refs.insert(ref_name, id);
    }

    if resolve_and_verify_tags(
        common_dir,
        format,
        loose_tags,
        &mut refs,
        folding,
        folded_keys.as_mut(),
        &mut raw_tag_oids,
        mapping,
        sync_point,
    )? {
        return Ok(FastRead::Fallback);
    }

    let head_path = git_dir.join("HEAD");
    let head_data = match read_bounded(&head_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::GitData("missing Git HEAD"));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git HEAD is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData("Git HEAD exceeds size limit"));
        }
        Err(e) => return Err(CliError::io(head_path.as_path(), e)),
    };
    let Some(head) = parse_files_head(&head_data, format, &refs, folding) else {
        return Ok(FastRead::Fallback);
    };
    Ok(FastRead::State(GitState {
        head,
        head_commit: None,
        refs,
        raw_tag_oids,
        skipped_non_commit_tags: Vec::new(),
    }))
}

/// Result of resolving `HEAD` in process for a `RefStorage::Files` repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolvedHead {
    /// `HEAD` resolves to a commit (or object) OID.
    Commit(GitId),
    /// `HEAD` is an unborn symbolic ref whose target does not exist yet.
    Unborn,
}

/// Resolves `HEAD` in process for a `RefStorage::Files` repository without
/// spawning Git.
///
/// Checks `<git_dir>/HEAD`, then (for a symbolic ref under `refs/`) reads the
/// loose ref file under `common_dir` before consulting `<common_dir>/packed-refs`
/// so a concurrent `git pack-refs` cannot hide a ref. Returns `Ok(None)` when
/// an unusual ref layout (chained symref, worktree-private ref, non-regular or
/// oversized file, folded-name unborn ambiguity, or malformed data) requires
/// falling back to Git.
pub(crate) fn resolve_head_fast(
    git_dir: &Path,
    common_dir: &Path,
    format: ObjectFormat,
    folding: NameFolding,
) -> Result<Option<ResolvedHead>, CliError> {
    let head_path = git_dir.join("HEAD");
    let head_data = match read_bounded(&head_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound | BoundedFile::NotRegular | BoundedFile::TooLarge) | Err(_) => {
            return Ok(None);
        }
    };
    let lines = byte_lines(&head_data);
    let [raw_line] = lines.as_slice() else {
        return Ok(None);
    };
    let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
    let Some(rest) = line.strip_prefix(b"ref:") else {
        return Ok(parse_git_id(format, line).map(ResolvedHead::Commit));
    };

    let target = trim_ascii_whitespace(rest);
    if !valid_ref_name(target) || !target.starts_with(b"refs/") {
        return Ok(None);
    }
    // Worktree-private refs live in `git_dir` rather than `common_dir`; fall back to Git.
    if target.starts_with(b"refs/worktree/")
        || target.starts_with(b"refs/bisect/")
        || target.starts_with(b"refs/rewritten/")
    {
        return Ok(None);
    }

    // Check loose ref file first.
    let mut loose_path = common_dir.to_path_buf();
    for segment in target.split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return Ok(None);
        }
        let Some(os) = os_str_from_bytes(segment) else {
            return Ok(None);
        };
        loose_path.push(os);
    }
    match read_bounded(&loose_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(ref_data)) => {
            if ref_data.starts_with(b"ref:") {
                // Chained symbolic ref: fall back to Git.
                return Ok(None);
            }
            let ref_lines = byte_lines(&ref_data);
            let [raw_ref_line] = ref_lines.as_slice() else {
                return Ok(None);
            };
            let ref_line = raw_ref_line.strip_suffix(b"\r").unwrap_or(raw_ref_line);
            return Ok(parse_git_id(format, ref_line).map(ResolvedHead::Commit));
        }
        Ok(BoundedFile::NotFound) => {}
        Ok(BoundedFile::NotRegular | BoundedFile::TooLarge) | Err(_) => return Ok(None),
    }

    // Fall back to `packed-refs`.
    let packed_path = common_dir.join("packed-refs");
    match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(packed_data)) => {
            let Ok((packed, _)) = packed_refs(&packed_data, format) else {
                return Ok(None);
            };
            if let Some(id) = packed.get(target) {
                return Ok(Some(ResolvedHead::Commit(id.clone())));
            }
            if folding.any() {
                if let Some(canonical) = find_folded_ref(&packed, target, folding) {
                    return Ok(packed.get(canonical).cloned().map(ResolvedHead::Commit));
                }
                // On a case/normalization-folding repo, an unborn check cannot rule
                // out a differently-cased loose ref on a case-sensitive filesystem.
                return Ok(None);
            }
            Ok(Some(ResolvedHead::Unborn))
        }
        Ok(BoundedFile::NotFound) => {
            if folding.any() {
                Ok(None)
            } else {
                Ok(Some(ResolvedHead::Unborn))
            }
        }
        Ok(BoundedFile::NotRegular | BoundedFile::TooLarge) | Err(_) => Ok(None),
    }
}

/// Local `refs/heads/*` and remote-tracking `refs/remotes/<remote>/*` OID maps
/// keyed by short branch name.
pub(crate) type BranchRefOidMaps = (HashMap<String, String>, HashMap<String, String>);

/// Reads loose and packed `refs/heads/*` (and optional `refs/remotes/<remote>/*`)
/// OIDs on a `RefStorage::Files` repository without spawning Git.
///
/// Scans loose refs before reading `packed-refs` so concurrent `git pack-refs`
/// cannot hide a ref. Returns `Ok(None)` when any unexpected symbolic ref,
/// unreadable file, or budget limit requires falling back to `git for-each-ref`.
pub(crate) fn read_branch_ref_oids_fast(
    common_dir: &Path,
    format: ObjectFormat,
    folding: NameFolding,
    remote: Option<&str>,
) -> Result<Option<BranchRefOidMaps>, CliError> {
    let mut budget = LooseRefBudget::default();
    let mut loose_refs = BTreeMap::new();
    let mut loose_folded = folding.any().then(BTreeMap::new);
    if scan_loose_dir(
        &common_dir.join("refs").join("heads"),
        b"refs/heads",
        format,
        &mut loose_refs,
        folding,
        loose_folded.as_mut(),
        None,
        &mut budget,
    )? {
        return Ok(None);
    }

    let mut remote_head_symref: Option<Vec<u8>> = None;
    let remote_prefix = remote.map(|r| format!("refs/remotes/{r}/"));
    if let Some(r) = remote {
        let mut remote_dir = common_dir.join("refs").join("remotes");
        for seg in r.split('/') {
            let Some(os) = os_str_from_bytes(seg.as_bytes()) else {
                return Ok(None);
            };
            remote_dir.push(os);
        }
        let prefix_bytes = format!("refs/remotes/{r}").into_bytes();
        let head_ref_bytes = format!("refs/remotes/{r}/HEAD").into_bytes();
        if scan_loose_dir(
            &remote_dir,
            &prefix_bytes,
            format,
            &mut loose_refs,
            folding,
            loose_folded.as_mut(),
            Some((head_ref_bytes.as_slice(), &mut remote_head_symref)),
            &mut budget,
        )? {
            return Ok(None);
        }
    }

    let packed_path = common_dir.join("packed-refs");
    let mut refs = match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, format) {
            Ok((packed, _)) => packed,
            Err(()) => return Ok(None),
        },
        Ok(BoundedFile::NotFound) => BTreeMap::new(),
        Ok(BoundedFile::NotRegular) | Ok(BoundedFile::TooLarge) => return Ok(None),
        Err(e) => return Err(CliError::io(packed_path.as_path(), e)),
    };

    let mut folded_keys = if folding.any() {
        let mut map: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
        for name in refs.keys() {
            map.entry(fold_ref_key(folding, name))
                .or_default()
                .push(name.clone());
        }
        Some(map)
    } else {
        None
    };

    for (ref_name, id) in loose_refs {
        if let Some(folded) = folded_keys.as_mut() {
            evict_folded_ref(folding, folded, &ref_name, &mut refs, None);
        }
        refs.insert(ref_name, id);
    }

    if let Some(target) = remote_head_symref {
        let Some(target_id) = refs.get(&target).cloned() else {
            return Ok(None);
        };
        if let Some(r) = remote {
            refs.insert(format!("refs/remotes/{r}/HEAD").into_bytes(), target_id);
        }
    }

    let mut local = HashMap::new();
    let mut remote_map = HashMap::new();
    for (ref_name_bytes, id) in refs {
        let Ok(refname) = std::str::from_utf8(&ref_name_bytes) else {
            continue;
        };
        if let Some(branch) = refname.strip_prefix("refs/heads/") {
            if !branch.is_empty() {
                local.insert(branch.to_owned(), hex::encode(id.bytes()));
            }
        } else if let Some(prefix) = remote_prefix.as_deref()
            && let Some(branch) = refname.strip_prefix(prefix)
            && !branch.is_empty()
        {
            remote_map.insert(branch.to_owned(), hex::encode(id.bytes()));
        }
    }
    Ok(Some((local, remote_map)))
}
