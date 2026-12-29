//! Fast-path `RefStorage::Files` state reader.
//!
//! Scans loose refs before reading `packed-refs` so a concurrent
//! `git pack-refs` (which atomically replaces `packed-refs` before unlinking
//! loose ref files) can never cause a ref to disappear from the snapshot.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io;
use std::path::Path;

use pqvcs_cli_core::wc::portable::fold_key;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::mapping::Mapping;
use super::loose_commit::{inspect_tag_object, object_is_commit, LazyPackStore, LooseTagTarget};
use super::{
    byte_lines, find_folded_ref, is_managed_ref_name, os_bytes, packed_refs, parse_git_id,
    valid_ref_name, FastRead, GitState, LooseRefBudget, MAX_REF_FILE_BYTES,
};

fn scan_loose_dir(
    dir: &Path,
    prefix: &[u8],
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    mut folded_keys: Option<&mut BTreeMap<Vec<u8>, Vec<Vec<u8>>>>,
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
                    let key = fold_key(&ref_name);
                    if let Some(existing) = folded.remove(&key) {
                        for old_name in existing {
                            if old_name != ref_name {
                                refs.remove(&old_name);
                            }
                        }
                    }
                    folded.insert(key, vec![ref_name.clone()]);
                }
                refs.insert(ref_name, id);
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(false)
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
            let key = fold_key(&ref_name);
            if let Some(existing) = folded.remove(&key) {
                for old_name in existing {
                    if old_name != ref_name {
                        refs.remove(&old_name);
                        raw_tag_oids.remove(&old_name);
                    }
                }
            }
            folded.insert(key, vec![ref_name.clone()]);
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
    ignorecase: bool,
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
        } else if ignorecase {
            if let Some(canonical) = find_folded_ref(refs, target) {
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
    ignorecase: bool,
    max_packed_refs_bytes: u64,
    mapping: Option<&Mapping>,
    sync_point: Option<&GitSyncRecord>,
    budget: &mut LooseRefBudget,
) -> Result<FastRead, CliError> {
    #[cfg(debug_assertions)]
    super::counters::record_files_state_scan();

    let mut loose_refs = BTreeMap::new();
    let mut loose_folded = ignorecase.then(BTreeMap::new);
    if scan_loose_dir(
        &common_dir.join("refs").join("heads"),
        b"refs/heads",
        format,
        &mut loose_refs,
        loose_folded.as_mut(),
        budget,
    )? || scan_loose_dir(
        &common_dir.join("refs").join("ord").join("parked"),
        b"refs/ord/parked",
        format,
        &mut loose_refs,
        loose_folded.as_mut(),
        budget,
    )? || scan_loose_dir(
        &common_dir.join("refs").join("remotes"),
        b"refs/remotes",
        format,
        &mut loose_refs,
        loose_folded.as_mut(),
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
    let mut folded_keys = if ignorecase {
        let mut map: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
        for name in refs.keys() {
            map.entry(fold_key(name)).or_default().push(name.clone());
        }
        Some(map)
    } else {
        None
    };

    for (ref_name, id) in loose_refs {
        if let Some(folded) = folded_keys.as_mut() {
            let key = fold_key(&ref_name);
            if let Some(existing) = folded.remove(&key) {
                for old_name in existing {
                    if old_name != ref_name {
                        refs.remove(&old_name);
                        raw_tag_oids.remove(&old_name);
                    }
                }
            }
            folded.insert(key, vec![ref_name.clone()]);
        }
        refs.insert(ref_name, id);
    }

    if resolve_and_verify_tags(
        common_dir,
        format,
        loose_tags,
        &mut refs,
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
    let Some(head) = parse_files_head(&head_data, format, &refs, ignorecase) else {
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
