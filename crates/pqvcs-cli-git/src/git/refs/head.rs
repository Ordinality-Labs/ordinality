use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};

use super::{
    byte_lines, cli_git_status, files_ignorecase, find_folded_ref, head_ref_exists,
    is_managed_ref_name, loose_ref_path, os_bytes, packed_refs, parse_git_id, parse_git_id_any,
    read_bounded, read_single_ref, read_state, valid_head_ref_name, valid_ref_name, BoundedFile,
    HeadLink, MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES,
};
use crate::git::binary::Git;
use crate::git::config::{GitConfig, RefStorage};
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::portable::fold_key;

#[doc(hidden)]
pub fn parse_symbolic_ref(data: &[u8]) -> Result<Vec<u8>, CliError> {
    let lines = byte_lines(data);
    if lines.len() != 1 {
        return Err(CliError::GitData("malformed Git symbolic-ref output"));
    }
    let name = lines
        .first()
        .ok_or(CliError::GitData("malformed Git symbolic-ref output"))?;
    if !valid_head_ref_name(name) {
        return Err(CliError::GitData("invalid Git HEAD ref name"));
    }
    Ok(name.to_vec())
}

pub(super) fn rev_parse_head(git: &Git) -> Result<GitId, CliError> {
    let rev_parse = OsStr::new("rev-parse");
    let verify = OsStr::new("--verify");
    let head = OsStr::new("HEAD");
    let out = git.run(&[rev_parse, verify, head], &[])?;
    let lines = byte_lines(&out);
    if lines.len() != 1 {
        return Err(CliError::GitData("malformed Git HEAD object id"));
    }
    let line = lines
        .first()
        .ok_or(CliError::GitData("malformed Git HEAD object id"))?;
    parse_git_id_any(line).ok_or(CliError::GitData("invalid Git HEAD object id"))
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

#[doc(hidden)]
pub fn parse_head_file(data: &[u8]) -> Result<HeadLink, CliError> {
    let data = trim_ascii_whitespace(data);
    if let Some(target) = data.strip_prefix(b"ref:") {
        let target = trim_ascii_whitespace(target);
        if !valid_head_ref_name(target) {
            return Err(CliError::GitData("invalid Git HEAD ref name"));
        }
        return Ok(HeadLink::Symbolic(target.to_vec()));
    }
    parse_git_id_any(data)
        .map(HeadLink::Detached)
        .ok_or(CliError::GitData("malformed Git HEAD"))
}

#[doc(hidden)]
pub fn read_files_head_link(git_dir: &Path) -> Result<HeadLink, CliError> {
    let path = git_dir.join("HEAD");
    let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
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
        Err(e) => return Err(CliError::io(path.as_path(), e)),
    };
    parse_head_file(&data)
}

/// Reads what `HEAD` names, one level deep, without following a symbolic branch.
#[doc(hidden)]
pub fn read_head_link(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<HeadLink, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => read_files_head_link(git_dir),
        // Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always there.
        RefStorage::Reftable => {
            let command = OsStr::new("symbolic-ref");
            let no_recurse = OsStr::new("--no-recurse");
            let quiet = OsStr::new("-q");
            let end_of_options = OsStr::new("--");
            let head = OsStr::new("HEAD");
            match git.run(&[command, no_recurse, quiet, end_of_options, head], &[]) {
                Ok(out) => Ok(HeadLink::Symbolic(parse_symbolic_ref(&out)?)),
                Err(error) if cli_git_status(&error) == Some(1) => {
                    rev_parse_head(git).map(HeadLink::Detached)
                }
                Err(error) => Err(error),
            }
        }
    }
}

pub(super) fn rev_parse_head_commit(
    git: &Git,
    format: ObjectFormat,
) -> Result<Option<GitId>, CliError> {
    let rev_parse = OsStr::new("rev-parse");
    let verify = OsStr::new("--verify");
    let head = OsStr::new("HEAD^{commit}");
    match git.run(&[rev_parse, verify, head], &[]) {
        Ok(out) => {
            let lines = byte_lines(&out);
            if lines.len() != 1 {
                return Err(CliError::GitData("malformed Git HEAD object id"));
            }
            let line = lines
                .first()
                .ok_or(CliError::GitData("malformed Git HEAD object id"))?;
            let id = parse_git_id(format, line)
                .ok_or(CliError::GitData("invalid Git HEAD object id"))?;
            Ok(Some(id))
        }
        Err(error) if cli_git_status(&error) == Some(128) => Ok(None),
        Err(error) => Err(error),
    }
}

#[doc(hidden)]
pub fn read_head_fallback(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    refs: &BTreeMap<Vec<u8>, GitId>,
) -> Result<(HeadState, Option<GitId>), CliError> {
    match read_head_link(git_dir, cfg, git)? {
        HeadLink::Symbolic(target) => {
            if is_managed_ref_name(&target) {
                if refs.contains_key(target.as_slice()) {
                    Ok((HeadState::Attached(target), None))
                } else if files_ignorecase(cfg) {
                    if let Some(canonical) = find_folded_ref(refs, &target) {
                        Ok((HeadState::Attached(canonical.clone()), None))
                    } else {
                        Ok((HeadState::Unborn(target), None))
                    }
                } else {
                    Ok((HeadState::Unborn(target), None))
                }
            } else if head_ref_exists(git, &target)? {
                match rev_parse_head_commit(git, cfg.object_format)? {
                    Some(commit) => Ok((HeadState::Attached(target), Some(commit))),
                    None => Ok((HeadState::Unborn(target), None)),
                }
            } else {
                Ok((HeadState::Unborn(target), None))
            }
        }
        HeadLink::Detached(id) => Ok((HeadState::Detached(id), None)),
    }
}

enum FoldedLooseRef {
    Found { path: PathBuf, canonical: Vec<u8> },
    Ambiguous,
    NotFound,
}

// Walks `/`-separated components of `name` under `git_dir` matching each
// component by `fold_key`, returning the canonical on-disk spelling and path
// when a unique loose ref entry matches.
fn resolve_folded_loose_ref(git_dir: &Path, name: &[u8]) -> Result<FoldedLooseRef, CliError> {
    let mut path = git_dir.to_path_buf();
    let mut canonical = Vec::with_capacity(name.len());
    for component in name.split(|&b| b == b'/') {
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(FoldedLooseRef::NotFound);
            }
            Err(e) => return Err(CliError::io(path.as_path(), e)),
        };
        let wanted = fold_key(component);
        let mut matched: Option<(OsString, Vec<u8>)> = None;
        for entry in entries {
            let entry = entry.map_err(|e| CliError::io(path.as_path(), e))?;
            let os = entry.file_name();
            let Some(bytes) = os_bytes(&os) else {
                continue;
            };
            if fold_key(&bytes) == wanted {
                if matched.is_some() {
                    return Ok(FoldedLooseRef::Ambiguous);
                }
                matched = Some((os, bytes));
            }
        }
        let Some((os, bytes)) = matched else {
            return Ok(FoldedLooseRef::NotFound);
        };
        if !canonical.is_empty() {
            canonical.push(b'/');
        }
        canonical.extend_from_slice(&bytes);
        path.push(os);
    }
    Ok(FoldedLooseRef::Found { path, canonical })
}

fn read_folded_ref_via_state(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    let state = read_state(git_dir, cfg, git)?;
    if let Some(id) = state.refs.get(name) {
        return Ok(Some((name.to_vec(), id.clone())));
    }
    Ok(find_folded_ref(&state.refs, name).and_then(|canonical| {
        state
            .refs
            .get(canonical)
            .map(|id| (canonical.clone(), id.clone()))
    }))
}

fn read_packed_managed_ref(
    git_dir: &Path,
    common_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    let ignorecase = files_ignorecase(cfg);
    let packed_path = common_dir.join("packed-refs");
    let fallback = || {
        if ignorecase {
            read_folded_ref_via_state(git_dir, cfg, git, name)
        } else {
            Ok(read_single_ref(git, cfg.object_format, name)?.map(|id| (name.to_vec(), id)))
        }
    };
    let refs = match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, cfg.object_format) {
            Ok((refs, _)) => refs,
            Err(()) => return fallback(),
        },
        Ok(BoundedFile::NotFound) => return Ok(None),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git packed-refs is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => return fallback(),
        Err(e) => return Err(CliError::io(packed_path.as_path(), e)),
    };
    if let Some(id) = refs.get(name) {
        return Ok(Some((name.to_vec(), id.clone())));
    }
    if ignorecase {
        return Ok(find_folded_ref(&refs, name).and_then(|canonical| {
            refs.get(canonical)
                .map(|id| (canonical.clone(), id.clone()))
        }));
    }
    Ok(None)
}

fn parse_loose_ref_oid(data: &[u8], format: ObjectFormat) -> Option<GitId> {
    if data.starts_with(b"ref:") {
        return None;
    }
    let lines = byte_lines(data);
    let [line] = lines.as_slice() else {
        return None;
    };
    parse_git_id(format, line)
}

pub(super) fn read_files_managed_ref(
    git_dir: &Path,
    common_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    if !files_ignorecase(cfg) {
        let path = loose_ref_path(common_dir, name)?;
        return match read_bounded(&path, MAX_REF_FILE_BYTES) {
            Ok(BoundedFile::Bytes(data)) => {
                if let Some(id) = parse_loose_ref_oid(&data, cfg.object_format) {
                    return Ok(Some((name.to_vec(), id)));
                }
                Ok(read_single_ref(git, cfg.object_format, name)?.map(|id| (name.to_vec(), id)))
            }
            Ok(BoundedFile::NotFound) => {
                read_packed_managed_ref(git_dir, common_dir, cfg, git, name)
            }
            Ok(BoundedFile::NotRegular) => {
                Err(CliError::GitData("Git loose ref is not a regular file"))
            }
            Ok(BoundedFile::TooLarge) => Err(CliError::GitData("Git loose ref exceeds size limit")),
            Err(e) => Err(CliError::io(path.as_path(), e)),
        };
    }

    match resolve_folded_loose_ref(common_dir, name)? {
        FoldedLooseRef::Found { path, canonical } => {
            match read_bounded(&path, MAX_REF_FILE_BYTES) {
                Ok(BoundedFile::Bytes(data)) => {
                    if is_managed_ref_name(&canonical)
                        && valid_ref_name(&canonical)
                        && let Some(id) = parse_loose_ref_oid(&data, cfg.object_format)
                    {
                        return Ok(Some((canonical, id)));
                    }
                    return read_folded_ref_via_state(git_dir, cfg, git, name);
                }
                Ok(BoundedFile::NotFound) => {}
                Ok(BoundedFile::NotRegular) => {
                    return Err(CliError::GitData("Git loose ref is not a regular file"));
                }
                Ok(BoundedFile::TooLarge) => {
                    return Err(CliError::GitData("Git loose ref exceeds size limit"));
                }
                Err(e) => return Err(CliError::io(path.as_path(), e)),
            }
        }
        FoldedLooseRef::Ambiguous => return read_folded_ref_via_state(git_dir, cfg, git, name),
        FoldedLooseRef::NotFound => {}
    }

    read_packed_managed_ref(git_dir, common_dir, cfg, git, name)
}
