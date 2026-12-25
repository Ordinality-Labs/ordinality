use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};

use super::{
    byte_lines, cli_git_status, files_ignorecase, find_folded_ref, head_ref_exists,
    is_managed_ref_name, parse_git_id, parse_git_id_any, read_bounded, valid_head_ref_name,
    BoundedFile, HeadLink, MAX_REF_FILE_BYTES,
};
use crate::git::binary::Git;
use crate::git::config::{GitConfig, RefStorage};
use pqvcs_cli_core::error::CliError;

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
