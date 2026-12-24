use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};

use super::{
    byte_lines, cli_git_status, files_ignorecase, find_folded_ref, head_ref_exists,
    is_managed_ref_name, parse_git_id, read_head_link, HeadLink,
};
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use pqvcs_cli_core::error::CliError;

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
