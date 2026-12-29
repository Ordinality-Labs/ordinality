use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};

mod packed_lookup;

use super::txn::{head_link_matches, VerifiedHead};
use super::{
    byte_lines, cli_git_status, files_name_folding, find_folded_ref, fold_ref_key, head_ref_exists,
    is_managed_ref_name, loose_ref_path, os_bytes, parse_git_id, parse_git_id_any, read_bounded,
    read_single_ref, read_state, valid_head_ref_name, valid_ref_name, BoundedFile, HeadLink,
    HeadUpdate, RefError, RefMaps, RefUpdate, MAX_PACKED_REFS_BYTES, MAX_REF_FILE_BYTES,
};
use crate::git::binary::Git;
use crate::git::config::{GitConfig, RefStorage};
use packed_lookup::lookup_packed_ref;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::wc::portable::NameFolding;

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

/// Reads a Reftable symbolic `HEAD` one level deep via `symbolic-ref --no-recurse`.
/// Returns `Ok(None)` when `HEAD` is detached (exit status 1).
pub(super) fn read_reftable_symbolic_head(git: &Git) -> Result<Option<Vec<u8>>, CliError> {
    let command = OsStr::new("symbolic-ref");
    let no_recurse = OsStr::new("--no-recurse");
    let quiet = OsStr::new("-q");
    let end_of_options = OsStr::new("--");
    let head = OsStr::new("HEAD");
    match git.run(&[command, no_recurse, quiet, end_of_options, head], &[]) {
        Ok(out) => Ok(Some(parse_symbolic_ref(&out)?)),
        Err(error) if cli_git_status(&error) == Some(1) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Single-spawn Reftable `HEAD` query via `git rev-parse HEAD^{commit} --symbolic-full-name HEAD --`.
/// Returns `Ok(None)` when `HEAD` cannot be resolved to a commit (e.g. unborn, exit status 128).
pub(super) fn read_reftable_head_and_oid(
    git: &Git,
    format: ObjectFormat,
) -> Result<Option<(HeadLink, GitId)>, CliError> {
    let args = [
        OsStr::new("rev-parse"),
        OsStr::new("HEAD^{commit}"),
        OsStr::new("--symbolic-full-name"),
        OsStr::new("HEAD"),
        OsStr::new("--"),
    ];
    match git.run(&args, &[]) {
        Ok(out) => {
            let lines = byte_lines(&out);
            let [oid_line, sym, ..] = lines.as_slice() else {
                return Err(CliError::GitData("malformed Git HEAD rev-parse output"));
            };
            let oid = parse_git_id(format, oid_line)
                .ok_or(CliError::GitData("invalid Git HEAD object id"))?;
            if *sym == b"HEAD" {
                Ok(Some((HeadLink::Detached(oid.clone()), oid)))
            } else if valid_head_ref_name(sym) {
                Ok(Some((HeadLink::Symbolic(sym.to_vec()), oid)))
            } else {
                Err(CliError::GitData("invalid Git HEAD ref name"))
            }
        }
        Err(error) if cli_git_status(&error) == Some(128) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads what `HEAD` names, one level deep, without following a symbolic branch.
#[doc(hidden)]
pub fn read_head_link(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<HeadLink, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => read_files_head_link(git_dir),
        // Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always there.
        RefStorage::Reftable => match read_reftable_symbolic_head(git)? {
            Some(target) => Ok(HeadLink::Symbolic(target)),
            None => rev_parse_head(git).map(HeadLink::Detached),
        },
    }
}

pub(super) enum ForEachRefHead {
    Detached(GitId),
    Symbolic {
        target: Vec<u8>,
        commit_id: Option<GitId>,
    },
}

pub(super) fn parse_for_each_ref_detailed(
    data: &[u8],
    format: ObjectFormat,
) -> Result<(RefMaps, Vec<Vec<u8>>), CliError> {
    let mut refs = BTreeMap::new();
    let mut raw_tag_oids = BTreeMap::new();
    let mut skipped_non_commit_tags = Vec::new();
    for line in byte_lines(data) {
        if line.is_empty() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        let mut fields = line.split(|&b| b == b' ');
        let name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let obj_type = fields.next();
        let peeled_hex = fields.next();
        let peeled_type = fields.next();
        if fields.next().is_some() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        if name.is_empty() || hex.is_empty() || !valid_ref_name(name) {
            return Err(CliError::GitData("invalid Git ref name"));
        }
        let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
        if !is_managed_ref_name(name) {
            continue;
        }
        if name.starts_with(b"refs/tags/") {
            match obj_type {
                Some(b"tag") => {
                    let Some(p_hex) = peeled_hex.filter(|s| !s.is_empty()) else {
                        skipped_non_commit_tags.push(name.to_vec());
                        continue;
                    };
                    if peeled_type != Some(b"commit") {
                        skipped_non_commit_tags.push(name.to_vec());
                        continue;
                    }
                    let peeled_id = parse_git_id(format, p_hex)
                        .ok_or(CliError::GitData("invalid Git object id"))?;
                    if refs.insert(name.to_vec(), peeled_id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                    raw_tag_oids.insert(name.to_vec(), id);
                }
                Some(b"commit") | None => {
                    if refs.insert(name.to_vec(), id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                }
                Some(_) => skipped_non_commit_tags.push(name.to_vec()),
            }
        } else if refs.insert(name.to_vec(), id).is_some() {
            return Err(CliError::GitData("repeated Git ref output"));
        }
    }
    Ok(((refs, raw_tag_oids), skipped_non_commit_tags))
}

pub(super) struct ForEachRefParsed {
    pub(super) refs: RefMaps,
    pub(super) head: Option<ForEachRefHead>,
    pub(super) alias_targets: Vec<Vec<u8>>,
    pub(super) skipped_non_commit_tags: Vec<Vec<u8>>,
}

/// Parses `for-each-ref --include-root-refs` output formatted with
/// `%(refname) %(objectname) %(objecttype) %(*objectname) %(*objecttype) %(symref)`.
pub(super) fn parse_for_each_ref_with_head(
    data: &[u8],
    format: ObjectFormat,
) -> Result<ForEachRefParsed, CliError> {
    let mut refs = BTreeMap::new();
    let mut raw_tag_oids = BTreeMap::new();
    let mut head: Option<ForEachRefHead> = None;
    let mut alias_targets: Vec<Vec<u8>> = Vec::new();
    let mut skipped_non_commit_tags: Vec<Vec<u8>> = Vec::new();
    for line in byte_lines(data) {
        if line.is_empty() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        let mut fields = line.split(|&b| b == b' ');
        let name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let obj_type = fields.next();
        let peeled_hex = fields.next();
        let peeled_type = fields.next();
        let symref = fields.next();
        if fields.next().is_some() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        if name.is_empty() || hex.is_empty() {
            return Err(CliError::GitData("invalid Git ref name"));
        }
        let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
        if name == b"HEAD" {
            if head.is_some() {
                return Err(CliError::GitData("repeated Git ref output"));
            }
            if let Some(target) = symref.filter(|s| !s.is_empty()) {
                if !valid_head_ref_name(target) {
                    return Err(CliError::GitData("invalid Git HEAD ref name"));
                }
                let commit_id = match obj_type {
                    Some(b"commit") => Some(id),
                    Some(b"tag") if peeled_type == Some(b"commit") => {
                        match peeled_hex.filter(|s| !s.is_empty()) {
                            Some(p_hex) => Some(
                                parse_git_id(format, p_hex)
                                    .ok_or(CliError::GitData("invalid Git object id"))?,
                            ),
                            None => None,
                        }
                    }
                    _ => None,
                };
                head = Some(ForEachRefHead::Symbolic {
                    target: target.to_vec(),
                    commit_id,
                });
            } else {
                head = Some(ForEachRefHead::Detached(id));
            }
            continue;
        }
        if !valid_ref_name(name) {
            return Err(CliError::GitData("invalid Git ref name"));
        }
        if !is_managed_ref_name(name) {
            continue;
        }
        if let Some(target) = symref.filter(|s| !s.is_empty())
            && !alias_targets
                .iter()
                .any(|existing| existing.as_slice() == target)
        {
            alias_targets.push(target.to_vec());
        }
        let is_tag_ref = name.starts_with(b"refs/tags/");
        if is_tag_ref {
            match obj_type {
                Some(b"tag") => {
                    let Some(p_hex) = peeled_hex.filter(|s| !s.is_empty()) else {
                        skipped_non_commit_tags.push(name.to_vec());
                        continue;
                    };
                    if peeled_type != Some(b"commit") {
                        skipped_non_commit_tags.push(name.to_vec());
                        continue;
                    }
                    let peeled_id = parse_git_id(format, p_hex)
                        .ok_or(CliError::GitData("invalid Git object id"))?;
                    if refs.insert(name.to_vec(), peeled_id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                    raw_tag_oids.insert(name.to_vec(), id);
                }
                Some(b"commit") | None => {
                    if refs.insert(name.to_vec(), id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                }
                Some(_) => {
                    skipped_non_commit_tags.push(name.to_vec());
                }
            }
        } else if refs.insert(name.to_vec(), id).is_some() {
            return Err(CliError::GitData("repeated Git ref output"));
        }
    }
    Ok(ForEachRefParsed {
        refs: (refs, raw_tag_oids),
        head,
        alias_targets,
        skipped_non_commit_tags,
    })
}

pub(super) fn read_state_fallback_with_root_refs(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
) -> Result<super::GitState, CliError> {
    let out = git.run(
        &[
            OsStr::new("for-each-ref"),
            OsStr::new("--include-root-refs"),
            OsStr::new(
                "--format=%(refname) %(objectname) %(objecttype) %(*objectname) %(*objecttype) %(symref)",
            ),
            OsStr::new("--"),
            OsStr::new("HEAD"),
            OsStr::new("refs/heads"),
            OsStr::new("refs/ord/parked"),
            OsStr::new("refs/remotes"),
            OsStr::new("refs/tags"),
        ],
        &[],
    )?;
    let parsed = parse_for_each_ref_with_head(&out, cfg.object_format)?;
    let (refs, raw_tag_oids) = parsed.refs;
    let (head, head_commit) = resolve_head_from_for_each_ref(
        git_dir,
        cfg,
        git,
        &refs,
        parsed.head,
        &parsed.alias_targets,
    )?;
    Ok(super::GitState {
        head,
        head_commit,
        refs,
        raw_tag_oids,
        skipped_non_commit_tags: parsed.skipped_non_commit_tags,
    })
}

pub(super) fn resolve_head_from_for_each_ref(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    refs: &BTreeMap<Vec<u8>, GitId>,
    head_record: Option<ForEachRefHead>,
    alias_targets: &[Vec<u8>],
) -> Result<(HeadState, Option<GitId>), CliError> {
    match head_record {
        Some(ForEachRefHead::Detached(id)) => Ok((HeadState::Detached(id), None)),
        Some(ForEachRefHead::Symbolic { target, commit_id }) => {
            if alias_targets.iter().any(|alias| alias == &target) {
                return read_head_fallback(git_dir, cfg, git, refs);
            }
            if is_managed_ref_name(&target) {
                let folding = files_name_folding(cfg);
                if refs.contains_key(target.as_slice()) {
                    Ok((HeadState::Attached(target), None))
                } else if folding.any() {
                    if let Some(canonical) = find_folded_ref(refs, &target, folding) {
                        Ok((HeadState::Attached(canonical.clone()), None))
                    } else {
                        Ok((HeadState::Unborn(target), None))
                    }
                } else {
                    Ok((HeadState::Unborn(target), None))
                }
            } else {
                match commit_id {
                    Some(commit) => Ok((HeadState::Attached(target), Some(commit))),
                    None => Ok((HeadState::Unborn(target), None)),
                }
            }
        }
        None => match read_head_link(git_dir, cfg, git)? {
            HeadLink::Symbolic(target) => {
                let folding = files_name_folding(cfg);
                if is_managed_ref_name(&target)
                    && folding.any()
                    && let Some(canonical) = find_folded_ref(refs, &target, folding)
                {
                    return Ok((HeadState::Attached(canonical.clone()), None));
                }
                Ok((HeadState::Unborn(target), None))
            }
            HeadLink::Detached(id) => Ok((HeadState::Detached(id), None)),
        },
    }
}

/// Verifies that `HEAD` matches `expected` without spawning redundant Git
/// subprocesses on Reftable (single-spawn `rev-parse` when expecting detached,
/// single-spawn `symbolic-ref --no-recurse` when expecting symbolic).
pub(super) fn verify_head_link(
    cfg: &GitConfig,
    git: &Git,
    expected: &HeadState,
) -> Result<HeadLink, RefError> {
    let folding = files_name_folding(cfg);
    let link = match &cfg.ref_storage {
        RefStorage::Files => read_files_head_link(git.git_dir()).map_err(RefError::Cli)?,
        RefStorage::Reftable => match expected {
            HeadState::Detached(_) => {
                let Some((link, _)) =
                    read_reftable_head_and_oid(git, cfg.object_format).map_err(RefError::Cli)?
                else {
                    return Err(RefError::Moved);
                };
                link
            }
            HeadState::Attached(_) | HeadState::Unborn(_) => {
                let Some(target) = read_reftable_symbolic_head(git).map_err(RefError::Cli)? else {
                    return Err(RefError::Moved);
                };
                HeadLink::Symbolic(target)
            }
        },
    };
    if !head_link_matches(&link, expected, folding) {
        return Err(RefError::Moved);
    }
    Ok(link)
}

/// Verifies `HEAD` matches `expected` (`Attached` or `Unborn`) and returns
/// `(link, resolved_commit_oid)` in one check so detach transactions do not
/// re-read `HEAD` or spawn `rev_parse_head`.
pub(super) fn verify_head_for_detach(
    cfg: &GitConfig,
    git: &Git,
    expected: &HeadState,
) -> Result<VerifiedHead, RefError> {
    let folding = files_name_folding(cfg);
    match &cfg.ref_storage {
        RefStorage::Files => {
            let link = read_files_head_link(git.git_dir()).map_err(RefError::Cli)?;
            if !head_link_matches(&link, expected, folding) {
                return Err(RefError::Moved);
            }
            let old_commit = match (&link, expected) {
                (HeadLink::Detached(id), _) => Some(id.clone()),
                (HeadLink::Symbolic(_), HeadState::Unborn(_) | HeadState::Detached(_)) => None,
                (HeadLink::Symbolic(target), HeadState::Attached(_)) => {
                    if is_managed_ref_name(target) {
                        read_files_managed_ref(git.git_dir(), git.common_dir(), cfg, git, target)
                            .map_err(RefError::Cli)?
                            .map(|(_, id)| id)
                    } else {
                        rev_parse_head_commit(git, cfg.object_format).map_err(RefError::Cli)?
                    }
                }
            };
            Ok(VerifiedHead { link, old_commit })
        }
        RefStorage::Reftable => match expected {
            HeadState::Unborn(_) => {
                let link = verify_head_link(cfg, git, expected)?;
                Ok(VerifiedHead {
                    link,
                    old_commit: None,
                })
            }
            HeadState::Attached(_) => {
                match read_reftable_head_and_oid(git, cfg.object_format).map_err(RefError::Cli)? {
                    Some((link, oid)) => {
                        if head_link_matches(&link, expected, NameFolding::default()) {
                            return Ok(VerifiedHead {
                                link,
                                old_commit: Some(oid),
                            });
                        }
                        if matches!(link, HeadLink::Symbolic(_)) {
                            // Could be a chained branch alias (HEAD -> alias -> target).
                            let direct = verify_head_link(cfg, git, expected)?;
                            return Ok(VerifiedHead {
                                link: direct,
                                old_commit: Some(oid),
                            });
                        }
                        Err(RefError::Moved)
                    }
                    None => {
                        let link = verify_head_link(cfg, git, expected)?;
                        Ok(VerifiedHead {
                            link,
                            old_commit: None,
                        })
                    }
                }
            }
            HeadState::Detached(_) => {
                let link = verify_head_link(cfg, git, expected)?;
                let old_commit = match &link {
                    HeadLink::Detached(id) => Some(id.clone()),
                    HeadLink::Symbolic(_) => None,
                };
                Ok(VerifiedHead { link, old_commit })
            }
        },
    }
}

/// Verifies `HEAD` before a split transaction and computes the `old_commit`
/// that `HEAD` will have when `update_head` runs after `updates`.
pub(super) fn verify_head_for_split(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    update: &HeadUpdate,
) -> Result<VerifiedHead, RefError> {
    if !matches!(update.new, HeadState::Detached(_)) {
        let link = verify_head_link(cfg, git, &update.old)?;
        return Ok(VerifiedHead {
            link,
            old_commit: None,
        });
    }
    match &update.old {
        HeadState::Detached(old_id) => {
            let link = verify_head_link(cfg, git, &update.old)?;
            Ok(VerifiedHead {
                link,
                old_commit: Some(old_id.clone()),
            })
        }
        HeadState::Attached(old_name) | HeadState::Unborn(old_name) => {
            let folding = files_name_folding(cfg);
            let touched = updates.iter().find(|u| {
                u.name == *old_name
                    || (folding.any()
                        && fold_ref_key(folding, &u.name) == fold_ref_key(folding, old_name))
            });
            if let Some(u) = touched {
                let link = verify_head_link(cfg, git, &update.old)?;
                Ok(VerifiedHead {
                    link,
                    old_commit: u.new.clone(),
                })
            } else {
                verify_head_for_detach(cfg, git, &update.old)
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
                let folding = files_name_folding(cfg);
                if refs.contains_key(target.as_slice()) {
                    Ok((HeadState::Attached(target), None))
                } else if folding.any() {
                    if let Some(canonical) = find_folded_ref(refs, &target, folding) {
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
// component by `fold_ref_key`, returning the canonical on-disk spelling and
// path when a unique loose ref entry matches.
fn resolve_folded_loose_ref(
    git_dir: &Path,
    name: &[u8],
    folding: NameFolding,
) -> Result<FoldedLooseRef, CliError> {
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
        let wanted = fold_ref_key(folding, component);
        let mut matched: Option<(OsString, Vec<u8>)> = None;
        for entry in entries {
            let entry = entry.map_err(|e| CliError::io(path.as_path(), e))?;
            let os = entry.file_name();
            let Some(bytes) = os_bytes(&os) else {
                continue;
            };
            if fold_ref_key(folding, &bytes) == wanted {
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
    let folding = files_name_folding(cfg);
    Ok(
        find_folded_ref(&state.refs, name, folding).and_then(|canonical| {
            state
                .refs
                .get(canonical)
                .map(|id| (canonical.clone(), id.clone()))
        }),
    )
}

fn canonical_loose_ref_name(common_dir: &Path, path: &Path) -> Option<Vec<u8>> {
    let canonical_common = fs::canonicalize(common_dir).ok()?;
    let canonical_path = fs::canonicalize(path).ok()?;
    let rel = canonical_path.strip_prefix(&canonical_common).ok()?;
    let mut canonical = Vec::new();
    for component in rel.components() {
        let Component::Normal(os) = component else {
            return None;
        };
        let bytes = os_bytes(os)?;
        if !canonical.is_empty() {
            canonical.push(b'/');
        }
        canonical.extend_from_slice(&bytes);
    }
    (!canonical.is_empty()).then_some(canonical)
}

fn read_packed_managed_ref(
    git_dir: &Path,
    common_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<(Vec<u8>, GitId)>, CliError> {
    let folding = files_name_folding(cfg);
    let packed_path = common_dir.join("packed-refs");
    let fallback = || {
        if folding.any() {
            read_folded_ref_via_state(git_dir, cfg, git, name)
        } else {
            Ok(read_single_ref(git, cfg.object_format, name)?.map(|id| (name.to_vec(), id)))
        }
    };
    match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            match lookup_packed_ref(&data, cfg.object_format, name, folding) {
                Ok(found) => Ok(found),
                Err(()) => fallback(),
            }
        }
        Ok(BoundedFile::NotFound) => Ok(None),
        Ok(BoundedFile::NotRegular) => {
            Err(CliError::GitData("Git packed-refs is not a regular file"))
        }
        Ok(BoundedFile::TooLarge) => fallback(),
        Err(e) => Err(CliError::io(packed_path.as_path(), e)),
    }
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
    let folding = files_name_folding(cfg);
    let path = loose_ref_path(common_dir, name)?;
    if !folding.any() {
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

    match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            if let Some(canonical) = canonical_loose_ref_name(common_dir, &path) {
                if is_managed_ref_name(&canonical)
                    && valid_ref_name(&canonical)
                    && let Some(id) = parse_loose_ref_oid(&data, cfg.object_format)
                {
                    return Ok(Some((canonical, id)));
                }
                return read_folded_ref_via_state(git_dir, cfg, git, name);
            }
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

    match resolve_folded_loose_ref(common_dir, name, folding)? {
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
