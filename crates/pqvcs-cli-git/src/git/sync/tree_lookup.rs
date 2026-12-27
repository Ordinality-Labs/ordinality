//! Target tree resolution helpers for Git index updates during sync and recovery.

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{parse_commit_body, GitCommitRecord, GitId, GitObjectType, GitSyncRecord};
use pqvcs_kernel::KernelError;

use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::index::{self, ResetTarget};
use super::super::mapping::Mapping;
use super::super::objects::loose::ExportedTreeCache;
use super::super::objects::CatFile;
use super::load;

fn commit_tree_with(
    git: &Git,
    allow_recorded: bool,
    reader: &mut Option<CatFile>,
    id: &GitId,
) -> Result<Option<GitId>, CliError> {
    let reader = match reader {
        Some(reader) => reader,
        slot => slot.insert(CatFile::start_with_allow_in_process(git, allow_recorded)),
    };
    let body = match reader.read(id)? {
        Some((GitObjectType::Commit, body)) => body,
        Some(_) => return Err(CliError::GitData("Git ref does not name a commit")),
        None => return Ok(None),
    };
    let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
    Ok(Some(parsed.tree))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_commit_tree(
    repo: &Repo,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    reader: &mut Option<CatFile>,
    allow_recorded: bool,
    commit: &GitId,
    exported_trees: Option<&ExportedTreeCache>,
) -> Result<Option<GitId>, CliError> {
    if allow_recorded
        && let Some(tree) = recorded_target_tree(
            repo,
            mapping,
            cfg,
            planned,
            &ResetTarget::Commit(commit.clone()),
            exported_trees,
        )?
    {
        return Ok(Some(tree));
    }
    commit_tree_with(git, allow_recorded, reader, commit)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_target_tree(
    repo: &Repo,
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    reader: &mut Option<CatFile>,
    allow_recorded: bool,
    target: &ResetTarget,
    exported_trees: Option<&ExportedTreeCache>,
) -> Result<Option<GitId>, CliError> {
    match target {
        ResetTarget::Commit(commit) => resolve_commit_tree(
            repo,
            mapping,
            git,
            cfg,
            planned,
            reader,
            allow_recorded,
            commit,
            exported_trees,
        ),
        ResetTarget::Empty => Ok(Some(index::empty_tree(cfg.object_format))),
    }
}

/// The tree of an index reset target already known through the in-memory
/// export cache or the operation log's Git commit records, without asking Git
/// to read the commit object.
pub(super) fn recorded_target_tree(
    repo: &Repo,
    mapping: &Mapping,
    cfg: &GitConfig,
    planned: &GitSyncRecord,
    target: &ResetTarget,
    exported_trees: Option<&ExportedTreeCache>,
) -> Result<Option<GitId>, CliError> {
    let ResetTarget::Commit(commit) = target else {
        return Ok(Some(index::empty_tree(cfg.object_format)));
    };
    if let Some(tree) = exported_trees.and_then(|cache| cache.commit_tree(commit)) {
        return Ok(Some(tree.clone()));
    }
    let mut record_ids = Vec::new();
    if let Some(record_id) = mapping.commit_record(commit) {
        record_ids.push(record_id.clone());
    }
    for record_id in &planned.commits {
        if !record_ids.contains(record_id) {
            record_ids.push(record_id.clone());
        }
    }
    for record_id in record_ids {
        let record: GitCommitRecord = load(repo, &record_id)?;
        if record.id == *commit {
            let parsed =
                parse_commit_body(commit.format(), &record.body).map_err(KernelError::from)?;
            return Ok(Some(parsed.tree));
        }
    }
    Ok(None)
}
