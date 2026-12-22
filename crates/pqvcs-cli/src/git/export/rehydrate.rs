use pqvcs_kernel::git::{git_object_id, parse_commit_body, GitCommitRecord, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::KernelError;

use crate::git::attributes::Attributes;
use crate::git::binary::Git;
use crate::git::config::GitConfig;
use crate::git::convert::AttributeScratch;
use crate::git::objects::LooseWriter;
use crate::repo::Repo;
use crate::CliError;

use super::{git_hex, load, BuildError, Objects, ParentDir, TreeBuilder};

/// Rehydrates missing Git commits named in `commit_records` (parents first)
/// from their stored `GitCommitRecord`s and Sor `Change`s, verifying each
/// rebuilt tree and commit ID against the record. Returns warnings for any
/// commit that could not be rebuilt because an external dependency is missing.
pub(crate) fn rehydrate_commits(
    repo: &Repo,
    git: &Git,
    cfg: &GitConfig,
    commit_records: &[ObjectId],
) -> Result<Vec<String>, CliError> {
    let mut warnings = Vec::new();
    if commit_records.is_empty() {
        return Ok(warnings);
    }
    let mut objects = Objects {
        repo,
        git,
        cfg,
        writer: LooseWriter::new(git.git_dir().join("objects"), cfg.object_format),
        reader: None,
        checker: None,
    };
    let mut scratch = AttributeScratch::new(repo, cfg);
    for record_id in commit_records {
        let record: GitCommitRecord = load(repo, record_id)?;
        if objects.read(&record.id, GitObjectType::Commit)?.is_some() {
            continue;
        }
        let parsed =
            parse_commit_body(record.id.format(), &record.body).map_err(KernelError::from)?;
        let expected_id = git_object_id(cfg.object_format, GitObjectType::Commit, &record.body);
        if expected_id != record.id {
            return Err(CliError::GitData(
                "planned Git commit record ID does not match its body",
            ));
        }
        let mut missing_parent = None;
        let mut first_parent_body = None;
        for (index, parent) in parsed.parents.iter().enumerate() {
            match objects.read(parent, GitObjectType::Commit)? {
                Some(body) => {
                    if index == 0 {
                        first_parent_body = Some(body);
                    }
                }
                None => {
                    missing_parent = Some(parent.clone());
                    break;
                }
            }
        }
        if let Some(parent) = missing_parent {
            warnings.push(format!(
                "could not rebuild pruned Git commit {}: parent commit {} is missing from Git",
                git_hex(&record.id),
                git_hex(&parent)
            ));
            continue;
        }
        let change: Change = match load(repo, &record.revision) {
            Ok(change) => change,
            Err(CliError::Kernel(KernelError::NotFound(id))) => {
                warnings.push(format!(
                    "could not rebuild pruned Git commit {}: ord object {} is missing",
                    git_hex(&record.id),
                    hex::encode(id.digest())
                ));
                continue;
            }
            Err(err) => return Err(err),
        };
        let first_parent_git_tree = parsed
            .parents
            .first()
            .zip(first_parent_body.as_deref())
            .map(|(parent, body)| {
                parse_commit_body(parent.format(), body)
                    .map(|parsed_parent| parsed_parent.tree)
                    .map_err(KernelError::from)
            })
            .transpose()?;
        let parent_sor = match change.parents.first() {
            Some(id) => match load::<Change>(repo, id) {
                Ok(parent_change) => Some(parent_change.tree),
                Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let parent = first_parent_git_tree.map(|git| ParentDir {
            sor: parent_sor.clone(),
            git,
        });
        let attrs = Attributes::from_tree(repo, &change.tree, cfg)?;
        let parent_attrs = match parent.as_ref().and_then(|parent| parent.sor.as_ref()) {
            Some(tree) => match Attributes::from_tree(repo, tree, cfg) {
                Ok(parent_attrs) => Some(parent_attrs),
                Err(CliError::Kernel(KernelError::NotFound(_))) => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        let built = {
            let mut trees = TreeBuilder {
                objects: &mut objects,
                attrs: &attrs,
                parent_attrs: parent_attrs.as_ref(),
                scratch: &mut scratch,
                inherited: &[],
                kept: Vec::new(),
                pending_clean: Vec::new(),
                pending_trees: Vec::new(),
            };
            trees.directory(b"", Some(&change.tree), parent, record.foreign_entries())
        };
        match built {
            Ok(rebuilt_tree) => {
                if rebuilt_tree != parsed.tree {
                    warnings.push(format!(
                        "could not rebuild pruned Git commit {}: rebuilt tree {} did not match planned tree {}",
                        git_hex(&record.id),
                        git_hex(&rebuilt_tree),
                        git_hex(&parsed.tree)
                    ));
                    continue;
                }
                objects.writer.write(GitObjectType::Commit, &record.body)?;
                // Reset cat-file so subsequent parent/target checks see the
                // newly written loose commit immediately.
                objects.reader = None;
                objects.checker = None;
            }
            Err(BuildError::Missing(reason)) => {
                warnings.push(format!(
                    "could not rebuild pruned Git commit {}: {reason}",
                    git_hex(&record.id)
                ));
            }
            Err(BuildError::Cli(err)) => return Err(err),
        }
    }
    objects.writer.flush()?;
    Ok(warnings)
}
