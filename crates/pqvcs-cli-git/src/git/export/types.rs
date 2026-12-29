//! Output types produced when planning a Git export.

use std::collections::HashMap;

use pqvcs_cli_core::wc::tree::TreeStats;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{ForeignEntry, GitId, GitObjectType, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, TreeEntry};
use pqvcs_kernel::KernelError;

use super::super::import::tree_budget::TreeBudgetCache;
use super::super::index::dirc::StatFields;
use super::super::index::ResetTarget;
use super::super::objects::GitTreeEntry;
use super::super::refs::{GitState, RefUpdate};

#[derive(Debug)]
#[doc(hidden)]
pub enum BuildError {
    Cli(CliError),
    Missing(String),
}

impl From<CliError> for BuildError {
    fn from(error: CliError) -> Self {
        match error {
            CliError::Kernel(KernelError::NotFound(id)) => Self::Missing(format!(
                "ord object {} is missing",
                hex::encode(id.digest())
            )),
            other => Self::Cli(other),
        }
    }
}

pub(super) type BuildResult<T> = Result<T, BuildError>;

pub(super) struct PendingClean {
    pub(super) path: Vec<u8>,
    pub(super) mode: u32,
    pub(super) bytes: Vec<u8>,
}

pub(super) enum DeferredEntry {
    Ready(GitTreeEntry),
    PendingClean {
        mode: u64,
        name: Vec<u8>,
        clean_index: usize,
    },
    PendingDir {
        name: Vec<u8>,
        tree_index: usize,
    },
}

pub(super) enum LeafOutcome {
    Omit,
    Ready(GitId),
    PendingClean(usize),
}

/// Working-tree stat fingerprint and cleaned blob identity verified during
/// `direct_clean` export for a single file in the exported `head_commit` tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct VerifiedExportStat {
    /// Index file mode (`0o100644` or `0o100755`).
    pub mode: u32,
    /// Cleaned Git blob object ID written during export.
    pub oid: GitId,
    /// Unsmudged working-tree stat fields observed when export verified the file.
    pub stat: StatFields,
}

/// Export-verified working-tree stat hints scoped strictly to one exported
/// `head_commit`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ExportStatHints {
    /// The exported commit these verified leaf stats belong to.
    pub commit: GitId,
    /// Verified leaf stats keyed by repository-relative Git path bytes.
    pub entries: HashMap<Vec<u8>, VerifiedExportStat>,
}

impl ExportStatHints {
    pub(crate) fn entries_for_target(
        &self,
        target: &ResetTarget,
    ) -> Option<&HashMap<Vec<u8>, VerifiedExportStat>> {
        match target {
            ResetTarget::Commit(id) if *id == self.commit => Some(&self.entries),
            _ => None,
        }
    }
}

pub(super) fn below<'a>(foreign: &'a [ForeignEntry], prefix: &[u8]) -> &'a [ForeignEntry] {
    let start = foreign.partition_point(|entry| entry.path.as_slice() < prefix);
    let tail = foreign.get(start..).unwrap_or_default();
    let len = tail.partition_point(|entry| entry.path.starts_with(prefix));
    tail.get(..len).unwrap_or_default()
}

pub(super) fn join(path: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = path.to_vec();
    if !out.is_empty() {
        out.push(b'/');
    }
    out.extend_from_slice(name);
    out
}

pub(super) fn mode(kind: EntryKind) -> u64 {
    match kind {
        EntryKind::File | EntryKind::Conflict => 0o100644,
        EntryKind::Executable => 0o100755,
        EntryKind::Symlink => 0o120000,
        EntryKind::Directory => 0o040000,
        EntryKind::Submodule => 0o160000,
    }
}

pub(super) fn expect_type(actual: GitObjectType, expected: GitObjectType) -> Result<(), CliError> {
    if actual == expected {
        Ok(())
    } else {
        Err(CliError::GitData(
            "unexpected Git object type during export",
        ))
    }
}

#[doc(hidden)]
#[allow(missing_debug_implementations)]
pub struct ParentDir {
    pub(super) ord: Option<ObjectId>,
    pub(super) git: GitId,
}

pub(super) fn parent_dir(ord: Option<&TreeEntry>, git: Option<&GitTreeEntry>) -> Option<ParentDir> {
    let git = git.filter(|entry| entry.mode & 0o170000 == mode(EntryKind::Directory))?;
    Some(ParentDir {
        ord: ord
            .filter(|entry| entry.kind == EntryKind::Directory)
            .map(|entry| entry.target.clone()),
        git: git.id.clone(),
    })
}

/// Computes and records bottom-up Git [`TreeStats`] for `id` in `budget_cache`
/// for both `skip_invalid_names = true` and `false` whenever every child
/// directory's stats are already known. Fails closed (skips insertion) if any
/// child directory is missing from `budget_cache` or if limits are exceeded.
pub(super) fn record_tree_budget_stats(
    budget_cache: &mut TreeBudgetCache,
    id: &GitId,
    entries: &[GitTreeEntry],
) {
    for skip_invalid_names in [true, false] {
        if budget_cache.contains_key(&(id.clone(), skip_invalid_names)) {
            continue;
        }
        let mut stats = TreeStats::default();
        let mut complete = true;
        for entry in entries {
            let valid = !skip_invalid_names || check_entry_name(&entry.name).is_ok();
            let child = if entry.mode == 0o040000 && valid {
                let Some(&child_stats) = budget_cache.get(&(entry.id.clone(), skip_invalid_names))
                else {
                    complete = false;
                    break;
                };
                Some(child_stats)
            } else {
                None
            };
            if stats.add_entry(entry.name.len(), child).is_err() {
                complete = false;
                break;
            }
        }
        if complete && stats.check_at(0, 0).is_ok() {
            budget_cache.insert((id.clone(), skip_invalid_names), stats);
        }
    }
}

/// A Git commit and its stored record, ready to be named by the sync step.
#[derive(Debug)]
pub struct ExportedCommit {
    /// The commit's Git object ID.
    pub git: GitId,
    /// The Object_ID of the Git_Commit_Record.
    pub record: ObjectId,
    /// The exported Revision.
    pub revision: ObjectId,
}

/// The outcome of an export to Git.
#[derive(Debug)]
pub struct ExportReport {
    /// Git state at the start of planning, for compare-and-swap ref updates.
    pub observed: GitState,
    /// Changed branch and parked refs, before Git-side drift filtering.
    pub updates: Vec<RefUpdate>,
    /// The target HEAD, or `None` to leave HEAD alone.
    pub head: Option<HeadState>,
    /// The commit `HEAD` is intended to resolve to, or `None` when unborn or
    /// unexportable. Used to verify that a post-filter attached branch holds
    /// the intended commit before attaching `HEAD`.
    pub head_commit: Option<GitId>,
    /// Commits written or rebuilt, parents first, with their stored records.
    pub commits: Vec<ExportedCommit>,
    /// Targets that could not be exported, with the missing dependency.
    pub warnings: Vec<String>,
    /// Export-verified working-tree stat hints for leaves of `head_commit`,
    /// populated only when `direct_clean` verified the working tree matched
    /// exported bytes.
    #[doc(hidden)]
    pub verified_stats: Option<ExportStatHints>,
}
