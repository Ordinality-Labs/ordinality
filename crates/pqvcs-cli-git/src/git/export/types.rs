//! Output types produced when planning a Git export.

use std::collections::HashMap;

use pqvcs_kernel::git::{GitId, HeadState};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::KernelError;

use super::super::refs::{GitState, RefUpdate};
use pqvcs_cli_core::CliError;

#[derive(Debug)]
pub(super) enum BuildError {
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
pub(super) type Resolved = HashMap<ObjectId, Result<GitId, String>>;

pub(super) enum Visit {
    Enter(ObjectId),
    Finish(ObjectId, Change),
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
}
