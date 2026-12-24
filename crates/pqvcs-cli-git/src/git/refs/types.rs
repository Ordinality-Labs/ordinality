//! Data types for managed Git ref state and compare-and-swap transactions.

use std::collections::BTreeMap;

use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, HeadState};

/// The Git state observed by the bridge.
#[derive(Debug, Clone)]
pub struct GitState {
    /// Git's attached, detached or unborn HEAD.
    pub head: HeadState,
    /// Resolved commit ID when `head` is `HeadState::Attached` to an unmanaged
    /// symbolic ref that is not present in `refs`, or `None` otherwise.
    pub head_commit: Option<GitId>,
    /// Managed ref names and the commits they point to (annotated tags are peeled).
    pub refs: BTreeMap<Vec<u8>, GitId>,
    /// Raw tag object IDs for peeled annotated tags, keyed by full ref name.
    /// Used as the expected `old` value in compare-and-swap ref updates.
    pub raw_tag_oids: BTreeMap<Vec<u8>, GitId>,
}

impl GitState {
    /// The raw object ID currently stored at `name` in Git: the tag object ID
    /// for a peeled annotated tag, or the commit ID otherwise.
    pub fn raw_ref_oid(&self, name: &[u8]) -> Option<&GitId> {
        self.raw_tag_oids.get(name).or_else(|| self.refs.get(name))
    }

    /// The commit ID that `HEAD` resolves to, including when `HEAD` points
    /// symbolically to an existing unmanaged ref.
    pub fn head_commit(&self) -> Option<&GitId> {
        match &self.head {
            HeadState::Attached(name) => self.refs.get(name).or(self.head_commit.as_ref()),
            HeadState::Detached(id) => Some(id),
            HeadState::Unborn(_) => None,
        }
    }
}

/// One ref update with an expected old value.
#[derive(Debug)]
pub struct RefUpdate {
    /// The full Git ref name.
    pub name: Vec<u8>,
    /// The new value, or `None` to delete the ref.
    pub new: Option<GitId>,
    /// The expected old value, or `None` if the ref must not exist.
    pub old: Option<GitId>,
}

/// A requested `HEAD` move with the `HEAD` observed when it was planned.
#[derive(Debug)]
pub struct HeadUpdate {
    /// The `HEAD` to write.
    pub new: HeadState,
    /// The `HEAD` that `read_state` returned; anything else is `RefError::Moved`.
    pub old: HeadState,
}

/// A Git ref transaction failure.
#[derive(Debug)]
pub enum RefError {
    /// A ref no longer has the expected value.
    Moved,
    /// Another command or repository error.
    Cli(CliError),
}
