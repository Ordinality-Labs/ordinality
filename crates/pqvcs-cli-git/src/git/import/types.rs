use std::collections::BTreeMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;

use super::super::conversion_cache::ConversionCache;
use super::super::drift::Parked;
use super::flatten_tree;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::{PathState, WcState};
use pqvcs_cli_core::CliError;

pub(super) fn is_special_path_state(state: &PathState) -> bool {
    matches!(
        state,
        PathState::Unmaterialized { .. }
            | PathState::Pending { .. }
            | PathState::ConflictWritten { .. }
    )
}

pub(super) fn filter_wc_state(
    repo: &Repo,
    object_store: &dyn ObjectStore,
    tree: &ObjectId,
) -> Result<Option<WcState>, CliError> {
    let mut state = WcState::load(repo)?;
    if !state
        .records
        .values()
        .any(|record| is_special_path_state(&record.state))
    {
        return Ok(None);
    }
    let mut flat = BTreeMap::new();
    flatten_tree(object_store, tree, b"", &mut flat)?;
    let before = state.records.len();
    state.records.retain(|path, record| {
        if is_special_path_state(&record.state) {
            flat.get(path) == record.state.entry().as_ref()
        } else {
            true
        }
    });
    if state.records.len() != before {
        Ok(Some(state))
    } else {
        Ok(None)
    }
}

/// Summary of commits and parked refs imported from colocated Git.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImportSummary {
    /// Number of Git commits imported into the repository.
    pub commits: usize,
    /// Parked Git refs created during import (for example, `refs/ord/parked/main/1`).
    pub parked_refs: Vec<Vec<u8>>,
}

impl ImportSummary {
    /// Returns `true` when no commits were imported and no refs were parked.
    pub fn is_empty(&self) -> bool {
        self.commits == 0 && self.parked_refs.is_empty()
    }

    /// Merges another import summary into this one.
    pub fn extend(&mut self, other: Self) {
        self.commits = self.commits.saturating_add(other.commits);
        self.parked_refs.extend(other.parked_refs);
    }
}

pub(super) struct Prepared {
    pub(super) view: View,
    pub(super) commits: Vec<ObjectId>,
    pub(super) revisions: Vec<ObjectId>,
    pub(super) parked: Vec<Parked>,
    pub(super) conversion_cache: ConversionCache,
    pub(super) wc_state: Option<WcState>,
}
