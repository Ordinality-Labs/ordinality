//! Shared read-only local metadata inspector used by `ord doctor`, `ord verify`,
//! and `ord verify --repair`.
//!
//! Strictly read-only: never acquires a write lock and never modifies `.ord/`.

use std::path::PathBuf;

use pqvcs_cli_git::BridgeContext;

use super::bridge_config::{
    inspect_bridge_config_with_context, BridgeConfigInspection, RepairableBridgeConfig,
    UnrepairableBridgeConfig,
};
use super::shelve_store;
use crate::display::escape;
use crate::error::CliError;
use crate::git::sync as git_sync;
use crate::repo::Repo;
use crate::wc::checkout;
use crate::wc::state::{self as wc_state, WcState};

/// Details for one damaged local metadata file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalMetadataFailure {
    /// Path to the damaged metadata file.
    pub(crate) path: PathBuf,
    /// Concise reason without duplicating the `corrupt local metadata <path>:` prefix.
    pub(crate) reason: String,
    /// Full error text for combined diagnostic messages.
    pub(crate) display: String,
}

impl LocalMetadataFailure {
    fn from_error(default_path: PathBuf, err: CliError) -> Self {
        let display = err.to_string();
        match err {
            CliError::CorruptLocalMetadata { path, reason } => Self {
                path,
                reason,
                display,
            },
            _ => Self {
                path: default_path,
                reason: display.clone(),
                display,
            },
        }
    }
}

/// Health of `.ord/wc-state` and `.ord/wc-state.journal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WcStateIssue {
    /// `.ord/wc-state` or `.ord/wc-state.journal` is corrupt and must be rebuilt.
    Corrupt(LocalMetadataFailure),
    /// `.ord/wc-state.journal` has a truncated or damaged tail frame that can be compacted.
    TruncatedJournalTail,
}

/// Read-only status of a crash-recovery marker file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum MarkerStatus {
    /// Marker file is absent.
    #[default]
    Absent,
    /// Marker file is present and valid.
    Valid,
    /// Marker file is present but corrupt or unreadable.
    Corrupt(LocalMetadataFailure),
}

impl MarkerStatus {
    pub(crate) fn corrupt(&self) -> Option<&LocalMetadataFailure> {
        match self {
            Self::Corrupt(failure) => Some(failure),
            Self::Absent | Self::Valid => None,
        }
    }
}

/// One damaged `.ord/workspaces/<name>/root` metadata entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorruptWorkspaceRoot {
    pub(crate) name: String,
    pub(crate) failure: LocalMetadataFailure,
}

/// One damaged or stray entry under `.ord/shelves/` (or a non-directory `.ord/shelves`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CorruptShelfEntry {
    pub(crate) file_name: String,
    pub(crate) is_shelves_dir: bool,
    pub(crate) failure: LocalMetadataFailure,
}

/// Unified read-only inspection report for all local metadata files under `.ord/`.
#[derive(Debug, Default)]
pub(crate) struct LocalMetadataReport {
    pub(crate) wc_state: Option<WcState>,
    pub(crate) wc_state_issue: Option<WcStateIssue>,
    pub(crate) wc_rev_corrupt: Option<LocalMetadataFailure>,
    pub(crate) checkout_pending: MarkerStatus,
    pub(crate) head_corrupt: Option<LocalMetadataFailure>,
    pub(crate) bisect_state_corrupt: Option<LocalMetadataFailure>,
    pub(crate) rebase_state_corrupt: Option<LocalMetadataFailure>,
    pub(crate) git_export_pending: MarkerStatus,
    pub(crate) bridge_config: BridgeConfigInspection,
    pub(crate) workspace_roots_corrupt: Vec<CorruptWorkspaceRoot>,
    pub(crate) shelves_corrupt: Vec<CorruptShelfEntry>,
}

impl LocalMetadataReport {
    /// Returns `true` when any local metadata file is corrupt or `.ord/wc-state.journal`
    /// has a truncated tail that `ord verify --repair` can compact.
    pub(crate) fn has_repairable_issues(&self) -> bool {
        self.has_corruption() || self.has_truncated_journal_tail()
    }

    /// Returns `true` when at least one local metadata file is corrupt.
    pub(crate) fn has_corruption(&self) -> bool {
        matches!(self.wc_state_issue, Some(WcStateIssue::Corrupt(_)))
            || self.wc_rev_corrupt.is_some()
            || self.checkout_pending.corrupt().is_some()
            || self.head_corrupt.is_some()
            || self.bisect_state_corrupt.is_some()
            || self.rebase_state_corrupt.is_some()
            || self.git_export_pending.corrupt().is_some()
            || self.bridge_config_repairable().is_some()
            || !self.workspace_roots_corrupt.is_empty()
            || !self.shelves_corrupt.is_empty()
    }

    /// Returns `true` when `.ord/wc-state.journal` has a truncated tail frame.
    pub(crate) fn has_truncated_journal_tail(&self) -> bool {
        matches!(
            self.wc_state_issue,
            Some(WcStateIssue::TruncatedJournalTail)
        )
    }

    /// Returns `true` when `.ord/wc-state` or `.ord/wc-rev` is corrupt.
    pub(crate) fn has_wc_cache_corruption(&self) -> bool {
        matches!(self.wc_state_issue, Some(WcStateIssue::Corrupt(_)))
            || self.wc_rev_corrupt.is_some()
    }

    /// Returns `true` when `.ord/wc-state` must be rebuilt from scratch.
    pub(crate) fn rebuilds_wc_state_from_scratch(&self) -> bool {
        matches!(self.wc_state_issue, Some(WcStateIssue::Corrupt(_)))
    }

    /// Returns the failure details when `.ord/git/export-pending` is corrupt.
    pub(crate) fn git_export_pending_corrupt(&self) -> Option<&LocalMetadataFailure> {
        self.git_export_pending.corrupt()
    }

    /// Returns details when `.ord/git/config` is corrupt and deterministically repairable.
    pub(crate) fn bridge_config_repairable(&self) -> Option<&RepairableBridgeConfig> {
        match &self.bridge_config {
            BridgeConfigInspection::Repairable(info) => Some(info),
            BridgeConfigInspection::Absent
            | BridgeConfigInspection::Valid(_)
            | BridgeConfigInspection::Unrepairable(_) => None,
        }
    }

    /// Returns details when `.ord/git/config` is invalid and cannot be safely reconstructed.
    pub(crate) fn bridge_config_unrepairable(&self) -> Option<&UnrepairableBridgeConfig> {
        match &self.bridge_config {
            BridgeConfigInspection::Unrepairable(info) => Some(info),
            BridgeConfigInspection::Absent
            | BridgeConfigInspection::Valid(_)
            | BridgeConfigInspection::Repairable(_) => None,
        }
    }

    /// Human-readable descriptions of all repairable issues (including truncated journal tail).
    pub(crate) fn describe_items(&self) -> Vec<String> {
        let mut items = self.describe_corrupt_items();
        if self.has_truncated_journal_tail() {
            items.push(".ord/wc-state.journal (truncated or damaged tail frame)".to_owned());
        }
        items
    }

    fn describe_corrupt_items(&self) -> Vec<String> {
        let mut items = Vec::new();
        if let Some(ref fail) = self.wc_rev_corrupt {
            items.push(format!(".ord/wc-rev ({})", fail.display));
        }
        if let Some(fail) = self.checkout_pending.corrupt() {
            items.push(format!(".ord/checkout-pending ({})", fail.display));
        }
        if let Some(ref fail) = self.head_corrupt {
            items.push(format!(".ord/head ({})", fail.display));
        }
        if let Some(ref fail) = self.bisect_state_corrupt {
            items.push(format!(".ord/bisect-state.json ({})", fail.display));
        }
        if let Some(ref fail) = self.rebase_state_corrupt {
            items.push(format!(".ord/rebase-state ({})", fail.display));
        }
        if let Some(fail) = self.git_export_pending.corrupt() {
            items.push(format!(".ord/git/export-pending ({})", fail.display));
        }
        if let Some(info) = self.bridge_config_repairable() {
            items.push(format!(".ord/git/config ({})", info.reason));
        }
        for entry in &self.workspace_roots_corrupt {
            items.push(format!(
                ".ord/workspaces/{}/root ({})",
                entry.name, entry.failure.display
            ));
        }
        for entry in &self.shelves_corrupt {
            if entry.is_shelves_dir {
                items.push(format!(".ord/shelves ({})", entry.failure.display));
            } else {
                items.push(format!(
                    ".ord/shelves/{} ({})",
                    escape(entry.file_name.as_bytes()),
                    entry.failure.display
                ));
            }
        }
        if let Some(WcStateIssue::Corrupt(ref fail)) = self.wc_state_issue {
            items.push(format!(".ord/wc-state ({})", fail.display));
        }
        items
    }

    /// Raw error messages for all corrupt metadata files, for `ord doctor`.
    pub(crate) fn error_messages(&self) -> Vec<String> {
        self.corrupt_failures()
            .into_iter()
            .map(|f| f.display.clone())
            .collect()
    }

    /// Converts any corrupt local metadata findings into a [`CliError::CorruptLocalMetadata`]
    /// for read-only `ord verify`. Returns `None` when no metadata file is corrupt.
    pub(crate) fn to_corrupt_error(&self, repo: &Repo) -> Option<CliError> {
        let failures = self.corrupt_failures();
        match failures.as_slice() {
            [] => None,
            [only] => Some(CliError::corrupt_local_metadata(
                only.path.clone(),
                only.reason.clone(),
            )),
            _ => Some(CliError::corrupt_local_metadata(
                repo.dir(),
                self.describe_corrupt_items().join("; "),
            )),
        }
    }

    fn corrupt_failures(&self) -> Vec<&LocalMetadataFailure> {
        let mut out = Vec::new();
        if let Some(WcStateIssue::Corrupt(ref fail)) = self.wc_state_issue {
            out.push(fail);
        }
        if let Some(ref fail) = self.wc_rev_corrupt {
            out.push(fail);
        }
        if let Some(fail) = self.checkout_pending.corrupt() {
            out.push(fail);
        }
        if let Some(ref fail) = self.head_corrupt {
            out.push(fail);
        }
        if let Some(ref fail) = self.bisect_state_corrupt {
            out.push(fail);
        }
        if let Some(ref fail) = self.rebase_state_corrupt {
            out.push(fail);
        }
        if let Some(fail) = self.git_export_pending.corrupt() {
            out.push(fail);
        }
        for entry in &self.workspace_roots_corrupt {
            out.push(&entry.failure);
        }
        for entry in &self.shelves_corrupt {
            out.push(&entry.failure);
        }
        out
    }
}

/// Inspects all local metadata files under `.ord/` strictly read-only:
/// `.ord/wc-state`, `.ord/wc-state.journal`, `.ord/wc-rev`,
/// `.ord/checkout-pending`, `.ord/head`, `.ord/bisect-state.json`,
/// `.ord/rebase-state`, `.ord/git/export-pending`, and `.ord/workspaces/*/root`.
pub(crate) fn inspect_local_metadata(repo: &Repo) -> LocalMetadataReport {
    inspect_local_metadata_with_context(repo, None)
}

/// Like [`inspect_local_metadata`], reusing an optional shared [`BridgeContext`]
/// when checking `.ord/git/config`.
pub(crate) fn inspect_local_metadata_with_context(
    repo: &Repo,
    bridge_ctx: Option<&mut BridgeContext>,
) -> LocalMetadataReport {
    let mut report = LocalMetadataReport::default();

    match WcState::load_optional(repo) {
        Ok(Some(state)) => {
            if state.journal_had_truncated_tail() {
                report.wc_state_issue = Some(WcStateIssue::TruncatedJournalTail);
            }
            report.wc_state = Some(state);
        }
        Ok(None) => {}
        Err(err) => {
            report.wc_state_issue = Some(WcStateIssue::Corrupt(LocalMetadataFailure::from_error(
                wc_state::path(repo),
                err,
            )));
        }
    }

    if let Err(err) = repo.read_wc_rev() {
        report.wc_rev_corrupt = Some(LocalMetadataFailure::from_error(
            repo.workspace_dir().join("wc-rev"),
            err,
        ));
    }

    report.checkout_pending = match pqvcs_cli_wc::wc::checkout::validate_marker(repo) {
        Ok(false) => MarkerStatus::Absent,
        Ok(true) => MarkerStatus::Valid,
        Err(err) => MarkerStatus::Corrupt(LocalMetadataFailure::from_error(
            checkout::marker_path(repo),
            err,
        )),
    };

    if let Err(err) = pqvcs_cli_core::head::read(repo) {
        report.head_corrupt = Some(LocalMetadataFailure::from_error(
            repo.workspace_dir().join("head"),
            err,
        ));
    }

    if let Err(err) = super::bisect::state::BisectState::load(repo) {
        report.bisect_state_corrupt = Some(LocalMetadataFailure::from_error(
            repo.workspace_dir().join("bisect-state.json"),
            err,
        ));
    }

    if let Err(err) = pqvcs_cli_engine::commands::rebase_state::load_state_optional(repo) {
        report.rebase_state_corrupt = Some(LocalMetadataFailure::from_error(
            repo.workspace_dir().join("rebase-state"),
            err,
        ));
    }

    report.git_export_pending = match git_sync::validate_marker(repo) {
        Ok(false) => MarkerStatus::Absent,
        Ok(true) => MarkerStatus::Valid,
        Err(err) => MarkerStatus::Corrupt(LocalMetadataFailure::from_error(
            git_sync::marker_path(repo),
            err,
        )),
    };

    report.bridge_config = inspect_bridge_config_with_context(repo, None, bridge_ctx);

    if let Ok(scan) = pqvcs_cli_core::workspace_registry::inspect_workspace_roots(repo.dir()) {
        let pqvcs_cli_core::workspace_registry::WorkspaceRootScan { corrupt, .. } = scan;
        report.workspace_roots_corrupt = corrupt
            .into_iter()
            .map(
                |pqvcs_cli_core::workspace_registry::WorkspaceRootFailure {
                     name,
                     path,
                     reason,
                     display,
                 }| CorruptWorkspaceRoot {
                    name,
                    failure: LocalMetadataFailure {
                        path,
                        reason,
                        display,
                    },
                },
            )
            .collect();
    }

    match shelve_store::scan_shelves(repo) {
        Ok(scan) => {
            report.shelves_corrupt = scan
                .damaged
                .into_iter()
                .map(|entry| CorruptShelfEntry {
                    file_name: entry.file_name,
                    is_shelves_dir: entry.is_shelves_dir,
                    failure: LocalMetadataFailure {
                        path: entry.path,
                        reason: entry.reason,
                        display: entry.display,
                    },
                })
                .collect();
        }
        Err(err) => {
            let dir = shelve_store::shelves_dir(repo);
            report.shelves_corrupt.push(CorruptShelfEntry {
                file_name: shelve_store::SHELVES_DIR.to_owned(),
                is_shelves_dir: true,
                failure: LocalMetadataFailure::from_error(dir, err),
            });
        }
    }

    report
}

/// Runs the shared read-only local metadata check for `ord verify`.
///
/// Returns [`CliError::CorruptLocalMetadata`] when any local metadata file is
/// corrupt, and emits a human-mode warning when `.ord/wc-state.journal` has
/// only a truncated tail.
pub(crate) fn check_read_only_verify(repo: &Repo, ctx: &super::RunContext) -> Result<(), CliError> {
    let local_metadata = inspect_local_metadata(repo);
    if let Some(err) = local_metadata.to_corrupt_error(repo) {
        return Err(err);
    }
    if local_metadata.has_truncated_journal_tail() && !ctx.is_json() {
        ctx.write_warning(
            ".ord/wc-state.journal has a truncated or damaged tail frame (valid prefix replayed); will compact automatically on next save, or run 'ord verify --repair'",
        );
    }
    Ok(())
}
