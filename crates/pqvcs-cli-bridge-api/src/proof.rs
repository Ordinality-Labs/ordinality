//! Staged save-export and proof Git observation/publication contracts.

use std::fmt::Debug;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::state::WcState;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::FsStoreBatch;

use crate::{fallback_is_colocated, provider, unregistered_provider_error, BridgeContext};

/// Type-erased handle to a staged colocated Git export produced by
/// `try_stage_save_export` and implemented by `pqvcs-cli-git`.
pub trait StagedSaveExport: Debug {
    /// Flushes staged Git objects alongside the native `FsStoreBatch`.
    fn flush_with_batch(&mut self, repo: &Repo, batch: FsStoreBatch) -> Result<(), CliError>;

    /// Writes `.ord/git/export-pending` before the coalesced oplog sync barrier.
    fn write_marker_for_oplog(
        &mut self,
        repo: &Repo,
        operation_cursor: usize,
    ) -> Result<(), CliError>;

    /// Applies Git refs, `HEAD`, index update, and records `GIT_EXPORT`.
    fn finish(
        self: Box<Self>,
        repo: &Repo,
        idx: &mut OpIndex,
        signer: &dyn SignerProvider,
        bridge: &mut BridgeContext,
    ) -> Result<(), CliError>;
}

/// Outcome of attempting to stage a colocated Git export for `ord save`.
#[derive(Debug)]
pub enum StagedSaveExportOutcome {
    /// Export objects and planned sync record were staged into `batch`.
    Staged(Box<dyn StagedSaveExport>),
    /// Fall back to the standard post-save `finish_with_context` path.
    Fallback,
    /// Git is unavailable or refused repository ownership; post-save export should be skipped.
    Unavailable,
}

/// Point-in-time colocated Git observation for proof capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitProofObservation {
    /// Whether the repository is colocated with Git.
    pub present: bool,
    /// Git object format (`b"sha1"` or `b"sha256"`), empty when absent.
    pub object_format: Vec<u8>,
    /// Attached/unborn full ref name, empty when detached or absent.
    pub branch: Vec<u8>,
    /// Raw Git commit digest bytes, empty when unborn or absent.
    pub head: Vec<u8>,
    /// 48-byte `GitSyncRecord` digest, empty when absent.
    pub mapping_record: Vec<u8>,
    /// 48-byte mapped Ordinality revision digest, empty when unmapped or absent.
    pub ordinal_revision: Vec<u8>,
}

/// Publication outcome classified by `capture_git_publication`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitPublicationOutcomeKind {
    /// Live Git ref/HEAD state matches the durable `GitSyncRecord`.
    Published,
    /// Live Git ref/HEAD state drifted after export.
    Race,
    /// Post-export drift with no published head commit.
    Indeterminate,
}

/// Typed refusal classification for Git publication capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitPublicationRefusalKind {
    /// Repository is not colocated or before-observation is missing.
    Missing,
    /// Publication evidence does not match expected state.
    Mismatch,
    /// Published Git commit could not be read back.
    Indeterminate,
}

/// Error returned by proof Git observation and publication capture.
#[derive(Debug)]
pub enum GitProofError {
    /// A colocated Git repository could not be observed.
    GitUnavailable(&'static str),
    /// Colocated Git object format differs from the bridge configuration.
    GitFormatMismatch,
    /// Colocated Git publication evidence is unavailable.
    GitPublicationUnavailable(&'static str),
    /// Repository state changed concurrently with the proof scan.
    InconsistentScan,
    /// Structured publication refusal with field name.
    Refusal {
        /// Refusal classification.
        kind: GitPublicationRefusalKind,
        /// Structured field path for the refusal.
        field: &'static str,
    },
    /// Underlying CLI/kernel/store error.
    Cli(CliError),
}

impl From<CliError> for GitProofError {
    fn from(value: CliError) -> Self {
        Self::Cli(value)
    }
}

/// Verified Git publication facts returned by `capture_git_publication`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitPublicationCapture {
    /// Outcome classification (`Published`, `Race`, or `Indeterminate`).
    pub outcome: GitPublicationOutcomeKind,
    /// Target ref from `GitSyncRecord::head`.
    pub target_ref: Vec<u8>,
    /// Published Git commit digest bytes.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree digest bytes.
    pub git_tree: Vec<u8>,
    /// 48-byte `GitSyncRecord` digest.
    pub mapping_record: Vec<u8>,
    /// Encoded `GitSyncRecord` receipt bytes.
    pub publication_receipt: Vec<u8>,
}

/// Attempts to stage a colocated Git export for `ord save` into `batch`.
#[allow(clippy::too_many_arguments)]
pub fn try_stage_save_export(
    repo: &Repo,
    idx: &OpIndex,
    signer: &dyn SignerProvider,
    batch: &FsStoreBatch,
    next_view: &View,
    wc_state: &WcState,
    bridge: &mut BridgeContext,
) -> Result<StagedSaveExportOutcome, CliError> {
    if let Some(p) = provider() {
        return p.try_stage_save_export(repo, idx, signer, batch, next_view, wc_state, bridge);
    }
    if !fallback_is_colocated(repo) {
        return Ok(StagedSaveExportOutcome::Fallback);
    }
    Err(unregistered_provider_error())
}

/// Observes the colocated Git repository state for proof capture.
pub fn observe_git_for_proof(
    repo: &Repo,
    idx: &OpIndex,
    bridge: Option<&mut BridgeContext>,
) -> Result<GitProofObservation, GitProofError> {
    if let Some(p) = provider() {
        return p.observe_git_for_proof(repo, idx, bridge);
    }
    if !fallback_is_colocated(repo) {
        return Ok(GitProofObservation {
            present: false,
            object_format: Vec::new(),
            branch: Vec::new(),
            head: Vec::new(),
            mapping_record: Vec::new(),
            ordinal_revision: Vec::new(),
        });
    }
    Err(GitProofError::Cli(unregistered_provider_error()))
}

/// Captures Git colocation publication assurance after the bridge's export
/// operation has been appended durably.
pub fn capture_git_publication(
    repo: &Repo,
    idx: &OpIndex,
    before_branch: &[u8],
    before_head: &[u8],
    ordinal_head: &[u8; 48],
    bridge: Option<&mut BridgeContext>,
) -> Result<GitPublicationCapture, GitProofError> {
    if let Some(p) = provider() {
        return p.capture_git_publication(
            repo,
            idx,
            before_branch,
            before_head,
            ordinal_head,
            bridge,
        );
    }
    if !fallback_is_colocated(repo) {
        return Err(GitProofError::GitPublicationUnavailable(
            "repository is not colocated",
        ));
    }
    Err(GitProofError::Cli(unregistered_provider_error()))
}
