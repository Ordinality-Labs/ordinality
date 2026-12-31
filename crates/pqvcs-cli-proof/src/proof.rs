//! M5 proof snapshot capture from the local repository state.
//!
//! The capture is pre-acceptance evidence only: it reads the exact operation-log
//! position and working-copy scan result, but never appends an operation, saves
//! WC_State or writes to Git. Callers must pass the same [`OpIndex`] they passed
//! to [`scan_revision`], before any mutation of either.
//!
//! Paths are the flattened tree entries whose presence, kind or target differs
//! between the previous root tree and the scan output. Input objects are the
//! previous view, revision and root tree plus every target or directory-tree
//! object at those paths; output objects are the same projection of the
//! proposed view, revision and tree. They are exact affected-object sets, not
//! full object closures.

use pqvcs_kernel::git::HeadState;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{
    proposal_record as build_proposal_record, repository_record as build_repository_record,
    PccRefusal, ProofRecord, ProposalRecordFields, RepositoryRecordFields,
};

use crate::keys::Signer;
use crate::wc::scan::RevisionScan;
use crate::wc::tree::join;
use crate::CliError;

const DIGEST_LEN: usize = 48;
const ZERO_DELEGATION: [u8; DIGEST_LEN] = [0; DIGEST_LEN];
const GIT_CONVERSION: &[u8] = b"ord-git-sync/v1";

/// A proof snapshot capture failure.
#[derive(Debug, thiserror::Error)]
pub enum ProofSnapshotError {
    /// A repository, object or Git operation failed.
    #[error(transparent)]
    Cli(#[from] CliError),
    /// Canonical PCC record construction failed closed.
    #[error(transparent)]
    Pcc(#[from] PccRefusal),
    /// The scan contained no proposed change.
    #[error("proof snapshot requires a changed working-copy scan")]
    UnchangedScan,
    /// The operation log has no current view.
    #[error("proof snapshot requires an initialized operation log")]
    NoCurrentView,
    /// PCC evidence is fixed to SHA-384 object digests.
    #[error("proof snapshot requires SHA-384 repository object IDs")]
    UnsupportedHash,
    /// A canonical object list repeated an object.
    #[error("proof snapshot object list is not duplicate-free")]
    DuplicateObject,
    /// A canonical object list exceeds the PCC object bound.
    #[error("proof snapshot object list exceeds the PCC object bound")]
    TooManyObjects,
    /// The changed-path list exceeds the PCC path bound.
    #[error("proof snapshot path list exceeds the PCC path bound")]
    TooManyPaths,
    /// A changed path is not canonical repository-relative byte form.
    #[error("proof snapshot changed path is not canonical repository-relative bytes: {0}")]
    NonCanonicalChangedPath(&'static str),
    /// Two distinct changed paths name the same entry under repository name folding.
    #[error("proof snapshot changed paths collide under repository name normalization")]
    NormalizationCollision,
    /// The scan output does not decode to the expected tree.
    #[error("working-copy scan output is internally inconsistent")]
    InconsistentScan,
    /// A colocated Git repository could not be observed.
    #[error("colocated Git is unavailable: {0}")]
    GitUnavailable(&'static str),
    /// Live Git and the bridge disagree about the object format.
    #[error("colocated Git object format differs from the bridge configuration")]
    GitFormatMismatch,
    /// Required post-acceptance Git publication evidence is absent.
    #[error("colocated Git publication evidence is unavailable: {0}")]
    GitPublicationUnavailable(&'static str),
}

impl From<KernelError> for ProofSnapshotError {
    fn from(error: KernelError) -> Self {
        Self::Cli(CliError::from(error))
    }
}

/// Authority scope identifiers supplied by the caller.
///
/// A local M2 repository does not yet persist these M4/M5 identifiers, so the
/// proof orchestration layer must pin them explicitly instead of inventing them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityScope {
    /// Authority domain identifier.
    pub authority_domain: [u8; 16],
    /// Authority journal identifier.
    pub authority_journal_id: [u8; 16],
    /// Target log identifier.
    pub target_log_id: [u8; 16],
}

/// Exact previous Ordinality state used by the proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositorySnapshot {
    /// Local repository identifier.
    pub repository_id: [u8; 16],
    /// Repository format number.
    pub repository_format: u64,
    /// Repository object hash algorithm name.
    pub hash_algorithm: Vec<u8>,
    /// Repository signature profile identifier.
    pub profile: Vec<u8>,
    /// Previous working-copy revision object digest.
    pub previous_revision: [u8; DIGEST_LEN],
    /// Previous view object digest.
    pub previous_view: [u8; DIGEST_LEN],
    /// Previous root tree object digest.
    pub previous_tree: [u8; DIGEST_LEN],
    /// Zero-based position of the previous operation.
    pub previous_log_position: u64,
    /// Point-in-time colocated Git observation.
    pub git: GitObservationSnapshot,
}

/// Canonical projection of the colocated Git observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObservationSnapshot {
    /// Whether the repository is colocated with Git.
    pub present: bool,
    /// `sha1` or `sha256` when present; empty otherwise.
    pub object_format: Vec<u8>,
    /// Full branch ref when attached or unborn; empty when detached or absent.
    pub branch: Vec<u8>,
    /// Raw Git head object ID bytes; empty when unborn or absent.
    pub head: Vec<u8>,
    /// Latest Git sync record object digest; empty when no sync exists.
    pub mapping_record: Vec<u8>,
    /// Ordinality revision mapped to the observed head; empty when unborn or absent.
    pub ordinal_revision: Vec<u8>,
    /// Conversion settings identifier.
    pub conversion: Vec<u8>,
}

impl GitObservationSnapshot {
    fn absent() -> Self {
        Self {
            present: false,
            object_format: Vec::new(),
            branch: Vec::new(),
            head: Vec::new(),
            mapping_record: Vec::new(),
            ordinal_revision: Vec::new(),
            conversion: Vec::new(),
        }
    }
}

/// Canonical proposal evidence captured from one working-copy scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalSnapshot {
    /// Proposed change object digest.
    pub change_id: [u8; DIGEST_LEN],
    /// Parent object digests in byte-wise canonical order.
    pub parent_ids: Vec<[u8; DIGEST_LEN]>,
    /// Byte-wise sorted unique changed repository-relative paths.
    pub paths: Vec<Vec<u8>>,
    /// Input object digests in byte-wise canonical order.
    pub input_object_ids: Vec<[u8; DIGEST_LEN]>,
    /// Output object digests in byte-wise canonical order.
    pub output_object_ids: Vec<[u8; DIGEST_LEN]>,
    /// Plain SHA-384 digest of the exact caller-supplied intent bytes.
    pub intent_digest: [u8; DIGEST_LEN],
    /// Agent run identifier, or `None` for a person.
    pub agent_run_id: Option<[u8; 16]>,
    /// Delegation entry digest, or `None` for a person.
    pub delegation_id: Option<[u8; DIGEST_LEN]>,
    /// Canonical domain-separated PCC proposal digest.
    pub proposal_digest: [u8; DIGEST_LEN],
}

impl ProposalSnapshot {
    fn record_fields(&self, digest: [u8; DIGEST_LEN]) -> ProposalRecordFields {
        ProposalRecordFields {
            change_id: self.change_id.to_vec(),
            parent_ids: self.parent_ids.iter().map(|id| id.to_vec()).collect(),
            paths: self.paths.clone(),
            input_object_ids: self.input_object_ids.iter().map(|id| id.to_vec()).collect(),
            output_object_ids: self
                .output_object_ids
                .iter()
                .map(|id| id.to_vec())
                .collect(),
            intent_digest: self.intent_digest.to_vec(),
            agent_run_id: self.agent_run_id.map_or_else(Vec::new, |run| run.to_vec()),
            delegation_id: self.delegation_id.unwrap_or(ZERO_DELEGATION).to_vec(),
            proposal_digest: digest.to_vec(),
        }
    }

    /// Builds the canonical PCC proposal record for this snapshot.
    pub fn record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        Ok(build_proposal_record(
            self.record_fields(self.proposal_digest),
        )?)
    }
}

/// One exact pre-acceptance proof snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSnapshot {
    /// Explicit authority scope pinned by the caller.
    pub authority: AuthorityScope,
    /// Repository and previous-state evidence.
    pub repository: RepositorySnapshot,
    /// Proposal evidence.
    pub proposal: ProposalSnapshot,
}

impl ProofSnapshot {
    /// Builds the canonical PCC repository record for this snapshot.
    pub fn repository_record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        let git = &self.repository.git;
        Ok(build_repository_record(RepositoryRecordFields {
            authority_domain: self.authority.authority_domain.to_vec(),
            repository_id: self.repository.repository_id.to_vec(),
            authority_journal_id: self.authority.authority_journal_id.to_vec(),
            target_log_id: self.authority.target_log_id.to_vec(),
            previous_revision: self.repository.previous_revision.to_vec(),
            previous_view: self.repository.previous_view.to_vec(),
            previous_tree: self.repository.previous_tree.to_vec(),
            previous_log_position: self.repository.previous_log_position,
            git_present: git.present,
            git_object_format: git.object_format.clone(),
            git_branch: git.branch.clone(),
            git_head: git.head.clone(),
            git_mapping_record: git.mapping_record.clone(),
            git_ordinal_revision: git.ordinal_revision.clone(),
            git_conversion: git.conversion.clone(),
        })?)
    }

    /// Builds the canonical PCC proposal record for this snapshot.
    pub fn proposal_record(&self) -> Result<ProofRecord, ProofSnapshotError> {
        self.proposal.record()
    }
}

/// Inputs that cannot be derived from the repository alone.
#[derive(Debug, Clone, Copy)]
pub struct CaptureInput<'a> {
    /// Authority scope pinned by the proof orchestrator.
    pub authority: AuthorityScope,
    /// Signer selected through the existing CLI key/agent path.
    pub signer: &'a Signer,
    /// Exact canonical intent bytes to digest.
    pub intent: &'a [u8],
}

/// The scan and the proof snapshot captured from it.
#[derive(Debug)]
pub struct CapturedSnapshot {
    /// The working-copy scan. Its WC_State remains unsaved.
    pub scan: RevisionScan,
    /// Captured typed proof snapshot.
    pub snapshot: ProofSnapshot,
}

mod diff;
mod evidence;
pub(crate) mod git_bridge;
pub use crate::wc::overlay::ScanOverlayStore;
mod publication;
mod scan;

pub use evidence::{
    capture_authorization, capture_human_warrant, capture_policy, capture_warrant,
    validate_warrant_binding, verify_warrant_authority, AuthorizationDecision,
    AuthorizationEvidenceInput, AuthorizationReason, AuthorizationSnapshot, PolicyEvidenceInput,
    PolicyRuleDecision, PolicySnapshot, WarrantSnapshot,
};
pub use publication::{capture_git_publication, GitPublicationInput, PublicationSnapshot};
#[allow(unused_imports)]
use scan::{
    array48, canonical_changed_paths, canonical_object_list, changed_path_shape_error,
    collect_tree_objects_at, decode_change, decode_tree, has_path_at_or_under, insert_object,
    insert_verified_object, object48, object_format_name, object_set, ChangedTargets, DiffContext,
    EntryClass,
};
pub use scan::{
    capture_scan, capture_scan_with_store, capture_working_copy, capture_working_copy_ephemeral_at,
    capture_working_copy_ephemeral_for_run,
};

#[cfg(test)]
#[allow(unused_imports)]
use crate::{
    git::{
        colocate, mapping, refs,
        validate::{self, BridgeViolation},
    },
    ops::OpIndex,
    repo::Repo,
    wc::{portable::NameFolding, scan::scan_revision, tree::TreeBudget},
};
#[cfg(test)]
#[allow(unused_imports)]
use pqvcs_cli_git::bridge_context::{BridgeContext, BridgeContextGitExt};
#[cfg(test)]
#[allow(unused_imports)]
use pqvcs_kernel::{
    crypto::{KeyId, Profile, PublicKey},
    encoding::Canonical,
    git::{GitCommitRecord, GitId, GitObjectType, GitSyncRecord, ObjectFormat, Origin},
    hash::{HashAlgorithm, ObjectId},
    history::{Change, EntryKind, Tree, TreeEntry, View},
    record::{
        op_type, verify_warrant_device_signature, ActionRecord, AgentChangeWarrant, SignedRecord,
        StoredRecord,
    },
    store::ObjectStore,
};
#[cfg(test)]
#[allow(unused_imports)]
use pqvcs_wire_proofs::change_proof::{
    authorization_digest as canonical_authorization_digest,
    authorization_record as build_authorization_record, canonical_policy_digest,
    first_uncovered_sorted, is_strictly_ascending, policy_record as build_policy_record,
    proposal_digest as canonical_proposal_digest,
    publication_digest as canonical_publication_digest,
    publication_record as build_publication_record, warrant_digest as canonical_warrant_digest,
    warrant_record as build_warrant_record, AuthorizationRecordFields, PccAuthorizationFacts,
    PccPublicationFacts, PccPublicationOutcome, PolicyRecordFields, PublicationRecordFields,
    RefusalCode, WarrantRecordFields, PCC_MAX_OBJECTS, PCC_MAX_PATHS,
};
#[cfg(test)]
#[allow(unused_imports)]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod coalesced_export_tests;
#[cfg(test)]
mod tests;
