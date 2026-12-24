use std::collections::BTreeSet;

use aws_lc_rs::digest;

use crate::proof_composition::ProofDependency;
use crate::witness_intake_reconciliation::ProtectedWriteEvaluation;

use super::{
    PccRefusal, ProofVersion, PCC_RECORD_COUNT, TYPE_BOOL, TYPE_BYTES, TYPE_BYTES_LIST, TYPE_UINT,
};

/// One digest domain in the proof result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DigestDomain {
    /// Canonical outer-envelope transport digest.
    ChangeProofEnvelope,
    /// Canonical proposal evidence.
    Proposal,
    /// Canonical policy evidence.
    Policy,
    /// Canonical warrant evidence.
    Warrant,
    /// Canonical authorization evidence.
    Authorization,
    /// Canonical integration evidence.
    Integration,
    /// Canonical durability evidence.
    Durability,
    /// Canonical publication evidence.
    Publication,
    /// Inner capsule transport bytes.
    Capsule,
    /// Protected v2 envelope digest projection.
    ChangeProofEnvelopeV2,
    /// Protected v2 publication digest.
    PublicationV2,
}

impl DigestDomain {
    /// The nine non-envelope evidence domains in canonical order.
    pub const EVIDENCE: [Self; 8] = [
        Self::Proposal,
        Self::Policy,
        Self::Warrant,
        Self::Authorization,
        Self::Integration,
        Self::Durability,
        Self::Publication,
        Self::Capsule,
    ];

    /// Stable diagnostic-projection key.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChangeProofEnvelope => "changeProofEnvelopeDigest",
            Self::Proposal => "proposalDigest",
            Self::Policy => "policyDigest",
            Self::Warrant => "warrantDigest",
            Self::Authorization => "authorizationDigest",
            Self::Integration => "integrationDigest",
            Self::Durability => "durabilityDigest",
            Self::Publication => "publicationDigest",
            Self::Capsule => "capsuleDigest",
            Self::ChangeProofEnvelopeV2 => "changeProofEnvelopeDigest",
            Self::PublicationV2 => "publicationDigest",
        }
    }

    /// Domain-separation prefix used for canonical evidence digests.  The
    /// capsule transport digest intentionally remains the capsule byte digest
    /// inherited from M4 and does not use this prefix.
    pub const fn separation_prefix(self) -> &'static [u8] {
        match self {
            Self::ChangeProofEnvelope => b"pqvcs/change-proof/envelope-digest/v1\0",
            Self::Proposal => b"pqvcs/change-proof/proposal-digest/v1\0",
            Self::Policy => b"pqvcs/change-proof/policy-digest/v1\0",
            Self::Warrant => b"pqvcs/change-proof/warrant-digest/v1\0",
            Self::Authorization => b"pqvcs/change-proof/authorization-digest/v1\0",
            Self::Integration => b"pqvcs/change-proof/integration-digest/v1\0",
            Self::Durability => b"pqvcs/change-proof/durability-digest/v1\0",
            Self::Publication => b"pqvcs/change-proof/publication-digest/v1\0",
            Self::Capsule => b"pqvcs/change-proof/capsule-digest/v1\0",
            Self::ChangeProofEnvelopeV2 => b"pqvcs/change-proof/envelope-digest/v2\0",
            Self::PublicationV2 => b"pqvcs/change-proof/publication-digest/v2\0",
        }
    }
}

/// SHA-384 digest bytes used throughout the envelope.
pub type Digest384 = [u8; 48];

/// Computes a domain-separated SHA-384 evidence digest.
pub fn domain_digest(domain: DigestDomain, preimage: &[u8]) -> Digest384 {
    let mut input = Vec::with_capacity(
        domain
            .separation_prefix()
            .len()
            .saturating_add(preimage.len()),
    );
    input.extend_from_slice(domain.separation_prefix());
    input.extend_from_slice(preimage);
    sha384(&input)
}

/// Computes plain SHA-384.  This is used only where M5 inherits an existing
/// transport-digest definition, such as capsule bytes and the envelope trailer.
pub fn sha384(bytes: &[u8]) -> Digest384 {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

/// The nine digest values projected by the result record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofDigests {
    /// Canonical outer-envelope transport digest.
    pub change_proof_envelope: Digest384,
    /// Canonical proposal evidence digest.
    pub proposal: Digest384,
    /// Canonical policy evidence digest.
    pub policy: Digest384,
    /// Canonical warrant evidence digest.
    pub warrant: Digest384,
    /// Canonical authorization evidence digest.
    pub authorization: Digest384,
    /// Canonical integration evidence digest.
    pub integration: Digest384,
    /// Canonical durability evidence digest.
    pub durability: Digest384,
    /// Canonical publication evidence digest.
    pub publication: Digest384,
    /// Capsule transport-byte digest.
    pub capsule: Digest384,
}

/// A dependent piece of proof evidence that is absent.  A missing dependency
/// is a proof state, never an affirmative verification and never silently an
/// acceptance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MissingDependency {
    /// A required content-addressed object is absent.
    Object {
        /// Owning logical field.
        field: &'static str,
        /// Referenced object bytes.
        object_id: Vec<u8>,
    },
    /// A required capsule section is absent or empty.
    CapsuleSection(u64),
    /// Policy evidence bytes or an evidence object are absent.
    PolicyEvidence,
    /// Signed-action or delegation evidence is absent.
    AuthorizationEvidence,
    /// Durable-operation evidence is absent.
    DurabilityEvidence,
    /// Publication evidence is absent.
    PublicationEvidence,
    /// Deterministic integration evidence is absent.
    IntegrationEvidence,
    /// Warrant or explicit human-signer evidence is absent.
    WarrantEvidence,
    /// Required witness evidence is absent.
    WitnessEvidence,
    /// A dependent M4 proof-composition input is absent.
    ProofComposition(ProofDependency),
}

impl MissingDependency {
    /// Stable machine-readable dependency category.
    pub const fn category(&self) -> &'static str {
        match self {
            Self::Object { .. } => "object",
            Self::CapsuleSection(_) => "capsule-section",
            Self::PolicyEvidence => "policy-evidence",
            Self::AuthorizationEvidence => "authorization-evidence",
            Self::DurabilityEvidence => "durability-evidence",
            Self::PublicationEvidence => "publication-evidence",
            Self::IntegrationEvidence => "integration-evidence",
            Self::WarrantEvidence => "warrant-evidence",
            Self::WitnessEvidence => "witness-evidence",
            Self::ProofComposition(_) => "proof-composition",
        }
    }
}

/// A complete accepted proof evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedProof {
    /// Recomputed digest domains.  These are facts about the evidence, not a
    /// copy of the result record's claim.
    pub digests: ProofDigests,
}

/// An incomplete proof evaluation and the exact evidence required to finish it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompleteProof {
    /// Missing dependencies in deterministic order.
    pub missing: BTreeSet<MissingDependency>,
}

/// Typed result of evaluating a proof envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofVerdict {
    /// Every evaluated predicate passed and required dependencies are present.
    Accepted(Box<AcceptedProof>),
    /// The first failure is a stable refusal.
    Refused(PccRefusal),
    /// Verification cannot yet be affirmative because dependent evidence is absent.
    Incomplete(IncompleteProof),
}

/// One of the eight semantic PCC evidence decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PccEvidenceCategory {
    /// Repository and previous-state binding.
    Repository,
    /// Proposed-change binding.
    Proposal,
    /// Policy evidence and replayed policy outcome.
    Policy,
    /// Agent-change warrant or explicit human-signer evidence.
    Warrant,
    /// Signed action, delegation and authorization outcome.
    Authorization,
    /// Deterministic integration evidence.
    Integration,
    /// Durable-acceptance evidence.
    Durability,
    /// Publication-assurance evidence.
    Publication,
}

impl PccEvidenceCategory {
    /// The eight categories in schema-test-plan order.
    pub const ORDER: [Self; 8] = [
        Self::Repository,
        Self::Proposal,
        Self::Policy,
        Self::Warrant,
        Self::Authorization,
        Self::Integration,
        Self::Durability,
        Self::Publication,
    ];

    /// Stable machine-readable category name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::Proposal => "proposal",
            Self::Policy => "policy",
            Self::Warrant => "warrant",
            Self::Authorization => "authorization",
            Self::Integration => "integration",
            Self::Durability => "durability",
            Self::Publication => "publication",
        }
    }

    #[doc(hidden)]
    pub fn evaluation_rank(self) -> u8 {
        match self {
            Self::Repository => 2,
            Self::Policy => 3,
            Self::Warrant => 4,
            Self::Proposal | Self::Integration => 5,
            Self::Authorization => 6,
            Self::Durability => 7,
            Self::Publication => 8,
        }
    }
}

/// Outcome of one semantic PCC evidence decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PccDecisionOutcome {
    /// The evidence evaluated affirmatively.
    Passed,
    /// The decision cannot be affirmative because dependent evidence is absent.
    #[doc(hidden)]
    Incomplete(BTreeSet<MissingDependency>),
    /// The decision has a hard contradiction.
    Refused(PccRefusal),
    /// Evaluation stopped at an earlier hard contradiction.
    NotEvaluated,
}

/// One of the eight composed decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccDecision {
    /// Evidence category.
    pub category: PccEvidenceCategory,
    /// Category outcome.
    pub outcome: PccDecisionOutcome,
}

/// Typed signed-action authorization facts supplied by the authorization verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccAuthorizationFacts {
    /// Whether the canonical action signature and profile verified.
    pub action_signature_valid: bool,
    /// Whether the referenced delegation verified for an agent action. `None`
    /// means the evidence was not supplied and is therefore incomplete.
    pub delegation_valid: Option<bool>,
    /// Whether the replayed authorization decision allows this exact action.
    pub decision_allow: bool,
}

/// Typed warrant-enforcement decision supplied by the kernel boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PccWarrantDecision {
    /// The device-signed ACW admitted this exact new change.
    Admitted,
    /// The exact warrant/action pair was already accepted and this is its exact retry.
    ExactRetry {
        /// Original durable receipt returned by warrant enforcement.
        receipt: Vec<u8>,
    },
    /// Warrant enforcement rejected the change with a stable PCC/ACW refusal.
    Refused(PccRefusal),
    /// No ACW is present because a human/device signer explicitly authorized the change.
    HumanWithoutWarrant,
}

/// Typed durable-acceptance outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PccDurabilityOutcome {
    /// The operation and objects became durable for the first time.
    Durable,
    /// The exact operation was retried and the original durable facts were reread.
    ExactRetry,
    /// The writer lost the compare-and-publish generation/fence race.
    StaleWriter,
    /// The storage owner cannot determine whether every write completed.
    Indeterminate,
}

/// Typed durable-acceptance facts supplied by the storage owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccDurabilityFacts {
    /// Owner outcome after replaying the durable acceptance seam.
    pub outcome: PccDurabilityOutcome,
    /// Accepted operation identifier.
    pub operation_id: Vec<u8>,
    /// Accepted operation/log position.
    pub operation_position: u64,
    /// Objects written for the operation.
    pub object_ids: Vec<Vec<u8>>,
    /// Operation identifier independently reread from the append receipt.
    pub append_operation_id: Vec<u8>,
    /// Journal sequence in the append receipt.
    pub append_journal_sequence: u64,
    /// Reread append-receipt digest or bytes digest.
    pub append_reread: Vec<u8>,
    /// Stable append status token.
    pub append_status: Vec<u8>,
    /// Generation/fence writer identifier.
    pub generation_writer: Vec<u8>,
    /// Compare-and-publish generation.
    pub generation: u64,
    /// Compare-and-publish fence.
    pub fence: u64,
    /// Whether the generation/fence comparison was performed and won.
    pub compared: bool,
    /// Whether data synchronization completed.
    pub data_sync: bool,
    /// Whether parent/directory synchronization completed.
    pub directory_sync: bool,
    /// Staged-object reread digest.
    pub staged_reread: Vec<u8>,
    /// Published-object reread digest.
    pub published_reread: Vec<u8>,
}

/// Typed publication outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PccPublicationOutcome {
    /// The publication was written, synchronized and independently reread.
    Published,
    /// The no-replace target or observed head changed underneath the writer.
    Race,
    /// Publication may have completed, but final synchronization or reread failed.
    Indeterminate,
}

/// Typed publication-assurance facts supplied by the publication owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccPublicationFacts {
    /// Owner outcome after replaying publication.
    pub outcome: PccPublicationOutcome,
    /// Publication kind.
    pub kind: Vec<u8>,
    /// Target reference or local-head path.
    pub target_ref: Vec<u8>,
    /// Observed pre-publication Git head, empty when not applicable.
    pub before_git_head: Vec<u8>,
    /// Published Git commit, empty when not applicable.
    pub after_git_commit: Vec<u8>,
    /// Published Git tree, empty when not applicable.
    pub git_tree: Vec<u8>,
    /// Accepted Ordinality head/result.
    pub ordinal_head: Vec<u8>,
    /// Ordinality-to-Git mapping record identifier or bytes digest.
    pub mapping_record: Vec<u8>,
    /// Exact publication receipt evidence.
    pub publication_receipt: Vec<u8>,
    /// Whether the publication was independently reread.
    pub publication_reread: bool,
    /// Stable publication status token.
    pub publication_status: Vec<u8>,
    /// Whether policy requires witness evidence.
    pub witness_required: bool,
    /// Whether policy requires strict-witness evidence.
    pub strict_witness_required: bool,
    /// Portable witness evidence results.
    pub witness_results: Vec<Vec<u8>>,
    /// Exact canonical witness-intake reconciliation state/evidence bytes.
    pub witness_intake_reconciliation_evidence: Vec<u8>,
    /// Typed protected-write reconciliation result from the M4 owner.
    pub witness_intake_reconciliation: Option<ProtectedWriteEvaluation>,
}

/// The canonical record kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    /// Record 1: envelope header.
    Header,
    /// Record 2: repository and previous-state binding.
    Repository,
    /// Record 3: proposed change.
    Proposal,
    /// Record 4: policy evidence.
    Policy,
    /// Record 5: agent-change warrant evidence.
    Warrant,
    /// Record 6: signed action and authorization evidence.
    Authorization,
    /// Record 7: deterministic integration evidence.
    Integration,
    /// Record 8: durable-acceptance evidence.
    Durability,
    /// Record 9: publication evidence.
    Publication,
    /// Record 10: inner proof capsule evidence.
    Capsule,
    /// Record 11: producer result projection.
    Result,
}

impl RecordKind {
    /// Canonical records in wire order.
    pub const ORDER: [Self; PCC_RECORD_COUNT] = [
        Self::Header,
        Self::Repository,
        Self::Proposal,
        Self::Policy,
        Self::Warrant,
        Self::Authorization,
        Self::Integration,
        Self::Durability,
        Self::Publication,
        Self::Capsule,
        Self::Result,
    ];

    /// Stable record name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Header => "header",
            Self::Repository => "repository",
            Self::Proposal => "proposal",
            Self::Policy => "policy",
            Self::Warrant => "warrant",
            Self::Authorization => "authorization",
            Self::Integration => "integration",
            Self::Durability => "durability",
            Self::Publication => "publication",
            Self::Capsule => "capsule",
            Self::Result => "result",
        }
    }

    /// Canonical numeric record kind.
    pub const fn number(self) -> u64 {
        match self {
            Self::Header => 1,
            Self::Repository => 2,
            Self::Proposal => 3,
            Self::Policy => 4,
            Self::Warrant => 5,
            Self::Authorization => 6,
            Self::Integration => 7,
            Self::Durability => 8,
            Self::Publication => 9,
            Self::Capsule => 10,
            Self::Result => 11,
        }
    }

    pub(super) fn from_number(value: u64) -> Option<Self> {
        Self::ORDER.into_iter().find(|kind| kind.number() == value)
    }
}

/// Type of a canonical field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueKind {
    /// Unsigned fixed-width big-endian integer.
    Uint,
    /// Boolean encoded as integer zero or one.
    Bool,
    /// Opaque bytes.
    Bytes,
    /// Strictly ascending byte-wise unique list of byte strings.
    BytesList,
}

impl ValueKind {
    pub(super) fn wire(self) -> u64 {
        match self {
            Self::Uint => TYPE_UINT,
            Self::Bool => TYPE_BOOL,
            Self::Bytes => TYPE_BYTES,
            Self::BytesList => TYPE_BYTES_LIST,
        }
    }

    pub(super) fn from_wire(value: u64) -> Option<Self> {
        match value {
            TYPE_UINT => Some(Self::Uint),
            TYPE_BOOL => Some(Self::Bool),
            TYPE_BYTES => Some(Self::Bytes),
            TYPE_BYTES_LIST => Some(Self::BytesList),
            _ => None,
        }
    }
}

/// A canonical field value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PccValue {
    /// Unsigned integer.
    Uint(u64),
    /// Boolean.
    Bool(bool),
    /// Byte string.
    Bytes(Vec<u8>),
    /// Canonical byte-string list.
    BytesList(Vec<Vec<u8>>),
}

impl PccValue {
    /// Value kind.
    pub const fn kind(&self) -> ValueKind {
        match self {
            Self::Uint(_) => ValueKind::Uint,
            Self::Bool(_) => ValueKind::Bool,
            Self::Bytes(_) => ValueKind::Bytes,
            Self::BytesList(_) => ValueKind::BytesList,
        }
    }
}

/// One canonical field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PccField {
    /// Closed-schema numeric field identifier.
    pub id: u64,
    /// Field value.
    pub value: PccValue,
}

/// One canonical record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofRecord {
    /// Record kind.
    pub kind: RecordKind,
    /// Fields in strictly ascending numeric order.
    pub fields: Vec<PccField>,
}

impl ProofRecord {
    /// Finds one field by numeric identifier.
    pub fn field(&self, id: u64) -> Option<&PccField> {
        self.fields.iter().find(|field| field.id == id)
    }

    /// Returns a byte field, if present and correctly typed.
    pub fn bytes(&self, id: u64) -> Option<&[u8]> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::Bytes(bytes)) => Some(bytes),
            _ => None,
        }
    }

    /// Returns a list field, if present and correctly typed.
    pub fn bytes_list(&self, id: u64) -> Option<&[Vec<u8>]> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::BytesList(items)) => Some(items),
            _ => None,
        }
    }

    /// Returns an integer field, if present and correctly typed.
    pub fn uint(&self, id: u64) -> Option<u64> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::Uint(value)) => Some(*value),
            _ => None,
        }
    }

    /// Returns a boolean field, if present and correctly typed.
    pub fn bool(&self, id: u64) -> Option<bool> {
        match self.field(id).map(|field| &field.value) {
            Some(PccValue::Bool(value)) => Some(*value),
            _ => None,
        }
    }
}

/// The decoded canonical proof envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofEnvelope {
    /// Envelope major version.
    pub version: ProofVersion,
    /// Records in canonical order.
    pub records: Vec<ProofRecord>,
    /// Verified trailing transport digest.
    pub transport_digest: Digest384,
}

impl ProofEnvelope {
    /// Finds one canonical record.
    pub fn record(&self, kind: RecordKind) -> Option<&ProofRecord> {
        self.records.iter().find(|record| record.kind == kind)
    }
}
