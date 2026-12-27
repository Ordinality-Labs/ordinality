//! Warm artifact-evidence audit verification (M4 task 4.32).
//!
//! This module is the artifact-specific audit-client composition point.  It
//! starts from an independently installed authority pin and a locally retained
//! warm artifact/journal checkpoint, binds the exact unchanged artifact
//! statement and scoped role-9 promotion in the capsule, and then composes the
//! independently validated proof-section outputs through task 2.25 checkpoint
//! assessment.  Only a complete warm extension exposes a successor checkpoint;
//! incomplete evidence never advances durable audit state.
//!
//! The module is sans-I/O.  It does not read a capsule from storage, resolve a
//! locator, or decide how the client persists its pin.  Those are adapter
//! responsibilities.  It deliberately rechecks the artifact preimage rather
//! than trusting an export receipt or summary: the artifact object digest in
//! the unchanged `artifactsig/v1` statement, the form-1 section-6 preimage, the
//! replayed artifact subject, and the selector/manifest must all be the same
//! value.  A swapped artifact digest, a non-contiguous or missing publication
//! suffix, and any rollback behind the pinned Flog/J position are hard
//! refusals.

use std::collections::BTreeSet;
use std::fmt;

use crate::artifact_export::{ArtifactExportScope, ArtifactExportSelector};
use crate::artifact_ingest::{
    decode_statement, role9_signing_input, ArtifactDestination, ArtifactSignatureVerifier,
    ArtifactStatement, IngestError,
};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::wire::WireError;
use pqvcs_server_identity::authority_event::{Body, EventType};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops_core::envelope_v2::{self, NativeHash};
use pqvcs_server_ops_core::locator::Locator;
use pqvcs_server_proofs_aux::proof_checkpoints::{
    assess_proof_checkpoint, ProofCheckpointBasis, ProofCheckpointDependency, ProofCheckpointError,
    ProofCheckpointInput, ProofCheckpointPin, ProofCheckpointReport,
};
use pqvcs_server_proofs_change::offline_bundle::{
    validate_export_input, OfflineBundleBudget, OfflineBundleError, OfflineBundleInput,
};
use pqvcs_server_proofs_core::manifest_subject_replay::{ArtifactPromotionFacts, ReplayedSubject};
use pqvcs_server_proofs_core::projected_carrier::CarrierKind;
use pqvcs_server_proofs_core::proof_composition::{
    ProofCompletion, ProofComposition, ProofSubjectPin,
};
use pqvcs_server_proofs_core::proof_preimage::{
    NativeHasher, PreimageError, PreimageForm, PreimageItem,
};
use pqvcs_server_proofs_custody::external_pin::PinFile;
use pqvcs_wire::capsule::{Id, Manifest, SubjectKind};

/// A dependency still missing before warm artifact evidence can become green.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum WarmArtifactDependency {
    /// A dependency reported by generic checkpoint assessment.
    Checkpoint(ProofCheckpointDependency),
    /// The proof did not authenticate the supplied warm local snapshot.
    WarmBasis,
    /// Checkpoint assessment did not mint a successor checkpoint.
    SuccessorCheckpoint,
    /// The evidence does not cover a strictly new artifact/journal position.
    NewArtifactPosition,
    /// The warm publication suffix is absent or does not extend the pinned note.
    PublicationSuffix,
}

/// Why warm artifact evidence was refused outright.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarmArtifactError {
    /// Caller input or fixed-width evidence was malformed.
    MalformedInput {
        /// Stable field or predicate name.
        field: &'static str,
        /// Byte or logical position when known.
        position: usize,
    },
    /// Two otherwise validated evidence outputs do not bind to each other.
    InvalidEvidence {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// A detached artifact or promotion signature does not verify.
    InvalidSignature {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// Required contiguous publication-suffix evidence is absent.
    MissingSuffix {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// Evidence attempts to move the pinned artifact, journal or publication
    /// position backwards or reuse an already pinned position as new.
    Rollback {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// Generic checkpoint assessment found contradictory evidence.
    Checkpoint(ProofCheckpointError),
    /// The artifact statement is invalid.
    Ingest(IngestError),
    /// A section-6 preimage item is malformed or non-canonical.
    Preimage(PreimageError),
    /// Offline capsule framing or budgets are invalid.
    Bundle(OfflineBundleError),
    /// A nested fixed-width wire record is malformed.
    Wire(WireError),
}

impl WarmArtifactError {
    fn malformed(field: &'static str, position: usize) -> Self {
        Self::MalformedInput { field, position }
    }

    fn invalid(field: &'static str) -> Self {
        Self::InvalidEvidence { field }
    }

    fn invalid_signature(field: &'static str) -> Self {
        Self::InvalidSignature { field }
    }

    fn missing_suffix(field: &'static str) -> Self {
        Self::MissingSuffix { field }
    }

    fn rollback(field: &'static str) -> Self {
        Self::Rollback { field }
    }

    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput { .. } => "ERR_WARM_ARTIFACT_MALFORMED_INPUT",
            Self::InvalidEvidence { .. } => "ERR_WARM_ARTIFACT_INVALID_EVIDENCE",
            Self::InvalidSignature { .. } => "ERR_WARM_ARTIFACT_INVALID_SIGNATURE",
            Self::MissingSuffix { .. } => "ERR_WARM_ARTIFACT_MISSING_SUFFIX",
            Self::Rollback { .. } => "ERR_WARM_ARTIFACT_ROLLBACK",
            Self::Checkpoint(error) => match error.kind {
                pqvcs_server_proofs_aux::proof_checkpoints::ProofCheckpointErrorKind::ScopeMismatch => {
                    "ERR_CHECKPOINT_SCOPE_MISMATCH"
                }
                pqvcs_server_proofs_aux::proof_checkpoints::ProofCheckpointErrorKind::InvalidValue => {
                    "ERR_CHECKPOINT_INVALID_VALUE"
                }
                pqvcs_server_proofs_aux::proof_checkpoints::ProofCheckpointErrorKind::MonotonicityViolation => {
                    "ERR_CHECKPOINT_MONOTONICITY_VIOLATION"
                }
            },
            Self::Ingest(error) => error.kind.code(),
            Self::Preimage(error) => error.code(),
            Self::Bundle(error) => error.code(),
            Self::Wire(error) => error.kind.code(),
        }
    }

    /// Canonical broad class for adapters.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MalformedInput { .. }
            | Self::InvalidEvidence { .. }
            | Self::MissingSuffix { .. }
            | Self::Preimage(_)
            | Self::Bundle(_)
            | Self::Wire(_) => ErrorClass::InvalidInput,
            Self::InvalidSignature { .. } => ErrorClass::Authorization,
            Self::Rollback { .. } | Self::Checkpoint(_) => ErrorClass::Conflict,
            Self::Ingest(error) => match error.kind {
                crate::artifact_ingest::IngestErrorKind::InvalidSignature => {
                    ErrorClass::Authorization
                }
                crate::artifact_ingest::IngestErrorKind::ScopeMismatch => ErrorClass::Conflict,
                _ => ErrorClass::InvalidInput,
            },
        }
    }
}

impl fmt::Display for WarmArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedInput { field, position } => {
                write!(f, "{} in {field} at byte {position}", self.code())
            }
            Self::InvalidEvidence { field }
            | Self::InvalidSignature { field }
            | Self::MissingSuffix { field }
            | Self::Rollback { field } => write!(f, "{} in {field}", self.code()),
            Self::Checkpoint(error) => error.fmt(f),
            Self::Ingest(error) => error.fmt(f),
            Self::Preimage(error) => error.fmt(f),
            Self::Bundle(error) => error.fmt(f),
            Self::Wire(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for WarmArtifactError {}

impl From<IngestError> for WarmArtifactError {
    fn from(error: IngestError) -> Self {
        Self::Ingest(error)
    }
}

impl From<PreimageError> for WarmArtifactError {
    fn from(error: PreimageError) -> Self {
        Self::Preimage(error)
    }
}

impl From<OfflineBundleError> for WarmArtifactError {
    fn from(error: OfflineBundleError) -> Self {
        Self::Bundle(error)
    }
}

impl From<WireError> for WarmArtifactError {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Independently validated evidence for one artifact capsule.
#[derive(Debug)]
pub struct WarmArtifactEvidence<'a> {
    /// Exact kind-2 capsule sections and manifest bytes.  The bundle is not
    /// exported or written here; it is evidence input only.
    pub bundle: OfflineBundleInput<'a>,
    /// Composition output for the same validated capsule.
    pub composition: &'a ProofComposition,
    /// Verified sections 3/4.
    pub native: &'a pqvcs_server_proofs_core::native_role_paths::VerifiedNativeRolePaths,
    /// Verified sections 5/6.
    pub history: &'a pqvcs_server_proofs_core::suffix_preimages::VerifiedHistory,
    /// Verified section 8.
    pub note_time: &'a pqvcs_server_proofs_core::note_time::VerifiedNoteTime,
    /// Verified sections 9/10.
    pub publication: &'a pqvcs_server_proofs_core::publication_roles::VerifiedPublicationRoles,
    /// Complete prior publication output supplied to warm section verification.
    pub prior_publication:
        Option<&'a pqvcs_server_proofs_core::publication_roles::VerifiedPublicationRoles>,
    /// Verified section 7 cold-trust chain.
    pub cold_trust: &'a pqvcs_server_proofs_core::cold_trust::VerifiedColdTrust,
    /// Replayed artifact projected subject.
    pub subject: &'a ReplayedSubject,
    /// Acceptance-time authorization facts established independently at the
    /// destination.  All four facts must be true.
    pub promotion_facts: ArtifactPromotionFacts,
    /// Exact destination scope used for the role-9 signing input.
    pub destination: &'a ArtifactDestination,
}

/// Input to warm artifact evidence verification.
#[derive(Debug)]
pub struct WarmArtifactAuditInput<'a> {
    /// Exact artifact position selected by the audit client.
    pub selector: &'a ArtifactExportSelector,
    /// Caller-selected exact repository locator.  This is never copied from a
    /// server cache; it must match the retained warm checkpoint locator.
    pub locator: &'a Locator,
    /// Externally installed authority pin.
    pub pin: &'a PinFile,
    /// Locally retained artifact/Flog + journal checkpoint being extended.
    pub warm_pin: &'a ProofCheckpointPin,
    /// Exact server/audit scope expected for the artifact evidence.
    pub scope: ArtifactExportScope,
    /// Evidence and independently validated section outputs.
    pub evidence: WarmArtifactEvidence<'a>,
    /// Checkpoint assessment budget.
    pub checkpoint_budget: pqvcs_server_proofs_aux::proof_checkpoints::ProofCheckpointBudget,
    /// Offline-capsule input budget used while framing evidence.
    pub capsule_budget: OfflineBundleBudget,
}

/// Successful or incomplete warm artifact audit assessment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmArtifactAuditReport {
    /// Complete/incomplete state.  Incomplete evidence never exposes a
    /// successor checkpoint.
    pub completion: ProofCompletion,
    /// Exact missing dependencies when incomplete.
    pub missing_dependencies: BTreeSet<WarmArtifactDependency>,
    /// Artifact statement identifier bound to the capsule and selector.
    pub statement: Option<TypedId>,
    /// Artifact object digest from the unchanged statement.  This is the value
    /// protected against substitution.
    pub artifact: Option<TypedId>,
    /// First component Key_ID of the artifact signer and scoped promoter.
    pub signer_key: Option<[u8; 48]>,
    /// New locally authenticated checkpoint.  Present only when complete.
    pub successor: Option<ProofCheckpointPin>,
    /// Generic checkpoint report retained for diagnostics.  Its successor is
    /// never authoritative unless `successor` here is present.
    pub checkpoint: Option<ProofCheckpointReport>,
}

fn validate_selector(selector: &ArtifactExportSelector) -> Result<(), WarmArtifactError> {
    if typed_capsule_id(&selector.subject).is_none() {
        return Err(WarmArtifactError::malformed("subject", 0));
    }
    if typed_capsule_id(&selector.result).is_none() || selector.subject.0 != selector.result.0 {
        return Err(WarmArtifactError::malformed("result", 0));
    }
    Ok(())
}

fn typed_capsule_id(id: &Id) -> Option<TypedId> {
    let alg = HashAlg::from_name(&id.0)?;
    if id.1.len() != alg.width() {
        return None;
    }
    Some(TypedId {
        alg,
        digest: id.1.clone(),
    })
}

fn typed_id(id: &Id, field: &'static str) -> Result<TypedId, WarmArtifactError> {
    typed_capsule_id(id).ok_or(WarmArtifactError::InvalidEvidence { field })
}

fn compare_capsule_id(
    actual: &Id,
    expected: &Id,
    field: &'static str,
) -> Result<(), WarmArtifactError> {
    if actual == expected {
        Ok(())
    } else {
        Err(WarmArtifactError::invalid(field))
    }
}

fn compare_typed_id(
    actual: &TypedId,
    expected: &TypedId,
    field: &'static str,
) -> Result<(), WarmArtifactError> {
    if actual == expected {
        Ok(())
    } else {
        Err(WarmArtifactError::invalid(field))
    }
}

fn validate_static_scope(input: &WarmArtifactAuditInput<'_>) -> Result<(), WarmArtifactError> {
    validate_selector(input.selector)?;
    if input.selector.repo != input.scope.repo
        || input.scope.repo != input.evidence.composition.subject.repo
    {
        return Err(WarmArtifactError::invalid("repo"));
    }
    if input.pin.domain != input.scope.domain {
        return Err(WarmArtifactError::invalid("pin.domain"));
    }
    if input.locator.home.as_bytes() != &input.scope.domain
        || input.locator.repository.0 != input.scope.repo
    {
        return Err(WarmArtifactError::invalid("locator"));
    }
    if input.warm_pin.locator != *input.locator {
        return Err(WarmArtifactError::invalid("warmPin.locator"));
    }
    if input.warm_pin.target_kind != pqvcs_server_identity::checkpoint_v2::CheckpointKind::Artifact
    {
        return Err(WarmArtifactError::invalid("warmPin.targetKind"));
    }
    if input.warm_pin.target_log != input.scope.target_log {
        return Err(WarmArtifactError::invalid("warmPin.targetLog"));
    }
    if input.warm_pin.journal_log != input.scope.journal {
        return Err(WarmArtifactError::invalid("warmPin.journalLog"));
    }
    if input.warm_pin.target_log == input.warm_pin.journal_log {
        return Err(WarmArtifactError::invalid("warmPin.logs"));
    }
    if input.warm_pin.genesis != input.pin.genesis
        || input.warm_pin.root_key_id != input.pin.root_id
    {
        return Err(WarmArtifactError::invalid("warmPin.pin"));
    }
    Ok(())
}

fn validate_manifest_scope(
    input: &WarmArtifactAuditInput<'_>,
    manifest: &Manifest,
) -> Result<(), WarmArtifactError> {
    if manifest.subject_kind != SubjectKind::Artifact {
        return Err(WarmArtifactError::invalid("manifest.kind"));
    }
    if manifest.domain != input.scope.domain || manifest.repo != input.scope.repo {
        return Err(WarmArtifactError::invalid("manifest.scope"));
    }
    compare_capsule_id(
        &manifest.subject,
        &input.selector.subject,
        "selector.subject",
    )?;
    compare_capsule_id(&manifest.result, &input.selector.result, "selector.result")?;
    if manifest.seq != input.selector.seq || manifest.index != input.selector.index {
        return Err(WarmArtifactError::invalid("selector.position"));
    }
    if input.evidence.bundle.profile != input.selector.profile {
        return Err(WarmArtifactError::invalid("profile"));
    }
    let section1 = input
        .evidence
        .bundle
        .sections
        .iter()
        .find(|section| section.kind == 1)
        .ok_or(WarmArtifactError::malformed("section1", 0))?;
    if !section1.items.is_empty() {
        return Err(WarmArtifactError::invalid("artifact.landReceipt"));
    }
    let expected_subject =
        ProofSubjectPin::from_manifest(manifest, input.scope.journal, input.scope.target_log)
            .map_err(|_| WarmArtifactError::invalid("manifest.id"))?;
    if input.evidence.composition.subject != expected_subject {
        return Err(WarmArtifactError::invalid("composition.subject"));
    }
    Ok(())
}

fn validate_destination_scope(input: &WarmArtifactAuditInput<'_>) -> Result<(), WarmArtifactError> {
    let ctx = &input.evidence.destination.ctx;
    if ctx.domain != input.scope.domain
        || ctx.journal != input.scope.journal
        || ctx.repo != Some(input.scope.repo)
        || ctx.target_log != input.scope.target_log
        || ctx.policy_epoch != input.scope.policy_epoch
    {
        return Err(WarmArtifactError::invalid("destination.scope"));
    }
    Ok(())
}

fn validate_replayed_subject(
    input: &WarmArtifactAuditInput<'_>,
    manifest: &Manifest,
) -> Result<(), WarmArtifactError> {
    let replayed = input.evidence.subject;
    if replayed.kind != SubjectKind::Artifact
        || replayed.carrier != CarrierKind::Flog
        || replayed.land_result.is_some()
        || replayed.receipt_envelope.is_some()
    {
        return Err(WarmArtifactError::invalid("artifact.subjectKind"));
    }
    let result = typed_id(&manifest.result, "manifest.result")?;
    let artifact = replayed
        .artifact_object
        .as_ref()
        .ok_or(WarmArtifactError::invalid("artifactObject"))?;
    compare_typed_id(artifact, &result, "artifactObject")?;
    if replayed.journal_event.event_type != EventType::ArtifactAccepted {
        return Err(WarmArtifactError::invalid("journalHeader.type"));
    }
    if replayed.journal_event.domain != manifest.domain
        || replayed.journal_event.seq != manifest.seq
    {
        return Err(WarmArtifactError::invalid("journalHeader"));
    }
    let Body::Projection(pb) = &replayed.journal_event.body else {
        return Err(WarmArtifactError::invalid("journalHeader.body"));
    };
    let subject = typed_id(&manifest.subject, "manifest.subject")?;
    if pb.repo != manifest.repo
        || pb.journal_log != input.scope.journal
        || pb.repo_index != manifest.index
        || pb.candidate != subject.digest
    {
        return Err(WarmArtifactError::invalid("projection"));
    }
    let envelope = &replayed.envelope;
    if envelope.domain != manifest.domain
        || envelope.repo != manifest.repo
        || envelope.journal != input.scope.journal
        || envelope.seq != manifest.seq
        || envelope.index != manifest.index
        || envelope.entry_id != subject.digest
    {
        return Err(WarmArtifactError::invalid("envelope"));
    }
    if envelope.identity_size != pb.identity_size || envelope.identity_root != pb.identity_root {
        return Err(WarmArtifactError::invalid("identity"));
    }
    Ok(())
}

fn selected_artifact_preimage(
    input: &WarmArtifactAuditInput<'_>,
    manifest: &Manifest,
) -> Result<PreimageItem, WarmArtifactError> {
    let subject = typed_id(&manifest.subject, "manifest.subject")?;
    let section6 = input
        .evidence
        .bundle
        .sections
        .iter()
        .find(|section| section.kind == 6)
        .ok_or(WarmArtifactError::malformed("section6", 0))?;
    let mut selected = None;
    for raw in &section6.items {
        let preimage = PreimageItem::decode(raw)?;
        if preimage.form == PreimageForm::ProjectedEntry
            && preimage.seq == manifest.seq
            && preimage.subject == subject
        {
            if selected.is_some() {
                return Err(WarmArtifactError::invalid("section6.projectedEntry"));
            }
            selected = Some(preimage);
        }
    }
    selected.ok_or(WarmArtifactError::invalid("section6.projectedEntry"))
}

fn hash_bytes(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
) -> Result<Vec<u8>, WarmArtifactError> {
    hasher
        .hash(alg, bytes)
        .filter(|digest| digest.len() == alg.width())
        .ok_or(WarmArtifactError::malformed(field, 0))
}

fn package_roles(preimage: &PreimageItem) -> Result<(&Package, &Package), WarmArtifactError> {
    if preimage.packages.len() != 2 {
        return Err(WarmArtifactError::invalid("packages"));
    }
    let primary = preimage
        .packages
        .iter()
        .find(|package| package.role == Role::OriginalSubject)
        .ok_or(WarmArtifactError::invalid("role1"))?;
    let promotion = preimage
        .packages
        .iter()
        .find(|package| package.role == Role::ScopedArtifactPromotion)
        .ok_or(WarmArtifactError::invalid("role9"))?;
    Ok((primary, promotion))
}

#[allow(clippy::too_many_arguments)]
fn validate_artifact_preimage(
    input: &WarmArtifactAuditInput<'_>,
    manifest: &Manifest,
    profiles: &ProfileSet,
    verifier: &dyn ArtifactSignatureVerifier,
    hasher: &dyn NativeHasher,
) -> Result<(TypedId, TypedId, [u8; 48]), WarmArtifactError> {
    let preimage = selected_artifact_preimage(input, manifest)?;
    let subject = typed_id(&manifest.subject, "manifest.subject")?;
    let result = typed_id(&manifest.result, "manifest.result")?;
    let payload_digest = hash_bytes(hasher, subject.alg, &preimage.payload, "subjectPayload")?;
    if payload_digest != subject.digest {
        return Err(WarmArtifactError::invalid("subjectPayload"));
    }

    let statement = decode_statement(&preimage.payload, profiles)?;
    if input.evidence.destination.native_hash != subject.alg {
        return Err(WarmArtifactError::invalid("destination.nativeHash"));
    }
    validate_statement_binding(&statement, input, manifest, &result)?;
    validate_preimage_envelope(&preimage, input.evidence.subject, subject.alg, hasher)?;

    let (primary, promotion) = package_roles(&preimage)?;
    if primary.signer.to_array() != statement.signer_key
        || primary.sig_alg != statement.algorithm
        || promotion.signer != primary.signer
        || promotion.sig_alg != primary.sig_alg
    {
        return Err(WarmArtifactError::invalid("artifact.signer"));
    }
    let Body::Projection(pb) = &input.evidence.subject.journal_event.body else {
        return Err(WarmArtifactError::invalid("journalHeader.body"));
    };
    if promotion.signer.to_array() != pb.actor {
        return Err(WarmArtifactError::invalid("role9.signer"));
    }

    if !verifier.verify_artifact_signature(
        &primary.sig_alg,
        &statement.public_key,
        &preimage.payload,
        &primary.sig,
    ) {
        return Err(WarmArtifactError::invalid_signature("artifact.signature"));
    }
    let role9_input =
        role9_signing_input(input.evidence.destination, &statement, &preimage.payload)?;
    if !verifier.verify_artifact_signature(
        &promotion.sig_alg,
        &statement.public_key,
        &role9_input,
        &promotion.sig,
    ) {
        return Err(WarmArtifactError::invalid_signature("role9.signature"));
    }
    let facts = input.evidence.promotion_facts;
    if !facts.promotion_signature_valid
        || !facts.release_key_enrolled
        || !facts.exact_destination_scope
        || !facts.authorized_at_acceptance
    {
        return Err(WarmArtifactError::invalid("role9.scope"));
    }
    let signature_digest = hash_bytes(hasher, subject.alg, &primary.sig, "signature")?;
    if signature_digest != input.evidence.subject.envelope.signature_hash {
        return Err(WarmArtifactError::invalid("signatureHash"));
    }
    Ok((subject, result, statement.signer_key))
}

fn validate_statement_binding(
    statement: &ArtifactStatement,
    input: &WarmArtifactAuditInput<'_>,
    manifest: &Manifest,
    result: &TypedId,
) -> Result<(), WarmArtifactError> {
    if statement.header.profile != input.evidence.destination.profile {
        return Err(WarmArtifactError::invalid("signedHeader.profile"));
    }
    compare_typed_id(&statement.artifact, result, "artifactObject")?;
    if manifest
        .objects
        .iter()
        .any(|object| object == &manifest.result)
    {
        return Err(WarmArtifactError::invalid("artifactObject.registered"));
    }
    Ok(())
}

fn validate_preimage_envelope(
    preimage: &PreimageItem,
    replayed: &ReplayedSubject,
    alg: HashAlg,
    hasher: &dyn NativeHasher,
) -> Result<(), WarmArtifactError> {
    let native = match alg {
        HashAlg::Sha384 => NativeHash::Sha384,
        HashAlg::Sha512 => NativeHash::Sha512,
    };
    let envelope = envelope_v2::decode(&preimage.envelope, native)?;
    if envelope != replayed.envelope {
        return Err(WarmArtifactError::invalid("preimage.envelope"));
    }
    let envelope_digest = hash_bytes(hasher, alg, &preimage.envelope, "envelope")?;
    let Body::Projection(pb) = &replayed.journal_event.body else {
        return Err(WarmArtifactError::invalid("journalHeader.body"));
    };
    if envelope_digest != pb.envelope_digest {
        return Err(WarmArtifactError::invalid("envelopeDigest"));
    }
    Ok(())
}

fn validate_extension_positions(
    input: &WarmArtifactAuditInput<'_>,
) -> Result<(), WarmArtifactError> {
    let selector = input.selector;
    let warm = input.warm_pin;
    if selector.index < warm.target.size {
        return Err(WarmArtifactError::rollback("artifact.index"));
    }
    if selector.seq < warm.journal.size {
        return Err(WarmArtifactError::rollback("journal.seq"));
    }
    if input.evidence.native.target_cover.checkpoint.size <= selector.index {
        return Err(WarmArtifactError::invalid("targetCover.index"));
    }
    if input.evidence.native.journal_cover.checkpoint.size <= selector.seq {
        return Err(WarmArtifactError::invalid("journalCover.seq"));
    }
    if input.evidence.native.target_cover.checkpoint.size < warm.target.size
        || input.evidence.native.journal_cover.checkpoint.size < warm.journal.size
    {
        return Err(WarmArtifactError::rollback("native.cover"));
    }
    Ok(())
}

fn validate_publication_suffix(
    input: &WarmArtifactAuditInput<'_>,
) -> Result<(), WarmArtifactError> {
    let publication = input.evidence.publication;
    let first = publication.first_position;
    let pinned = input.warm_pin.publication_size;
    if first < pinned {
        return Err(WarmArtifactError::rollback("publication.firstPosition"));
    }
    if first > pinned {
        return Err(WarmArtifactError::missing_suffix(
            "publication.firstPosition",
        ));
    }
    if publication.covering_size <= pinned {
        return Err(WarmArtifactError::missing_suffix(
            "publication.coveringSize",
        ));
    }
    let expected_len =
        publication
            .covering_size
            .checked_sub(first)
            .ok_or(WarmArtifactError::missing_suffix(
                "publication.coveringSize",
            ))?;
    if usize::try_from(expected_len).ok() != Some(publication.leaves.len()) {
        return Err(WarmArtifactError::missing_suffix("publication.leaves"));
    }
    for (offset, leaf) in publication.leaves.iter().enumerate() {
        let expected_position = first
            .checked_add(
                u64::try_from(offset)
                    .map_err(|_| WarmArtifactError::missing_suffix("publication.leaves"))?,
            )
            .ok_or(WarmArtifactError::missing_suffix("publication.leaves"))?;
        if leaf.position != expected_position {
            return Err(WarmArtifactError::missing_suffix("publication.leaves"));
        }
    }
    Ok(())
}

fn checkpoint_report(
    input: &WarmArtifactAuditInput<'_>,
) -> Result<ProofCheckpointReport, WarmArtifactError> {
    assess_proof_checkpoint(&ProofCheckpointInput {
        locator: input.locator,
        pin: input.pin,
        composition: input.evidence.composition,
        native: input.evidence.native,
        history: input.evidence.history,
        note_time: input.evidence.note_time,
        publication: input.evidence.publication,
        cold_trust: input.evidence.cold_trust,
        prior_publication: input.evidence.prior_publication,
        warm_pin: Some(input.warm_pin),
        budget: input.checkpoint_budget,
    })
    .map_err(WarmArtifactError::Checkpoint)
}

fn incomplete_report(
    missing: BTreeSet<WarmArtifactDependency>,
    checkpoint: ProofCheckpointReport,
) -> WarmArtifactAuditReport {
    WarmArtifactAuditReport {
        completion: ProofCompletion::Incomplete,
        missing_dependencies: missing,
        statement: None,
        artifact: None,
        signer_key: None,
        successor: None,
        checkpoint: Some(ProofCheckpointReport {
            successor: None,
            ..checkpoint
        }),
    }
}

/// Verifies warm artifact evidence and returns the successor pin only when the
/// complete proof independently extends the retained Flog/J checkpoint.
///
/// Error order is deterministic: static caller scope, capsule/manifest and
/// artifact cryptographic binding, extension/publication-suffix shape, then
/// checkpoint contradictions.  Missing evidence surfaced by checkpoint
/// assessment is an incomplete report, not a hard refusal.
pub fn verify_warm_artifact_evidence(
    input: &WarmArtifactAuditInput<'_>,
    profiles: &ProfileSet,
    verifier: &dyn ArtifactSignatureVerifier,
    hasher: &dyn NativeHasher,
) -> Result<WarmArtifactAuditReport, WarmArtifactError> {
    validate_static_scope(input)?;
    let (manifest, _) = validate_export_input(&input.evidence.bundle, &input.capsule_budget)?;
    validate_manifest_scope(input, &manifest)?;
    validate_destination_scope(input)?;
    validate_replayed_subject(input, &manifest)?;
    let (statement, artifact, signer_key) =
        validate_artifact_preimage(input, &manifest, profiles, verifier, hasher)?;

    validate_extension_positions(input)?;
    validate_publication_suffix(input)?;
    let checkpoint = checkpoint_report(input)?;

    let mut missing: BTreeSet<WarmArtifactDependency> = checkpoint
        .missing_dependencies
        .iter()
        .cloned()
        .map(WarmArtifactDependency::Checkpoint)
        .collect();
    if checkpoint.completion != ProofCompletion::Complete {
        return Ok(incomplete_report(missing, checkpoint));
    }
    if checkpoint.basis != Some(ProofCheckpointBasis::WarmLocalSnapshot) {
        missing.insert(WarmArtifactDependency::WarmBasis);
    }
    if checkpoint.successor.is_none() {
        missing.insert(WarmArtifactDependency::SuccessorCheckpoint);
    }
    if input.evidence.native.target_cover.checkpoint.size == input.warm_pin.target.size
        || input.evidence.native.journal_cover.checkpoint.size == input.warm_pin.journal.size
    {
        missing.insert(WarmArtifactDependency::NewArtifactPosition);
    }
    if input.evidence.publication.covering_size == input.warm_pin.publication_size {
        missing.insert(WarmArtifactDependency::PublicationSuffix);
    }
    if !missing.is_empty() {
        return Ok(incomplete_report(missing, checkpoint));
    }

    Ok(WarmArtifactAuditReport {
        completion: ProofCompletion::Complete,
        missing_dependencies: BTreeSet::new(),
        statement: Some(statement),
        artifact: Some(artifact),
        signer_key: Some(signer_key),
        successor: checkpoint.successor.clone(),
        checkpoint: Some(checkpoint),
    })
}
