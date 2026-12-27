//! Cold artifact-evidence export for kind-2 proof capsules (M4 task 4.31).
//!
//! This module composes independently validated proof-section outputs with the
//! artifact-specific checks required for requirement 12.1, then uses the
//! task-4.11 offline exporter. It performs no filesystem, network,
//! authentication or retry I/O itself. Authorization produces an unforgable
//! permit before the evidence source is probed. A complete export must be a
//! cold-complete proof from the externally pinned signed genesis; warm or
//! partial evidence is never relabelled as a cold artifact proof.
//!
//! The artifact checks bind the exact unchanged `artifactsig/v1` payload, its
//! role-1 detached `.pqsig`, and the same-signer scoped role-9 promotion for
//! the destination domain/repository/journal/artifact-log/policy/parent scope.
//! Artifact evidence never carries a land receipt. Evidence whose validated
//! provenance includes a private parent domain outside the authorized domain
//! is refused before any export byte is written.

use std::fmt;

use crate::artifact_ingest::{
    decode_statement, role9_signing_input, ArtifactDestination, ArtifactSignatureVerifier,
    IngestError,
};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_foundation::wire::{Reader, WireError};
use pqvcs_server_identity::authority_event::{self, AuthorityEvent, Body, EventType};
use pqvcs_server_identity::endorsement::Role;
use pqvcs_server_proofs_aux::proof_checkpoints::{ProofCheckpointBasis, ProofCheckpointReport};
use pqvcs_server_proofs_change::offline_bundle::{
    export_offline_bundle, validate_export_input, OfflineBundleBudget, OfflineBundleError,
    OfflineBundleExportSpool, OfflineBundleInput, OfflineBundleSectionInput,
};
use pqvcs_server_proofs_core::cold_trust::{decode_item as decode_trust_item, TrustItem};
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

/// Exact artifact subject selector authorized for export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactExportSelector {
    /// Owner repository of the artifact.
    pub repo: [u8; 16],
    /// Artifact statement ID (`ID(payload)`).
    pub subject: Id,
    /// Artifact object ID named by the unchanged statement.
    pub result: Id,
    /// ArtifactAccepted journal sequence.
    pub seq: u64,
    /// Artifact-log index.
    pub index: u64,
    /// Verification profile requested for the capsule.
    pub profile: Profile,
}

impl ArtifactExportSelector {
    fn validated(&self) -> Result<(), ArtifactExportError> {
        if id_width(&self.subject).is_none() {
            return Err(ArtifactExportError::malformed("subject", 0));
        }
        if id_width(&self.result).is_none() || self.subject.0 != self.result.0 {
            return Err(ArtifactExportError::malformed("result", 0));
        }
        Ok(())
    }
}

fn id_width(id: &Id) -> Option<usize> {
    match id.0.as_slice() {
        b"sha384" if id.1.len() == 48 => Some(48),
        b"sha512" if id.1.len() == 64 => Some(64),
        _ => None,
    }
}

fn typed_capsule_id(id: &Id) -> Result<TypedId, ArtifactExportError> {
    let alg = HashAlg::from_name(&id.0)
        .filter(|alg| id.1.len() == alg.width())
        .ok_or(ArtifactExportError::InvalidEvidence {
            field: "manifest.id",
        })?;
    Ok(TypedId {
        alg,
        digest: id.1.clone(),
    })
}

/// Server-selected authority scope for an artifact export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArtifactExportScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Authority journal log.
    pub journal: [u8; 16],
    /// Owner repository. Artifact export is never domain-wide.
    pub repo: [u8; 16],
    /// Exact artifact-log segment.
    pub target_log: [u8; 16],
    /// Policy epoch active for the authorized export route.
    pub policy_epoch: u64,
}

/// Authorization outcome for the authenticated principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArtifactExportEntitlement {
    /// Principal may audit all domain evidence needed for a complete proof.
    FullDomainAudit,
    /// Principal may receive only permitted evidence labelled incomplete.
    OrdinaryWriter,
}

/// Validated evidence provenance relevant to parent-domain privacy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactEvidenceProvenance {
    /// Every historical section belongs to the authorized destination domain.
    DestinationOnly,
    /// Assembly incorporated history from a private parent domain.
    IncludesPrivateParent {
        /// Private parent domain whose history was incorporated.
        domain: [u8; 16],
    },
}

/// Input to artifact-export authorization.
#[derive(Debug)]
pub struct ArtifactExportAuthorizationInput<'a> {
    /// Exact artifact subject selector.
    pub selector: &'a ArtifactExportSelector,
    /// Server-selected authority scope.
    pub scope: ArtifactExportScope,
    /// Independently installed external trust pin.
    pub pin: &'a PinFile,
    /// Authorization outcome for the authenticated principal. `None` is denied.
    pub entitlement: Option<ArtifactExportEntitlement>,
}

/// Why artifact evidence export was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtifactExportError {
    /// Selector, scope or authorization input is malformed.
    MalformedInput {
        /// Stable field or predicate name.
        field: &'static str,
        /// Exact byte position when meaningful.
        position: usize,
    },
    /// The principal has no export entitlement. This carries no existence information.
    Concealed,
    /// An ordinary writer cannot receive a complete domain-audit export.
    CompletionNotAuthorized,
    /// No evidence exists for an authorized request.
    ExportUnavailable,
    /// Server evidence does not match the exact permit or is internally inconsistent.
    InvalidEvidence {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// Evidence would disclose private parent-domain history outside the authorized domain.
    PrivateParentDomain,
    /// A receipt or land projection was supplied for an artifact export.
    ArtifactTreatedAsLand,
    /// The unchanged original or scoped promotion signature does not verify.
    InvalidSignature {
        /// Stable package field.
        field: &'static str,
    },
    /// Canonical manifest or section framing failed.
    EvidenceWire(WireError),
    /// A section-6 preimage failed strict decoding.
    Preimage(PreimageError),
    /// The artifact statement or canonical role-9 input failed strict decoding.
    Ingest(IngestError),
    /// The local streaming encoder or export spool failed.
    Bundle(OfflineBundleError),
}

impl ArtifactExportError {
    fn malformed(field: &'static str, position: usize) -> Self {
        Self::MalformedInput { field, position }
    }

    fn invalid(field: &'static str) -> Self {
        Self::InvalidEvidence { field }
    }

    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput { .. } => "ERR_ARTIFACT_EXPORT_MALFORMED_INPUT",
            Self::Concealed => "ERR_CONCEALMENT_ACL_CONCEALED",
            Self::CompletionNotAuthorized => "ERR_ARTIFACT_EXPORT_COMPLETION_NOT_AUTHORIZED",
            Self::ExportUnavailable => "ERR_ARTIFACT_EXPORT_UNAVAILABLE",
            Self::InvalidEvidence { .. } => "ERR_ARTIFACT_EXPORT_INVALID_EVIDENCE",
            Self::PrivateParentDomain => "ERR_ARTIFACT_EXPORT_PRIVATE_PARENT_DOMAIN",
            Self::ArtifactTreatedAsLand => "ERR_ARTIFACT_TREATED_AS_LAND",
            Self::InvalidSignature { .. } => "ERR_ARTIFACT_EXPORT_INVALID_SIGNATURE",
            Self::EvidenceWire(error) => error.kind.code(),
            Self::Preimage(error) => error.code(),
            Self::Ingest(error) => error.kind.code(),
            Self::Bundle(error) => error.code(),
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MalformedInput { .. } | Self::EvidenceWire(_) => ErrorClass::InvalidInput,
            Self::Concealed
            | Self::CompletionNotAuthorized
            | Self::PrivateParentDomain
            | Self::ArtifactTreatedAsLand => ErrorClass::Authorization,
            Self::ExportUnavailable => ErrorClass::Conflict,
            Self::InvalidEvidence { .. }
            | Self::InvalidSignature { .. }
            | Self::Preimage(_)
            | Self::Ingest(_) => ErrorClass::Internal,
            Self::Bundle(OfflineBundleError::ResourceLimit { .. }) => ErrorClass::ResourceExhausted,
            Self::Bundle(OfflineBundleError::Storage(_)) => ErrorClass::Storage,
            Self::Bundle(_) => ErrorClass::Internal,
        }
    }
}

impl fmt::Display for ArtifactExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for ArtifactExportError {}
impl From<OfflineBundleError> for ArtifactExportError {
    fn from(error: OfflineBundleError) -> Self {
        Self::Bundle(error)
    }
}
impl From<PreimageError> for ArtifactExportError {
    fn from(error: PreimageError) -> Self {
        Self::Preimage(error)
    }
}
impl From<IngestError> for ArtifactExportError {
    fn from(error: IngestError) -> Self {
        Self::Ingest(error)
    }
}

/// Proof that selector, scope, pin domain and entitlement were validated
/// before evidence existence was probed. No public constructor exists.
#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactExportPermit {
    selector: ArtifactExportSelector,
    scope: ArtifactExportScope,
    pin: PinFile,
    entitlement: ArtifactExportEntitlement,
}

impl ArtifactExportPermit {
    /// Exact artifact selector authorized by this permit.
    pub const fn selector(&self) -> &ArtifactExportSelector {
        &self.selector
    }
    /// Exact server-selected authority scope.
    pub const fn scope(&self) -> ArtifactExportScope {
        self.scope
    }
    /// External trust pin copied at authorization time.
    pub const fn pin(&self) -> &PinFile {
        &self.pin
    }
    /// Entitlement established before probing.
    pub const fn entitlement(&self) -> ArtifactExportEntitlement {
        self.entitlement
    }
}

/// Authorizes an artifact evidence export before existence is probed.
pub fn authorize_artifact_export(
    input: &ArtifactExportAuthorizationInput<'_>,
) -> Result<ArtifactExportPermit, ArtifactExportError> {
    input.selector.validated()?;
    if input.selector.repo != input.scope.repo {
        return Err(ArtifactExportError::malformed("selectorRepo", 0));
    }
    if input.pin.domain != input.scope.domain {
        return Err(ArtifactExportError::malformed("pin.domain", 0));
    }
    let entitlement = input.entitlement.ok_or(ArtifactExportError::Concealed)?;
    Ok(ArtifactExportPermit {
        selector: input.selector.clone(),
        scope: input.scope,
        pin: input.pin.clone(),
        entitlement,
    })
}

/// Server proof assembly or artifact-evidence store.
pub trait ArtifactEvidenceSource: fmt::Debug {
    /// Probes or assembles evidence for the exact permit scope.
    fn scoped_artifact_evidence<'a>(
        &'a mut self,
        permit: &ArtifactExportPermit,
    ) -> Result<ArtifactExportEvidence<'a>, ArtifactExportError>;
}

/// Evidence returned by an authorized artifact-export probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactExportEvidence<'a> {
    /// Capsule input in the same form accepted by the free offline encoder.
    pub bundle: OfflineBundleInput<'a>,
    /// Composed proof result for the same capsule.
    pub composition: &'a ProofComposition,
    /// Cold/warm checkpoint assessment for the same composed proof.
    pub checkpoint: &'a ProofCheckpointReport,
    /// Replayed sections 1/2 subject output.
    pub subject: &'a ReplayedSubject,
    /// Acceptance-time scoped authorization facts.
    pub promotion_facts: ArtifactPromotionFacts,
    /// Exact scoped promotion destination used in the role-9 signing input.
    /// Ingest-only account/lineage/nonce/PoP fields are not consulted here.
    pub destination: &'a ArtifactDestination,
    /// Validated provenance of the assembled history.
    pub provenance: ArtifactEvidenceProvenance,
}

/// Successful artifact evidence export receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactExportReceipt {
    /// Total published capsule length.
    pub byte_len: u64,
    /// SHA-384 transport digest of the complete encoded capsule.
    pub bundle_digest: [u8; 48],
    /// SHA-384 over the exact manifest bytes.
    pub manifest_hash: [u8; 48],
    /// Honest completion label that must accompany the exported object.
    pub completion: ProofCompletion,
    /// Entitlement under which export was authorized.
    pub entitlement: ArtifactExportEntitlement,
    /// Artifact statement ID in the exact artifact-log hash partition.
    pub statement: TypedId,
    /// Artifact object ID named by the unchanged statement.
    pub artifact: TypedId,
    /// First component Key_ID of the original and scoped-promotion signer.
    pub signer_key: [u8; 48],
}

fn section<'a>(
    bundle: &'a OfflineBundleInput<'a>,
    kind: u64,
) -> Result<&'a OfflineBundleSectionInput<'a>, ArtifactExportError> {
    bundle
        .sections
        .iter()
        .find(|section| section.kind == kind)
        .ok_or(ArtifactExportError::InvalidEvidence { field: "section" })
}

fn compare_ids(
    actual: &TypedId,
    expected: &Id,
    field: &'static str,
) -> Result<(), ArtifactExportError> {
    if actual.alg.name() == expected.0.as_slice() && actual.digest == expected.1 {
        Ok(())
    } else {
        Err(ArtifactExportError::invalid(field))
    }
}

fn decode_genesis_event(
    bundle: &OfflineBundleInput<'_>,
    profiles: &ProfileSet,
) -> Result<(Vec<u8>, AuthorityEvent), ArtifactExportError> {
    let mut bootstraps = Vec::new();
    for item in &section(bundle, 7)?.items {
        if let TrustItem::ColdBootstrap(container) =
            decode_trust_item(item, profiles).map_err(ArtifactExportError::EvidenceWire)?
        {
            bootstraps.push(container);
        }
    }
    if bootstraps.len() != 1 {
        return Err(ArtifactExportError::invalid("section7.bootstrap"));
    }
    let container = bootstraps
        .first()
        .ok_or(ArtifactExportError::invalid("section7.bootstrap"))?;
    let mut reader = Reader::new(container);
    let genesis = reader
        .b("genesis")
        .map_err(ArtifactExportError::EvidenceWire)?;
    let event =
        authority_event::decode(genesis, profiles).map_err(ArtifactExportError::EvidenceWire)?;
    Ok((genesis.to_vec(), event))
}

fn validate_cold_genesis(
    permit: &ArtifactExportPermit,
    bundle: &OfflineBundleInput<'_>,
    profiles: &ProfileSet,
    hasher: &dyn NativeHasher,
) -> Result<(), ArtifactExportError> {
    let (genesis_bytes, event) = decode_genesis_event(bundle, profiles)?;
    let pin = permit.pin();
    if event.event_type != EventType::AuthorityGenesis || event.seq != 0 {
        return Err(ArtifactExportError::invalid("genesis.type"));
    }
    if event.domain != pin.domain || event.domain != permit.scope.domain {
        return Err(ArtifactExportError::invalid("genesis.domain"));
    }
    let Body::Genesis(body) = &event.body else {
        return Err(ArtifactExportError::invalid("genesis.body"));
    };
    if body.journal_log != permit.scope.journal
        || body.root_key_id != pin.root_id
        || body.native_hash != pin.native_hash
    {
        return Err(ArtifactExportError::invalid("genesis.pin"));
    }
    let digest = hasher
        .hash(pin.genesis.alg, &genesis_bytes)
        .filter(|digest| digest.len() == pin.genesis.alg.width())
        .ok_or(ArtifactExportError::invalid("genesis.hashCapability"))?;
    if digest != pin.genesis.digest {
        return Err(ArtifactExportError::invalid("genesis.payloadId"));
    }
    Ok(())
}

fn validate_checkpoint(
    evidence: &ArtifactExportEvidence<'_>,
) -> Result<ProofCompletion, ArtifactExportError> {
    if evidence.checkpoint.basis == Some(ProofCheckpointBasis::WarmLocalSnapshot) {
        return Err(ArtifactExportError::invalid("checkpoint.basis"));
    }
    let cold_complete = evidence.composition.completion == ProofCompletion::Complete
        && evidence.composition.affirmative()
        && evidence.checkpoint.completion == ProofCompletion::Complete
        && evidence.checkpoint.basis == Some(ProofCheckpointBasis::ColdComplete)
        && evidence.checkpoint.missing_dependencies.is_empty();
    if evidence.composition.completion == ProofCompletion::Complete
        && evidence.composition.affirmative()
        && !cold_complete
    {
        return Err(ArtifactExportError::invalid("checkpoint.coldComplete"));
    }
    Ok(if cold_complete {
        ProofCompletion::Complete
    } else {
        ProofCompletion::Incomplete
    })
}

fn validate_scope(
    permit: &ArtifactExportPermit,
    evidence: &ArtifactExportEvidence<'_>,
    manifest: &Manifest,
) -> Result<(), ArtifactExportError> {
    let selector = permit.selector();
    if evidence.bundle.profile != selector.profile {
        return Err(ArtifactExportError::invalid("profile"));
    }
    if manifest.subject_kind != SubjectKind::Artifact {
        return Err(ArtifactExportError::invalid("subjectKind"));
    }
    if manifest.domain != permit.scope.domain
        || manifest.repo != selector.repo
        || manifest.subject != selector.subject
        || manifest.result != selector.result
        || manifest.seq != selector.seq
        || manifest.index != selector.index
    {
        return Err(ArtifactExportError::invalid("manifest.selector"));
    }
    let expected =
        ProofSubjectPin::from_manifest(manifest, permit.scope.journal, permit.scope.target_log)
            .map_err(|_| ArtifactExportError::invalid("manifest.id"))?;
    if evidence.composition.subject != expected {
        return Err(ArtifactExportError::invalid("composition.subject"));
    }
    let ctx = &evidence.destination.ctx;
    if ctx.domain != permit.scope.domain
        || ctx.journal != permit.scope.journal
        || ctx.repo != Some(permit.scope.repo)
        || ctx.target_log != permit.scope.target_log
        || ctx.policy_epoch != permit.scope.policy_epoch
    {
        return Err(ArtifactExportError::invalid("destination.ctx"));
    }
    Ok(())
}

fn validate_replayed_subject(
    evidence: &ArtifactExportEvidence<'_>,
    manifest: &Manifest,
) -> Result<(), ArtifactExportError> {
    let subject = evidence.subject;
    if subject.kind != SubjectKind::Artifact
        || subject.carrier != CarrierKind::Flog
        || subject.land_result.is_some()
        || subject.receipt_envelope.is_some()
    {
        return Err(ArtifactExportError::ArtifactTreatedAsLand);
    }
    let object = subject
        .artifact_object
        .as_ref()
        .ok_or(ArtifactExportError::ArtifactTreatedAsLand)?;
    compare_ids(object, &manifest.result, "artifactObject")?;
    let event = &subject.journal_event;
    if event.event_type != EventType::ArtifactAccepted
        || event.domain != manifest.domain
        || event.seq != manifest.seq
    {
        return Err(ArtifactExportError::invalid("journalHeader"));
    }
    let Body::Projection(pb) = &event.body else {
        return Err(ArtifactExportError::invalid("journalBody"));
    };
    if pb.journal_log != evidence.destination.ctx.journal
        || pb.repo != manifest.repo
        || pb.repo_index != manifest.index
        || pb.candidate != manifest.subject.1
    {
        return Err(ArtifactExportError::invalid("projection"));
    }
    let envelope = &subject.envelope;
    if envelope.domain != manifest.domain
        || envelope.repo != manifest.repo
        || envelope.journal != evidence.destination.ctx.journal
        || envelope.seq != manifest.seq
        || envelope.index != manifest.index
        || envelope.entry_id != manifest.subject.1
    {
        return Err(ArtifactExportError::invalid("envelope"));
    }
    Ok(())
}

fn artifact_preimage(
    bundle: &OfflineBundleInput<'_>,
    manifest: &Manifest,
) -> Result<PreimageItem, ArtifactExportError> {
    let subject = typed_capsule_id(&manifest.subject)?;
    let mut selected = Vec::new();
    for raw in &section(bundle, 6)?.items {
        let preimage = PreimageItem::decode(raw)?;
        if preimage.form == PreimageForm::ProjectedEntry
            && preimage.seq == manifest.seq
            && preimage.subject == subject
        {
            selected.push(preimage);
        }
    }
    if selected.len() != 1 {
        return Err(ArtifactExportError::invalid("section6.projectedEntry"));
    }
    selected
        .pop()
        .ok_or(ArtifactExportError::invalid("section6.projectedEntry"))
}

fn validate_artifact_packages(
    evidence: &ArtifactExportEvidence<'_>,
    manifest: &Manifest,
    profiles: &ProfileSet,
    verifier: &dyn ArtifactSignatureVerifier,
    hasher: &dyn NativeHasher,
) -> Result<(TypedId, TypedId, [u8; 48]), ArtifactExportError> {
    let preimage = artifact_preimage(&evidence.bundle, manifest)?;
    let statement = decode_statement(&preimage.payload, profiles)?;
    if statement.header.profile != evidence.destination.profile {
        return Err(ArtifactExportError::invalid("destination.profile"));
    }
    let subject_alg = HashAlg::from_name(&manifest.subject.0)
        .ok_or(ArtifactExportError::invalid("manifest.id"))?;
    if evidence.destination.native_hash != subject_alg {
        return Err(ArtifactExportError::invalid("destination.nativeHash"));
    }
    compare_ids(&statement.artifact, &manifest.result, "artifactObject")?;

    let payload_hash = hasher
        .hash(subject_alg, &preimage.payload)
        .filter(|digest| digest.len() == subject_alg.width())
        .ok_or(ArtifactExportError::invalid("statementId.hashCapability"))?;
    if payload_hash != manifest.subject.1
        || payload_hash != preimage.subject.digest
        || payload_hash != evidence.subject.envelope.entry_id
    {
        return Err(ArtifactExportError::invalid("subjectPayload"));
    }

    if preimage.packages.len() != 2 {
        return Err(ArtifactExportError::invalid("packages"));
    }
    let role1 = preimage
        .packages
        .first()
        .filter(|package| package.role == Role::OriginalSubject)
        .ok_or(ArtifactExportError::invalid("package.role1"))?;
    let role9 = preimage
        .packages
        .get(1)
        .filter(|package| package.role == Role::ScopedArtifactPromotion)
        .ok_or(ArtifactExportError::invalid("package.role9"))?;
    if role1.signer.to_array() != statement.signer_key
        || role1.sig_alg != statement.algorithm
        || role9.signer != role1.signer
        || role9.sig_alg != role1.sig_alg
    {
        return Err(ArtifactExportError::invalid("package.signer"));
    }
    let Body::Projection(pb) = &evidence.subject.journal_event.body else {
        return Err(ArtifactExportError::invalid("journalBody"));
    };
    if pb.actor != statement.signer_key {
        return Err(ArtifactExportError::invalid("projection.actor"));
    }

    if !verifier.verify_artifact_signature(
        &statement.algorithm,
        &statement.public_key,
        &preimage.payload,
        &role1.sig,
    ) {
        return Err(ArtifactExportError::InvalidSignature {
            field: "package.role1.sig",
        });
    }
    let role9_input = role9_signing_input(evidence.destination, &statement, &preimage.payload)?;
    if !verifier.verify_artifact_signature(
        &statement.algorithm,
        &statement.public_key,
        &role9_input,
        &role9.sig,
    ) {
        return Err(ArtifactExportError::InvalidSignature {
            field: "package.role9.sig",
        });
    }
    let facts = evidence.promotion_facts;
    if !facts.promotion_signature_valid
        || !facts.release_key_enrolled
        || !facts.exact_destination_scope
        || !facts.authorized_at_acceptance
    {
        return Err(ArtifactExportError::invalid("artifactPromotion"));
    }
    let signature_hash = hasher
        .hash(subject_alg, &role1.sig)
        .filter(|digest| digest.len() == subject_alg.width())
        .ok_or(ArtifactExportError::invalid("signatureHash.capability"))?;
    if signature_hash != evidence.subject.envelope.signature_hash {
        return Err(ArtifactExportError::invalid("signatureHash"));
    }
    Ok((
        TypedId {
            alg: subject_alg,
            digest: payload_hash,
        },
        statement.artifact.clone(),
        statement.signer_key,
    ))
}

fn validate_evidence(
    permit: &ArtifactExportPermit,
    evidence: &ArtifactExportEvidence<'_>,
    profiles: &ProfileSet,
    verifier: &dyn ArtifactSignatureVerifier,
    hasher: &dyn NativeHasher,
    budget: &OfflineBundleBudget,
) -> Result<(ProofCompletion, TypedId, TypedId, [u8; 48]), ArtifactExportError> {
    if let ArtifactEvidenceProvenance::IncludesPrivateParent { domain } = evidence.provenance
        && domain != permit.scope.domain
    {
        return Err(ArtifactExportError::PrivateParentDomain);
    }
    if section(&evidence.bundle, 1)
        .map(|section| !section.items.is_empty())
        .unwrap_or(false)
    {
        return Err(ArtifactExportError::ArtifactTreatedAsLand);
    }
    let (manifest, _total) = validate_export_input(&evidence.bundle, budget)?;
    validate_scope(permit, evidence, &manifest)?;
    validate_cold_genesis(permit, &evidence.bundle, profiles, hasher)?;
    validate_replayed_subject(evidence, &manifest)?;
    let completion = validate_checkpoint(evidence)?;
    if permit.entitlement() == ArtifactExportEntitlement::OrdinaryWriter
        && completion == ProofCompletion::Complete
    {
        return Err(ArtifactExportError::CompletionNotAuthorized);
    }
    let (statement, artifact, signer) =
        validate_artifact_packages(evidence, &manifest, profiles, verifier, hasher)?;
    Ok((completion, statement, artifact, signer))
}

/// Authorizes, validates and durably exports one cold artifact-evidence proof.
///
/// The evidence source is probed only after authorization. Semantic checks
/// complete before `export_offline_bundle` writes, flushes, rereads, publishes
/// and independently rereads the local capsule. There is no network fallback.
pub fn export_artifact_evidence<S, P>(
    authorization: &ArtifactExportAuthorizationInput<'_>,
    source: &mut S,
    spool: &mut P,
    profiles: &ProfileSet,
    verifier: &dyn ArtifactSignatureVerifier,
    hasher: &dyn NativeHasher,
    budget: &OfflineBundleBudget,
) -> Result<ArtifactExportReceipt, ArtifactExportError>
where
    S: ArtifactEvidenceSource + ?Sized,
    P: OfflineBundleExportSpool + ?Sized,
{
    let permit = authorize_artifact_export(authorization)?;
    let evidence = source.scoped_artifact_evidence(&permit)?;
    let (completion, statement, artifact, signer_key) =
        validate_evidence(&permit, &evidence, profiles, verifier, hasher, budget)?;
    let published = export_offline_bundle(spool, &evidence.bundle, budget)?;
    Ok(ArtifactExportReceipt {
        byte_len: published.byte_len,
        bundle_digest: published.bundle_digest,
        manifest_hash: published.manifest_hash,
        completion,
        entitlement: permit.entitlement(),
        statement,
        artifact,
        signer_key,
    })
}
