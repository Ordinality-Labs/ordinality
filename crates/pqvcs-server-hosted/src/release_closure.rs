//! Release closure admission (M4 task 5.7).
//!
//! This module is the sans-I/O closure layer for Requirement 12.3. Task 5.6
//! establishes who may promote a release and keeps channel sequence monotonic;
//! this layer establishes *what* that release closes over. It binds the exact
//! native source repository/revision, every evidence digest, every released
//! artifact object ID, and the optional native tag entry to caller-authenticated
//! pre-state facts. The core still performs no storage, clock, network or native
//! VCS I/O: the host must resolve those facts at the same pre-state used for
//! release-monotonicity admission.
//!
//! A legacy backfill is explicit in the resolved evidence shape. A historical
//! native source, historical tag entry, or portable artifact that remained
//! evidence-only makes the resulting acceptance [`ReleaseProvenance::LegacyBackfill`].
//! That label never promotes the historical artifact retroactively. The acceptance
//! time exposed here is always the current acceptance upper bound supplied in the
//! release pre-state, never a signing time copied out of legacy evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::artifact_ingest::ArtifactEvidenceOnly;
use crate::release_monotonicity::{
    ReleaseAcceptance, ReleaseEvidenceInput, ReleaseMonotonicity, ReleaseMonotonicityError,
    ReleasePrestate, ReleaseSignatureVerifier,
};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_identity::certificate_lifecycle::RootPin;
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_ops::release_manifest::ReleaseManifest;

/// Maximum caller-supplied evidence resolutions for one release closure.
///
/// This matches the closed list bound used by the record codecs. Manifest bytes
/// are already bounded; this limit bounds the separate resolution slice so the
/// closure decision remains deterministic.
pub const MAX_RELEASE_EVIDENCE_RESOLUTIONS: usize = 65_536;

/// Honest provenance label carried by a release closure acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReleaseProvenance {
    /// Source, tag and artifact closure are authoritative at the current pre-state.
    Current,
    /// At least one closure input is historical evidence admitted as a backfill.
    LegacyBackfill,
}

impl ReleaseProvenance {
    /// Stable machine-readable label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Current => "RELEASE_PROVENANCE_CURRENT",
            Self::LegacyBackfill => "RELEASE_PROVENANCE_LEGACY_BACKFILL",
        }
    }
}

/// A caller-authenticated native source revision at the release pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeRevisionFacts {
    /// Native source repository ID.
    pub repo: [u8; 16],
    /// Exact native source revision object ID.
    pub revision: TypedId,
}

/// Resolution of the native source revision named by the manifest.
///
/// The variant is part of the authenticated resolution. `LegacyBackfill` means
/// the host resolved historical native evidence for a backfill; it does not mean
/// the core treats an older but still authoritative repository revision as legacy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeSourceResolution {
    /// The revision is authoritative native source state at the current pre-state.
    Current(NativeRevisionFacts),
    /// The revision is historical native evidence admitted only as labelled backfill.
    LegacyBackfill(NativeRevisionFacts),
}

impl NativeSourceResolution {
    fn facts(&self) -> &NativeRevisionFacts {
        match self {
            Self::Current(facts) | Self::LegacyBackfill(facts) => facts,
        }
    }

    fn is_legacy(&self) -> bool {
        matches!(self, Self::LegacyBackfill(_))
    }
}

/// Caller-authenticated facts for a native tag entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTagFacts {
    /// Exact tag entry ID named by the release manifest.
    pub entry: TypedId,
    /// Native repository containing the tag entry.
    pub repo: [u8; 16],
    /// Native source revision targeted by the tag entry.
    pub target_revision: TypedId,
}

/// Resolution of the optional native tag entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseTagResolution {
    /// The tag entry is authoritative at the current pre-state.
    Current(ReleaseTagFacts),
    /// The tag entry is historical evidence admitted only as labelled backfill.
    LegacyBackfill(ReleaseTagFacts),
}

impl ReleaseTagResolution {
    fn facts(&self) -> &ReleaseTagFacts {
        match self {
            Self::Current(facts) | Self::LegacyBackfill(facts) => facts,
        }
    }

    fn is_legacy(&self) -> bool {
        matches!(self, Self::LegacyBackfill(_))
    }
}

/// Artifact evidence accepted in the exact artifact-log pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotedArtifactEvidence {
    /// Artifact statement ID.
    pub statement: TypedId,
    /// ArtifactAccepted entry ID. Requirement 12.1 makes this identical to the statement ID.
    pub entry: TypedId,
    /// Artifact object digest named by the statement.
    pub artifact: TypedId,
    /// Exact artifact-log destination scope in which the statement was accepted.
    pub ctx: Ctx,
    /// Exact artifact-log profile partition.
    pub profile: Profile,
    /// ArtifactAccepted journal sequence. Sequence zero is genesis and cannot be an artifact.
    pub seq: u64,
}

/// Portable artifact evidence that explicitly did not promote into the artifact log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalArtifactEvidence {
    /// Evidence-only verdict produced after validating the portable original.
    pub evidence: ArtifactEvidenceOnly,
    /// Exact destination scope used for the promotion evaluation.
    pub evaluated_ctx: Ctx,
    /// Exact profile partition used for the promotion evaluation.
    pub evaluated_profile: Profile,
}

/// A non-artifact evidence object resolved at the release pre-state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtherEvidence {
    /// Exact evidence object ID named by the manifest.
    pub id: TypedId,
}

/// Exact resolution for one digest in the manifest evidence list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseEvidenceResolution {
    /// Artifact evidence promoted into the exact artifact-log pre-state.
    ArtifactPromoted(PromotedArtifactEvidence),
    /// Portable artifact evidence retained without a promotion claim.
    ArtifactHistorical(HistoricalArtifactEvidence),
    /// Non-artifact evidence whose existence and scope were authenticated by the caller.
    Other(OtherEvidence),
}

impl ReleaseEvidenceResolution {
    /// Evidence digest this resolution binds.
    pub fn id(&self) -> &TypedId {
        match self {
            Self::ArtifactPromoted(evidence) => &evidence.statement,
            Self::ArtifactHistorical(evidence) => &evidence.evidence.statement_id,
            Self::Other(evidence) => &evidence.id,
        }
    }
}

/// Input to release closure admission.
#[derive(Debug, Clone)]
pub struct ReleaseClosureInput<'a> {
    /// Evidence required by task-5.6 release monotonicity.
    pub release: ReleaseEvidenceInput<'a>,
    /// Authenticated native source resolution.
    pub source: &'a NativeSourceResolution,
    /// Authenticated tag resolution. This must be present exactly when the manifest
    /// carries `tag_entry_id`.
    pub tag: Option<&'a ReleaseTagResolution>,
    /// Exactly one resolution for every digest in the manifest evidence list.
    /// Ordering is not significant; duplicates and unrelated resolutions refuse.
    pub evidence: &'a [ReleaseEvidenceResolution],
}

/// Artifact object binding selected for one released artifact name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactClosureBinding {
    /// Artifact object digest named in the release manifest.
    pub artifact: TypedId,
    /// Promoted artifact statement/entry evidence IDs, sorted by typed ID.
    pub promoted_evidence: Vec<TypedId>,
    /// Historical evidence-only artifact statement IDs, sorted by typed ID.
    /// These are provenance evidence only and are not artifact-log promotions.
    pub historical_evidence: Vec<TypedId>,
}

/// Successful release closure acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseClosureAcceptance {
    /// Task-5.6 release acceptance facts.
    pub release: ReleaseAcceptance,
    /// Honest provenance label for event construction and audit output.
    pub provenance: ReleaseProvenance,
    /// Native source repository bound by the manifest.
    pub source_repo: [u8; 16],
    /// Native source revision bound by the manifest.
    pub source_revision: TypedId,
    /// Optional native tag entry exactly bound to the same source revision.
    pub tag_entry: Option<TypedId>,
    /// Bindings in release-manifest artifact order.
    pub artifacts: Vec<ArtifactClosureBinding>,
    /// Current acceptance upper bound. Legacy evidence cannot move this backwards.
    pub acceptance_upper_ms: u64,
}

/// Why release closure admission was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseClosureError {
    /// Task-5.6 release admission refused.
    Release(ReleaseMonotonicityError),
    /// Caller-supplied closure facts are malformed.
    MalformedInput {
        /// Stable field or predicate name.
        field: &'static str,
        /// Logical input position, or zero for a scalar field.
        position: usize,
    },
    /// Required closure evidence is absent.
    MissingEvidence {
        /// Stable field or predicate name.
        field: &'static str,
        /// Logical input position, or zero for a scalar field.
        position: usize,
    },
    /// Closure evidence binds to a different repository, revision, scope or partition.
    ScopeMismatch {
        /// Stable field or predicate name.
        field: &'static str,
        /// Logical input position, or zero for a scalar field.
        position: usize,
    },
    /// Duplicate or internally conflicting closure evidence was supplied.
    ConflictingEvidence {
        /// Stable field or predicate name.
        field: &'static str,
        /// Logical input position, or zero for a scalar field.
        position: usize,
    },
}

impl ReleaseClosureError {
    fn malformed(field: &'static str, position: usize) -> Self {
        Self::MalformedInput { field, position }
    }

    fn missing(field: &'static str, position: usize) -> Self {
        Self::MissingEvidence { field, position }
    }

    fn scope(field: &'static str, position: usize) -> Self {
        Self::ScopeMismatch { field, position }
    }

    fn conflict(field: &'static str, position: usize) -> Self {
        Self::ConflictingEvidence { field, position }
    }

    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Release(error) => error.code(),
            Self::MalformedInput { .. } => "ERR_RELEASE_CLOSURE_MALFORMED_INPUT",
            Self::MissingEvidence { .. } => "ERR_RELEASE_CLOSURE_MISSING_EVIDENCE",
            Self::ScopeMismatch { .. } => "ERR_RELEASE_CLOSURE_SCOPE_MISMATCH",
            Self::ConflictingEvidence { .. } => "ERR_RELEASE_CLOSURE_CONFLICTING_EVIDENCE",
        }
    }

    /// Logical input position when one is available.
    pub const fn position(&self) -> Option<usize> {
        match self {
            Self::Release(_) => None,
            Self::MalformedInput { position, .. }
            | Self::MissingEvidence { position, .. }
            | Self::ScopeMismatch { position, .. }
            | Self::ConflictingEvidence { position, .. } => Some(*position),
        }
    }
}

impl fmt::Display for ReleaseClosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Release(error) => write!(f, "release admission: {error}"),
            Self::MalformedInput { field, position }
            | Self::MissingEvidence { field, position }
            | Self::ScopeMismatch { field, position }
            | Self::ConflictingEvidence { field, position } => {
                write!(
                    f,
                    "{} in {field} at logical position {position}",
                    self.code()
                )
            }
        }
    }
}
impl std::error::Error for ReleaseClosureError {}

#[derive(Debug, Clone)]
struct ArtifactFact {
    statement: TypedId,
    artifact: TypedId,
    legacy: bool,
    index: usize,
}

#[derive(Debug)]
struct ValidatedClosure {
    provenance: ReleaseProvenance,
    tag_entry: Option<TypedId>,
    artifacts: Vec<ArtifactClosureBinding>,
}

fn require_native_id(
    id: &TypedId,
    native: HashAlg,
    field: &'static str,
    position: usize,
) -> Result<(), ReleaseClosureError> {
    if id.alg != native {
        return Err(ReleaseClosureError::scope(field, position));
    }
    if id.digest.len() != native.width() {
        return Err(ReleaseClosureError::malformed(field, position));
    }
    Ok(())
}

fn validate_manifest_partition(
    manifest: &ReleaseManifest,
    native: HashAlg,
) -> Result<(), ReleaseClosureError> {
    require_native_id(&manifest.source_revision, native, "sourceRevision.hash", 0)?;
    if let Some(tag) = &manifest.tag_entry {
        require_native_id(tag, native, "tagEntry.hash", 0)?;
    }
    for (index, evidence) in manifest.evidence.iter().enumerate() {
        require_native_id(evidence, native, "evidence.hash", index)?;
    }
    for (index, artifact) in manifest.artifacts.iter().enumerate() {
        require_native_id(&artifact.digest, native, "artifacts.hash", index)?;
    }
    Ok(())
}

fn validate_source(
    manifest: &ReleaseManifest,
    source: &NativeSourceResolution,
    native: HashAlg,
) -> Result<bool, ReleaseClosureError> {
    let facts = source.facts();
    require_native_id(&facts.revision, native, "source.revision.hash", 0)?;
    if facts.repo != manifest.source_repo {
        return Err(ReleaseClosureError::scope("source.repo", 0));
    }
    if facts.revision != manifest.source_revision {
        return Err(ReleaseClosureError::scope("source.revision", 0));
    }
    Ok(source.is_legacy())
}

fn validate_tag(
    manifest: &ReleaseManifest,
    tag: Option<&ReleaseTagResolution>,
    native: HashAlg,
) -> Result<(Option<TypedId>, bool), ReleaseClosureError> {
    match (manifest.tag_entry.as_ref(), tag) {
        (None, None) => Ok((None, false)),
        (Some(_), None) => Err(ReleaseClosureError::missing("tagEntry", 0)),
        (None, Some(_)) => Err(ReleaseClosureError::scope("tagEntry.unused", 0)),
        (Some(expected), Some(resolution)) => {
            let facts = resolution.facts();
            require_native_id(&facts.entry, native, "tag.entry.hash", 0)?;
            require_native_id(&facts.target_revision, native, "tag.target.hash", 0)?;
            if &facts.entry != expected {
                return Err(ReleaseClosureError::scope("tagEntry.id", 0));
            }
            if facts.repo != manifest.source_repo {
                return Err(ReleaseClosureError::scope("tagEntry.repo", 0));
            }
            if facts.target_revision != manifest.source_revision {
                return Err(ReleaseClosureError::scope("tagEntry.target", 0));
            }
            Ok((Some(facts.entry.clone()), resolution.is_legacy()))
        }
    }
}

fn artifact_fact(
    resolution: &ReleaseEvidenceResolution,
    manifest: &ReleaseManifest,
    native: HashAlg,
    index: usize,
) -> Result<Option<ArtifactFact>, ReleaseClosureError> {
    match resolution {
        ReleaseEvidenceResolution::ArtifactPromoted(evidence) => {
            require_native_id(
                &evidence.statement,
                native,
                "evidence.statement.hash",
                index,
            )?;
            require_native_id(&evidence.entry, native, "evidence.entry.hash", index)?;
            require_native_id(&evidence.artifact, native, "evidence.artifact.hash", index)?;
            if evidence.entry != evidence.statement {
                return Err(ReleaseClosureError::conflict("evidence.entry", index));
            }
            if evidence.seq == 0 {
                return Err(ReleaseClosureError::malformed("evidence.seq", index));
            }
            if evidence.ctx != manifest.ctx {
                return Err(ReleaseClosureError::scope("evidence.ctx", index));
            }
            if evidence.profile != manifest.header.profile {
                return Err(ReleaseClosureError::scope("evidence.profile", index));
            }
            Ok(Some(ArtifactFact {
                statement: evidence.statement.clone(),
                artifact: evidence.artifact.clone(),
                legacy: false,
                index,
            }))
        }
        ReleaseEvidenceResolution::ArtifactHistorical(evidence) => {
            require_native_id(
                &evidence.evidence.statement_id,
                native,
                "evidence.statement.hash",
                index,
            )?;
            require_native_id(
                &evidence.evidence.artifact,
                native,
                "evidence.artifact.hash",
                index,
            )?;
            if evidence.evaluated_ctx != manifest.ctx {
                return Err(ReleaseClosureError::scope("evidence.ctx", index));
            }
            if evidence.evaluated_profile != manifest.header.profile {
                return Err(ReleaseClosureError::scope("evidence.profile", index));
            }
            Ok(Some(ArtifactFact {
                statement: evidence.evidence.statement_id.clone(),
                artifact: evidence.evidence.artifact.clone(),
                legacy: true,
                index,
            }))
        }
        ReleaseEvidenceResolution::Other(_) => Ok(None),
    }
}

fn validate_evidence_resolutions(
    manifest: &ReleaseManifest,
    resolutions: &[ReleaseEvidenceResolution],
    native: HashAlg,
) -> Result<BTreeMap<TypedId, ArtifactFact>, ReleaseClosureError> {
    if resolutions.len() > MAX_RELEASE_EVIDENCE_RESOLUTIONS {
        return Err(ReleaseClosureError::malformed("evidence.len", 0));
    }
    let expected: BTreeSet<&TypedId> = manifest.evidence.iter().collect();
    let mut seen = BTreeSet::new();
    let mut artifacts = BTreeMap::new();
    for (index, resolution) in resolutions.iter().enumerate() {
        let id = resolution.id();
        require_native_id(id, native, "evidence.id.hash", index)?;
        if !expected.contains(id) {
            return Err(ReleaseClosureError::scope(
                "evidenceResolution.unused",
                index,
            ));
        }
        if !seen.insert(id.clone()) {
            return Err(ReleaseClosureError::conflict(
                "evidenceResolution.duplicate",
                index,
            ));
        }
        if let Some(fact) = artifact_fact(resolution, manifest, native, index)? {
            artifacts.insert(fact.statement.clone(), fact);
        }
    }
    for (index, id) in manifest.evidence.iter().enumerate() {
        if !seen.contains(id) {
            return Err(ReleaseClosureError::missing("evidenceResolution", index));
        }
    }
    Ok(artifacts)
}

fn bind_artifacts(
    manifest: &ReleaseManifest,
    facts: &BTreeMap<TypedId, ArtifactFact>,
) -> Result<(Vec<ArtifactClosureBinding>, bool), ReleaseClosureError> {
    let artifact_ids: BTreeSet<&TypedId> = manifest
        .artifacts
        .iter()
        .map(|artifact| &artifact.digest)
        .collect();
    let mut by_artifact: BTreeMap<TypedId, Vec<&ArtifactFact>> = BTreeMap::new();
    for fact in facts.values() {
        if !artifact_ids.contains(&fact.artifact) {
            return Err(ReleaseClosureError::scope("evidence.artifact", fact.index));
        }
        by_artifact
            .entry(fact.artifact.clone())
            .or_default()
            .push(fact);
    }

    let mut legacy = false;
    let mut bindings = Vec::new();
    for (index, artifact) in manifest.artifacts.iter().enumerate() {
        let Some(matches) = by_artifact.get(&artifact.digest) else {
            return Err(ReleaseClosureError::missing("artifact.binding", index));
        };
        let mut promoted = Vec::new();
        let mut historical = Vec::new();
        for fact in matches {
            if fact.legacy {
                legacy = true;
                historical.push(fact.statement.clone());
            } else {
                promoted.push(fact.statement.clone());
            }
        }
        promoted.sort();
        historical.sort();
        bindings.push(ArtifactClosureBinding {
            artifact: artifact.digest.clone(),
            promoted_evidence: promoted,
            historical_evidence: historical,
        });
    }
    Ok((bindings, legacy))
}

fn validate_closure(
    manifest: &ReleaseManifest,
    input: &ReleaseClosureInput<'_>,
    prestate: &ReleasePrestate,
) -> Result<ValidatedClosure, ReleaseClosureError> {
    if manifest.ctx.repo.is_none() {
        return Err(ReleaseClosureError::missing("ctx.repo", 0));
    }
    validate_manifest_partition(manifest, prestate.native_hash)?;
    let mut legacy = validate_source(manifest, input.source, prestate.native_hash)?;
    let (tag_entry, tag_legacy) = validate_tag(manifest, input.tag, prestate.native_hash)?;
    legacy |= tag_legacy;
    let artifact_facts =
        validate_evidence_resolutions(manifest, input.evidence, prestate.native_hash)?;
    let (artifacts, artifacts_legacy) = bind_artifacts(manifest, &artifact_facts)?;
    legacy |= artifacts_legacy;
    Ok(ValidatedClosure {
        provenance: if legacy {
            ReleaseProvenance::LegacyBackfill
        } else {
            ReleaseProvenance::Current
        },
        tag_entry,
        artifacts,
    })
}

/// Sans-I/O release closure frontier. Admission is atomic: closure validation
/// completes before the task-5.6 monotonic frontier is asked to mutate.
#[derive(Debug, Default)]
pub struct ReleaseClosure {
    monotonicity: ReleaseMonotonicity,
}

impl ReleaseClosure {
    /// Creates an empty closure frontier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current sequence for an exact destination/channel, if any.
    pub fn channel_seq(
        &self,
        domain: [u8; 16],
        journal: [u8; 16],
        repo: Option<[u8; 16]>,
        target_log: [u8; 16],
        channel: &[u8],
    ) -> Option<u64> {
        self.monotonicity
            .channel_seq(domain, journal, repo, target_log, channel)
    }

    /// Validates and atomically admits one closed release candidate.
    pub fn admit(
        &mut self,
        input: &ReleaseClosureInput<'_>,
        prestate: &ReleasePrestate,
        release_root: &RootPin,
        active_profiles: &ProfileSet,
        verifier: &dyn ReleaseSignatureVerifier,
        native_digest: &dyn NativeDigest,
    ) -> Result<ReleaseClosureAcceptance, ReleaseClosureError> {
        let manifest = ReleaseManifest::decode(input.release.manifest_bytes).map_err(|error| {
            ReleaseClosureError::Release(ReleaseMonotonicityError::Record(error))
        })?;
        let closure = validate_closure(&manifest, input, prestate)?;
        let release = self
            .monotonicity
            .admit(
                &input.release,
                prestate,
                release_root,
                active_profiles,
                verifier,
                native_digest,
            )
            .map_err(ReleaseClosureError::Release)?;
        Ok(ReleaseClosureAcceptance {
            release,
            provenance: closure.provenance,
            source_repo: manifest.source_repo,
            source_revision: manifest.source_revision,
            tag_entry: closure.tag_entry,
            artifacts: closure.artifacts,
            acceptance_upper_ms: prestate.acceptance_upper_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact_ingest::EvidenceOnlyReason;
    use pqvcs_server_foundation::rec_codec::SignedHeader;
    use pqvcs_server_ops::release_manifest::Artifact;

    fn ctx() -> Ctx {
        Ctx {
            domain: [1; 16],
            journal: [2; 16],
            repo: Some([3; 16]),
            target_log: [4; 16],
            policy_epoch: 7,
        }
    }

    fn prestate() -> ReleasePrestate {
        ReleasePrestate {
            profile: Profile::Strict,
            native_hash: HashAlg::Sha384,
            ctx: ctx(),
            account: [7; 16],
            lineage: [8; 16],
            parent: [5; 48],
            prior_policy: [6; 48],
            acceptance_upper_ms: 1_000,
            log_issuance_root: [9; 48],
            independent_approvals_required: 0,
            capability_enabled: true,
        }
    }

    fn manifest() -> ReleaseManifest {
        ReleaseManifest {
            header: SignedHeader {
                profile: Profile::Strict,
                algorithm: b"ML-DSA-87".to_vec(),
                key_ids: vec![[1; 48]],
                profile_offset: 0,
            },
            ctx: ctx(),
            channel: b"stable".to_vec(),
            channel_seq: 1,
            previous: None,
            source_repo: [9; 16],
            source_revision: TypedId::sha384_filled(10),
            tag_entry: None,
            evidence: vec![
                TypedId::sha384_filled(11),
                TypedId::sha384_filled(21),
                TypedId::sha384_filled(31),
            ],
            artifacts: vec![
                Artifact {
                    name: b"a.tar".to_vec(),
                    digest: TypedId::sha384_filled(12),
                },
                Artifact {
                    name: b"b.tar".to_vec(),
                    digest: TypedId::sha384_filled(22),
                },
            ],
        }
    }

    fn source_current() -> NativeSourceResolution {
        NativeSourceResolution::Current(NativeRevisionFacts {
            repo: [9; 16],
            revision: TypedId::sha384_filled(10),
        })
    }

    fn promoted(statement: TypedId, artifact: TypedId) -> ReleaseEvidenceResolution {
        ReleaseEvidenceResolution::ArtifactPromoted(PromotedArtifactEvidence {
            entry: statement.clone(),
            statement,
            artifact,
            ctx: ctx(),
            profile: Profile::Strict,
            seq: 7,
        })
    }

    fn historical(statement: TypedId, artifact: TypedId) -> ReleaseEvidenceResolution {
        ReleaseEvidenceResolution::ArtifactHistorical(HistoricalArtifactEvidence {
            evidence: ArtifactEvidenceOnly {
                reason: EvidenceOnlyReason::MissingScopedPromotion,
                statement_id: statement,
                artifact,
            },
            evaluated_ctx: ctx(),
            evaluated_profile: Profile::Strict,
        })
    }

    fn input<'a>(
        source: &'a NativeSourceResolution,
        evidence: &'a [ReleaseEvidenceResolution],
    ) -> ReleaseClosureInput<'a> {
        ReleaseClosureInput {
            release: ReleaseEvidenceInput {
                manifest_bytes: b"",
                promotion_endorsement: None,
                root_package: None,
                root_operation: None,
                independent_approvals: 0,
                release_key: None,
            },
            source,
            tag: None,
            evidence,
        }
    }

    #[test]
    fn stable_provenance_and_error_codes() {
        assert_eq!(
            ReleaseProvenance::Current.code(),
            "RELEASE_PROVENANCE_CURRENT"
        );
        assert_eq!(
            ReleaseProvenance::LegacyBackfill.code(),
            "RELEASE_PROVENANCE_LEGACY_BACKFILL"
        );
        let error = ReleaseClosureError::missing("artifact.binding", 3);
        assert_eq!(error.code(), "ERR_RELEASE_CLOSURE_MISSING_EVIDENCE");
        assert_eq!(error.position(), Some(3));
    }

    #[test]
    fn native_partition_requires_exact_algorithm_and_width() {
        let mut wrong_algorithm = TypedId::sha384_filled(1);
        wrong_algorithm.alg = HashAlg::Sha512;
        wrong_algorithm.digest = vec![1; 64];
        let error = require_native_id(&wrong_algorithm, HashAlg::Sha384, "test", 2).unwrap_err();
        assert!(matches!(
            error,
            ReleaseClosureError::ScopeMismatch {
                field: "test",
                position: 2,
            }
        ));

        let wrong_width = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![1; 47],
        };
        let error = require_native_id(&wrong_width, HashAlg::Sha384, "test", 4).unwrap_err();
        assert!(matches!(
            error,
            ReleaseClosureError::MalformedInput {
                field: "test",
                position: 4,
            }
        ));
    }

    #[test]
    fn evidence_resolution_order_is_not_significant() {
        let manifest = manifest();
        let source = source_current();
        let evidence = vec![
            ReleaseEvidenceResolution::Other(OtherEvidence {
                id: TypedId::sha384_filled(31),
            }),
            promoted(TypedId::sha384_filled(21), TypedId::sha384_filled(22)),
            promoted(TypedId::sha384_filled(11), TypedId::sha384_filled(12)),
        ];
        let input = input(&source, &evidence);
        let validated = validate_closure(&manifest, &input, &prestate()).unwrap();
        assert_eq!(validated.provenance, ReleaseProvenance::Current);
        assert_eq!(validated.artifacts.len(), 2);
        assert_eq!(
            validated.artifacts.first().unwrap().promoted_evidence,
            vec![TypedId::sha384_filled(11)]
        );
        assert_eq!(
            validated.artifacts.get(1).unwrap().promoted_evidence,
            vec![TypedId::sha384_filled(21)]
        );
    }

    #[test]
    fn unrelated_artifact_evidence_refuses_before_closure() {
        let manifest = manifest();
        let source = source_current();
        let evidence = vec![
            promoted(TypedId::sha384_filled(11), TypedId::sha384_filled(0x99)),
            promoted(TypedId::sha384_filled(21), TypedId::sha384_filled(22)),
            ReleaseEvidenceResolution::Other(OtherEvidence {
                id: TypedId::sha384_filled(31),
            }),
        ];
        let input = input(&source, &evidence);
        let error = validate_closure(&manifest, &input, &prestate()).unwrap_err();
        assert!(matches!(
            error,
            ReleaseClosureError::ScopeMismatch {
                field: "evidence.artifact",
                position: 0,
            }
        ));
    }

    #[test]
    fn historical_artifact_evidence_labels_legacy_backfill() {
        let mut manifest = manifest();
        manifest.evidence = vec![TypedId::sha384_filled(11)];
        manifest.artifacts.truncate(1);
        let source = source_current();
        let evidence = vec![historical(
            TypedId::sha384_filled(11),
            TypedId::sha384_filled(12),
        )];
        let input = input(&source, &evidence);
        let validated = validate_closure(&manifest, &input, &prestate()).unwrap();
        assert_eq!(validated.provenance, ReleaseProvenance::LegacyBackfill);
        assert_eq!(
            validated.artifacts.first().unwrap().historical_evidence,
            vec![TypedId::sha384_filled(11)]
        );
    }
}
