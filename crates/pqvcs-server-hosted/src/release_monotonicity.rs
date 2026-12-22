//! Release-manifest monotonicity and release-authority admission.
//!
//! This module is the sans-I/O decision layer for Requirement 12.3. It joins
//! the task 1.31 release-manifest grammar, the task 4.30 enrolled artifact-key
//! boundary, and the task 4.5 durable root-operation evidence. It does not read
//! enrollment state, authority state, or storage itself: callers supply facts
//! resolved at the exact pre-state. Admission is atomic; no refused candidate
//! changes the in-memory channel frontier.
//!
//! The release root is deliberately separate from the log-issuance root. A
//! valid signature elsewhere, or a root package for a different root, purpose,
//! payload, or digest, is never evidence for promotion.

use std::collections::BTreeMap;
use std::fmt;

use crate::artifact_ingest::{ARTIFACT_ACCEPTED_EVENT, AUTH_INPUT_PREFIX, PURPOSE_ARTIFACT};
use crate::root_operation_recovery::RootOperationOutcome;
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, HashAlg, Reader, RecordError, RecordErrorKind, TypedId,
};
use pqvcs_server_foundation::wire::{WireError, ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC};
use pqvcs_server_identity::certificate_lifecycle::{typed_key_ids, RootPin};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::lineage_stop::LineageStatus;
use pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS;
use pqvcs_server_identity::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_identity::sign::{RootKeyType, SignPurpose};
use pqvcs_server_identity::strict_hss_l1::HSS_L1_LEAVES;
use pqvcs_server_ops::release_manifest::{ReleaseManifest, RELEASE_ROOT_PURPOSE, TAG};

/// Maximum detached release-root package bytes accepted by the decision layer.
pub const MAX_RELEASE_ROOT_PACKAGE_BYTES: usize = 1_048_576;
/// SHA-384 algorithm identifier used for rootdigest/v2 signing input.
pub const RELEASE_ROOT_HASH: &[u8] = b"sha384";

/// Authenticated pre-state facts needed for one release admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePrestate {
    /// Artifact profile partition in which promotion is requested.
    pub profile: Profile,
    /// Native hash partition used for manifest IDs.
    pub native_hash: HashAlg,
    /// Exact destination and policy epoch resolved by the caller. The manifest
    /// must carry this scope; a valid signature for another repo, journal,
    /// artifact-log segment, or epoch never promotes here.
    pub ctx: Ctx,
    /// Exact account whose release enrollment is required.
    pub account: [u8; 16],
    /// Exact lineage whose release enrollment is required.
    pub lineage: [u8; 16],
    /// Exact parent header digest of the ArtifactAccepted event.
    pub parent: [u8; 48],
    /// Exact prior policy digest of the ArtifactAccepted event.
    pub prior_policy: [u8; 48],
    /// Upper end of the acceptance interval in milliseconds.
    pub acceptance_upper_ms: u64,
    /// Key_ID of the log-issuance root. The release root must differ from it.
    pub log_issuance_root: [u8; 48],
    /// Number of additional independent release authorizers required by the
    /// authority/profile/account/epoch resolution at this pre-state.
    pub independent_approvals_required: u32,
    /// Whether the signed companion capability enables release manifests.
    pub capability_enabled: bool,
}

/// Replayed enrollment facts for the candidate release key.
///
/// Presence of this value means the caller resolved an enrolled key at the
/// pre-state. The decision layer still rechecks the typed-key binding, status,
/// purpose, expiry, account and lineage rather than trusting the lookup key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKeyFacts {
    /// Whole typed Key_ID under which enrollment was resolved.
    pub typed_key_id: [u8; 48],
    /// Public signature algorithm bytes.
    pub algorithm: Vec<u8>,
    /// Public key bytes.
    pub public_key: Vec<u8>,
    /// Enrolled account ID.
    pub account: [u8; 16],
    /// Enrolled lineage ID.
    pub lineage: [u8; 16],
    /// Enrollment lifecycle state at the pre-state.
    pub status: LineageStatus,
    /// Enrollment purpose bits; bit 32 is release/artifact authority.
    pub purposes: u64,
    /// End of certified validity, exclusive of the acceptance upper bound.
    pub not_after_ms: u64,
}

/// Evidence supplied for one release-manifest candidate.
#[derive(Debug, Clone)]
pub struct ReleaseEvidenceInput<'a> {
    /// Exact canonical `pqvcs/release-manifest/v1` payload bytes.
    pub manifest_bytes: &'a [u8],
    /// Detached role-9 scoped artifact-promotion endorsement.
    pub promotion_endorsement: Option<&'a Package>,
    /// Detached release-root package bytes.
    pub root_package: Option<&'a [u8]>,
    /// Optional durable root-operation evidence for this exact rootdigest digest.
    /// Portable verification needs only the detached root signature; when local
    /// generation evidence is available, it is cross-checked exactly.
    pub root_operation: Option<&'a RootOperationOutcome>,
    /// Number of additional independent release approvals already resolved at
    /// the same pre-state. Approval production is outside this module.
    pub independent_approvals: u32,
    /// Replayed enrollment facts, absent when the key is not enrolled.
    pub release_key: Option<&'a ReleaseKeyFacts>,
}

/// Decision-layer refusal. Record errors retain their byte offsets; state and
/// evidence errors are exact semantic refusals at the admission boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseMonotonicityError {
    /// Release-manifest or detached-package grammar failure.
    Record(RecordError),
    /// rootdigest/v2 encoding failure.
    Wire(WireError),
    /// Companion capability or algorithm support is unavailable.
    NotEnabled(&'static str),
    /// Required evidence is absent.
    MissingEvidence(&'static str),
    /// The signer key is not enrolled in the supplied pre-state.
    KeyNotEnrolled,
    /// Enrollment is not active.
    KeyNotActive,
    /// Enrollment lacks release/artifact purpose bit 32.
    PurposeNotAuthorized,
    /// The certified validity ends at or before acceptance close.
    KeyExpired,
    /// Enrollment account or lineage differs from the resolved pre-state.
    EnrollmentScopeMismatch,
    /// Public key, algorithm, typed Key_ID, or signed-header binding differs.
    KeyBindingMismatch(&'static str),
    /// A signature package is malformed or does not verify.
    InvalidSignature(&'static str),
    /// Durable root-operation evidence does not match the detached package.
    RootOperationMismatch(&'static str),
    /// A destination, root, purpose, or payload binding differs.
    ScopeMismatch(&'static str),
}

impl ReleaseMonotonicityError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Record(error) => error.kind.code(),
            Self::Wire(_) => "ERR_WIRE",
            Self::NotEnabled(_) => "ERR_RECORD_NOT_ENABLED",
            Self::MissingEvidence(_) => "ERR_RELEASE_MISSING_EVIDENCE",
            Self::KeyNotEnrolled => "ERR_RELEASE_KEY_NOT_ENROLLED",
            Self::KeyNotActive => "ERR_RELEASE_KEY_NOT_ACTIVE",
            Self::PurposeNotAuthorized => "ERR_RELEASE_PURPOSE_NOT_AUTHORIZED",
            Self::KeyExpired => "ERR_RELEASE_KEY_EXPIRED",
            Self::EnrollmentScopeMismatch => "ERR_RELEASE_ENROLLMENT_SCOPE",
            Self::KeyBindingMismatch(_) => "ERR_RELEASE_KEY_BINDING",
            Self::InvalidSignature(_) => "ERR_RELEASE_INVALID_SIGNATURE",
            Self::RootOperationMismatch(_) => "ERR_RELEASE_ROOT_OPERATION",
            Self::ScopeMismatch(_) => "ERR_RECORD_SCOPE_MISMATCH",
        }
    }
}

impl fmt::Display for ReleaseMonotonicityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(error) => write!(f, "{} at byte {}", error.kind.code(), error.offset),
            Self::Wire(error) => write!(f, "wire refusal: {error:?}"),
            Self::NotEnabled(field)
            | Self::MissingEvidence(field)
            | Self::KeyBindingMismatch(field)
            | Self::InvalidSignature(field)
            | Self::RootOperationMismatch(field)
            | Self::ScopeMismatch(field) => write!(f, "{} in {field}", self.code()),
            Self::KeyNotEnrolled
            | Self::KeyNotActive
            | Self::PurposeNotAuthorized
            | Self::KeyExpired
            | Self::EnrollmentScopeMismatch => write!(f, "{}", self.code()),
        }
    }
}
impl std::error::Error for ReleaseMonotonicityError {}

/// Detached release-root package `B(manifest)||B(rootAlgorithm)||B(index)||B(rootSignature)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseRootPackage {
    /// Exact release-manifest payload covered by the rootdigest record.
    pub payload: Vec<u8>,
    /// Root algorithm bytes.
    pub root_algorithm: Vec<u8>,
    /// Stateful HSS index, absent for composite roots.
    pub q: Option<u32>,
    /// Detached root signature bytes.
    pub root_signature: Vec<u8>,
}

/// Decodes the detached release-root package shape for the pinned root profile.
pub fn decode_release_root_package(
    bytes: &[u8],
    profile: Profile,
) -> Result<ReleaseRootPackage, RecordError> {
    if bytes.len() > MAX_RELEASE_ROOT_PACKAGE_BYTES {
        return Err(RecordError::new(RecordErrorKind::Malformed, 0));
    }
    let mut reader = Reader::new(bytes);
    let payload = reader.b()?;
    if payload.bytes.is_empty() {
        return Err(RecordError::new(
            RecordErrorKind::Malformed,
            payload.prefix(),
        ));
    }
    let root_algorithm = reader.b()?;
    let index = reader.b()?;
    let signature = reader.b()?;
    if signature.bytes.is_empty() {
        return Err(RecordError::new(
            RecordErrorKind::Malformed,
            signature.prefix(),
        ));
    }
    let q = match profile {
        Profile::Strict => {
            if index.bytes.len() != 4 {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    index.prefix(),
                ));
            }
            let mut raw_bytes = [0u8; 4];
            raw_bytes.copy_from_slice(index.bytes);
            let raw = u32::from_be_bytes(raw_bytes);
            if raw >= HSS_L1_LEAVES {
                return Err(RecordError::new(RecordErrorKind::InvalidValue, index.start));
            }
            Some(raw)
        }
        Profile::Default => {
            if !index.bytes.is_empty() {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    index.prefix(),
                ));
            }
            None
        }
    };
    if profile == Profile::Strict && root_algorithm.bytes != ROOT_ALG_HSS {
        return Err(RecordError::new(
            RecordErrorKind::InvalidValue,
            root_algorithm.prefix(),
        ));
    }
    if profile == Profile::Default
        && root_algorithm.bytes != ALG_COMPOSITE_RFC
        && root_algorithm.bytes != ALG_COMPOSITE_INTERIM
    {
        return Err(RecordError::new(
            RecordErrorKind::InvalidValue,
            root_algorithm.prefix(),
        ));
    }
    reader.finish()?;
    Ok(ReleaseRootPackage {
        payload: payload.bytes.to_vec(),
        root_algorithm: root_algorithm.bytes.to_vec(),
        q,
        root_signature: signature.bytes.to_vec(),
    })
}

/// Signature verification boundary. Implementations must perform real public-key
/// verification; equality of key IDs or certificate bytes is not a verdict.
pub trait ReleaseSignatureVerifier {
    /// Verifies an artifact/release endorsement over `input`.
    fn verify_release_key_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> bool;

    /// Verifies a detached release-root signature over the 48-byte SHA-384
    /// rootdigest digest. `q` is present only for stateful HSS roots.
    fn verify_release_root_signature(
        &self,
        root_algorithm: &[u8],
        root_public_key: &[u8],
        digest48: &[u8; 48],
        signature: &[u8],
        q: Option<u32>,
    ) -> bool;
}

/// Canonical scoped role-9 input for release promotion.
pub fn promotion_signing_input(
    manifest: &ReleaseManifest,
    subject_payload: &[u8],
    parent: &[u8; 48],
    prior_policy: &[u8; 48],
) -> Result<Vec<u8>, RecordError> {
    let signer = manifest
        .header
        .key_ids
        .first()
        .copied()
        .ok_or_else(|| RecordError::new(RecordErrorKind::Malformed, 0))?;
    let mut out = AUTH_INPUT_PREFIX.to_vec();
    manifest.header.encode(&mut out)?;
    manifest.ctx.encode(&mut out)?;
    put_u64(&mut out, ARTIFACT_ACCEPTED_EVENT);
    put_b(&mut out, TAG)?;
    put_u64(&mut out, Role::ScopedArtifactPromotion.code());
    put_b(&mut out, &signer)?;
    put_b(&mut out, subject_payload)?;
    put_b(&mut out, prior_policy)?;
    put_b(&mut out, parent)?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ChannelKey {
    domain: [u8; 16],
    journal: [u8; 16],
    repo: Option<[u8; 16]>,
    target_log: [u8; 16],
    channel: Vec<u8>,
}

impl ChannelKey {
    fn new(manifest: &ReleaseManifest) -> Self {
        Self {
            domain: manifest.ctx.domain,
            journal: manifest.ctx.journal,
            repo: manifest.ctx.repo,
            target_log: manifest.ctx.target_log,
            channel: manifest.channel.clone(),
        }
    }
}

#[derive(Debug, Clone)]
struct ChannelState {
    manifest: ReleaseManifest,
    manifest_id: TypedId,
}

/// Accepted release facts useful to the event constructor. The channel frontier
/// itself is not exposed as mutable state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAcceptance {
    /// Typed ID of the exact canonical manifest bytes.
    pub manifest_id: TypedId,
    /// Channel promoted by this manifest.
    pub channel: Vec<u8>,
    /// New channel sequence.
    pub channel_seq: u64,
    /// Previous manifest ID, absent at sequence one.
    pub previous: Option<TypedId>,
    /// Canonical role-9 signing input verified for the release key.
    pub promotion_signing_input: Vec<u8>,
    /// Exact rootdigest/v2 bytes.
    pub rootdigest: Vec<u8>,
    /// SHA-384 digest of `rootdigest` signed by the release root.
    pub rootdigest_digest48: [u8; 48],
}

/// In-memory sans-I/O monotonic frontier keyed by exact destination and channel.
#[derive(Debug, Default)]
pub struct ReleaseMonotonicity {
    channels: BTreeMap<ChannelKey, ChannelState>,
}

impl ReleaseMonotonicity {
    /// Creates an empty frontier.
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
        self.channels
            .get(&ChannelKey {
                domain,
                journal,
                repo,
                target_log,
                channel: channel.to_vec(),
            })
            .map(|state| state.manifest.channel_seq)
    }

    /// Validates and atomically admits one release candidate.
    pub fn admit(
        &mut self,
        evidence: &ReleaseEvidenceInput<'_>,
        prestate: &ReleasePrestate,
        release_root: &RootPin,
        active_profiles: &ProfileSet,
        verifier: &dyn ReleaseSignatureVerifier,
        native_digest: &dyn NativeDigest,
    ) -> Result<ReleaseAcceptance, ReleaseMonotonicityError> {
        if !prestate.capability_enabled {
            return Err(ReleaseMonotonicityError::NotEnabled("capability"));
        }
        validate_release_root_pin(release_root)?;
        let manifest = ReleaseManifest::decode(evidence.manifest_bytes)
            .map_err(ReleaseMonotonicityError::Record)?;
        if manifest
            .encode()
            .map_err(ReleaseMonotonicityError::Record)?
            != evidence.manifest_bytes
        {
            return Err(ReleaseMonotonicityError::ScopeMismatch(
                "manifest.canonical",
            ));
        }
        manifest
            .header
            .admit(active_profiles)
            .map_err(ReleaseMonotonicityError::Record)?;
        if manifest.header.profile != prestate.profile {
            return Err(ReleaseMonotonicityError::ScopeMismatch("profile"));
        }
        if manifest.ctx != prestate.ctx {
            return Err(ReleaseMonotonicityError::ScopeMismatch("ctx"));
        }
        if release_root.domain != manifest.ctx.domain {
            return Err(ReleaseMonotonicityError::ScopeMismatch("root.domain"));
        }
        if release_root.root_key_id == prestate.log_issuance_root {
            return Err(ReleaseMonotonicityError::ScopeMismatch(
                "root.logSeparation",
            ));
        }

        let channel_key = ChannelKey::new(&manifest);
        if let Some(state) = self.channels.get(&channel_key) {
            manifest
                .check_successor(Some((&state.manifest, &state.manifest_id)))
                .map_err(ReleaseMonotonicityError::Record)?;
        } else {
            manifest
                .check_successor(None)
                .map_err(ReleaseMonotonicityError::Record)?;
        }
        if let Some(previous) = &manifest.previous {
            if previous.alg != prestate.native_hash {
                return Err(ReleaseMonotonicityError::ScopeMismatch(
                    "previousManifest.hash",
                ));
            }
        }

        let digest_bytes = native_digest
            .digest(prestate.native_hash.name(), evidence.manifest_bytes)
            .filter(|digest| digest.len() == prestate.native_hash.width())
            .ok_or(ReleaseMonotonicityError::NotEnabled("nativeHash"))?;
        let manifest_id = TypedId {
            alg: prestate.native_hash,
            digest: digest_bytes,
        };

        let key = evidence
            .release_key
            .ok_or(ReleaseMonotonicityError::KeyNotEnrolled)?;
        validate_release_key(&manifest, key, prestate)?;
        let promotion =
            evidence
                .promotion_endorsement
                .ok_or(ReleaseMonotonicityError::MissingEvidence(
                    "promotionEndorsement",
                ))?;
        let promotion_input = promotion_signing_input(
            &manifest,
            evidence.manifest_bytes,
            &prestate.parent,
            &prestate.prior_policy,
        )
        .map_err(ReleaseMonotonicityError::Record)?;
        validate_promotion_endorsement(promotion, key, &promotion_input, verifier)?;

        let root_package_bytes = evidence
            .root_package
            .ok_or(ReleaseMonotonicityError::MissingEvidence("rootPackage"))?;
        let root_package = decode_release_root_package(root_package_bytes, release_root.profile)
            .map_err(ReleaseMonotonicityError::Record)?;
        if root_package.payload != evidence.manifest_bytes {
            return Err(ReleaseMonotonicityError::ScopeMismatch(
                "rootPackage.payload",
            ));
        }
        if root_package.root_algorithm != release_root.algorithm {
            return Err(ReleaseMonotonicityError::ScopeMismatch(
                "rootPackage.algorithm",
            ));
        }
        let rootdigest =
            rootdigest_v2::encode(RootPurpose::ReleaseManifest, evidence.manifest_bytes)
                .map_err(ReleaseMonotonicityError::Wire)?;
        let rootdigest_vec = native_digest
            .digest(RELEASE_ROOT_HASH, &rootdigest)
            .filter(|digest| digest.len() == 48)
            .ok_or(ReleaseMonotonicityError::NotEnabled("sha384"))?;
        let mut rootdigest_digest48 = [0u8; 48];
        rootdigest_digest48.copy_from_slice(&rootdigest_vec);
        if !verifier.verify_release_root_signature(
            &release_root.algorithm,
            &release_root.public_key,
            &rootdigest_digest48,
            &root_package.root_signature,
            root_package.q,
        ) {
            return Err(ReleaseMonotonicityError::InvalidSignature("releaseRoot"));
        }
        if let Some(root_operation) = evidence.root_operation {
            validate_root_operation(
                root_operation,
                release_root,
                &root_package,
                &rootdigest_digest48,
            )?;
        }

        if evidence.independent_approvals < prestate.independent_approvals_required {
            return Err(ReleaseMonotonicityError::MissingEvidence(
                "independentApprovals",
            ));
        }
        let facts = pqvcs_server_ops::release_manifest::RootSignatureFacts {
            purpose: RELEASE_ROOT_PURPOSE,
            signer_is_release_root: true,
            covers_this_manifest: true,
        };
        manifest
            .check_authorized(&pqvcs_server_ops::release_manifest::ReleaseEvidence {
                f_endorsement_verified: true,
                root_signature: Some(facts),
                independent_approvals: evidence.independent_approvals,
                required_approvals: prestate.independent_approvals_required,
            })
            .map_err(ReleaseMonotonicityError::Record)?;

        let acceptance = ReleaseAcceptance {
            manifest_id: manifest_id.clone(),
            channel: manifest.channel.clone(),
            channel_seq: manifest.channel_seq,
            previous: manifest.previous.clone(),
            promotion_signing_input: promotion_input,
            rootdigest,
            rootdigest_digest48,
        };
        self.channels.insert(
            channel_key,
            ChannelState {
                manifest,
                manifest_id,
            },
        );
        Ok(acceptance)
    }
}

fn validate_release_root_pin(root: &RootPin) -> Result<(), ReleaseMonotonicityError> {
    let validated = RootPin::new(
        root.domain,
        root.profile,
        root.algorithm.clone(),
        root.public_key.clone(),
    )
    .map_err(|_| ReleaseMonotonicityError::ScopeMismatch("rootPin"))?;
    if &validated != root {
        return Err(ReleaseMonotonicityError::ScopeMismatch("rootPin"));
    }
    Ok(())
}

fn validate_release_key(
    manifest: &ReleaseManifest,
    key: &ReleaseKeyFacts,
    prestate: &ReleasePrestate,
) -> Result<(), ReleaseMonotonicityError> {
    let (typed_id, components) = typed_key_ids(&key.algorithm, &key.public_key)
        .map_err(|_| ReleaseMonotonicityError::KeyBindingMismatch("typedKey"))?;
    if typed_id != key.typed_key_id {
        return Err(ReleaseMonotonicityError::KeyBindingMismatch("typedKeyId"));
    }
    if key.algorithm != manifest.header.algorithm {
        return Err(ReleaseMonotonicityError::KeyBindingMismatch("algorithm"));
    }
    if components != manifest.header.key_ids {
        return Err(ReleaseMonotonicityError::KeyBindingMismatch(
            "signedHeader.keyIds",
        ));
    }
    if key.status != LineageStatus::Active {
        return Err(ReleaseMonotonicityError::KeyNotActive);
    }
    if key.purposes & PURPOSE_ARTIFACT == 0 {
        return Err(ReleaseMonotonicityError::PurposeNotAuthorized);
    }
    if prestate.acceptance_upper_ms >= key.not_after_ms {
        return Err(ReleaseMonotonicityError::KeyExpired);
    }
    if key.account != prestate.account || key.lineage != prestate.lineage {
        return Err(ReleaseMonotonicityError::EnrollmentScopeMismatch);
    }
    Ok(())
}

fn validate_promotion_endorsement(
    package: &Package,
    key: &ReleaseKeyFacts,
    input: &[u8],
    verifier: &dyn ReleaseSignatureVerifier,
) -> Result<(), ReleaseMonotonicityError> {
    if package.role != Role::ScopedArtifactPromotion {
        return Err(ReleaseMonotonicityError::ScopeMismatch(
            "promotionEndorsement.role",
        ));
    }
    if package.sig_alg != key.algorithm {
        return Err(ReleaseMonotonicityError::ScopeMismatch(
            "promotionEndorsement.sigAlg",
        ));
    }
    let (_, components) = typed_key_ids(&key.algorithm, &key.public_key)
        .map_err(|_| ReleaseMonotonicityError::KeyBindingMismatch("typedKey"))?;
    if components.first().copied() != Some(package.signer.to_array()) {
        return Err(ReleaseMonotonicityError::ScopeMismatch(
            "promotionEndorsement.signer",
        ));
    }
    if package.sig.is_empty() {
        return Err(ReleaseMonotonicityError::InvalidSignature(
            "promotionEndorsement",
        ));
    }
    if !verifier.verify_release_key_signature(&key.algorithm, &key.public_key, input, &package.sig)
    {
        return Err(ReleaseMonotonicityError::InvalidSignature(
            "promotionEndorsement",
        ));
    }
    Ok(())
}

fn validate_root_operation(
    outcome: &RootOperationOutcome,
    release_root: &RootPin,
    package: &ReleaseRootPackage,
    digest48: &[u8; 48],
) -> Result<(), ReleaseMonotonicityError> {
    let RootOperationOutcome::Success(success) = outcome else {
        return Err(ReleaseMonotonicityError::RootOperationMismatch("outcome"));
    };
    if success.purpose() != SignPurpose::ReleaseManifest {
        return Err(ReleaseMonotonicityError::RootOperationMismatch("purpose"));
    }
    let expected_key_type = match release_root.profile {
        Profile::Strict => RootKeyType::HssL1,
        Profile::Default => RootKeyType::Composite,
    };
    if success.key_type() != expected_key_type {
        return Err(ReleaseMonotonicityError::RootOperationMismatch("keyType"));
    }
    if success.digest48().as_bytes() != digest48 {
        return Err(ReleaseMonotonicityError::RootOperationMismatch("digest"));
    }
    if success.signature() != package.root_signature {
        return Err(ReleaseMonotonicityError::RootOperationMismatch("signature"));
    }
    if success.verification_key() != release_root.public_key {
        return Err(ReleaseMonotonicityError::RootOperationMismatch(
            "verificationKey",
        ));
    }
    if success.one_time_index() != package.q.map(u64::from) {
        return Err(ReleaseMonotonicityError::RootOperationMismatch(
            "oneTimeIndex",
        ));
    }
    Ok(())
}
