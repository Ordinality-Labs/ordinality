//! Sans-I/O hosted-policy adapter boundary (M5-5.2).
//!
//! The hosted service is outside the trust boundary. This module evaluates
//! only typed facts already decoded and cryptographically authenticated by an
//! adapter: exact portable policy bytes, the exact decision frames for one
//! proposal, and the repository/policy/proposal pins they claim. It performs
//! no filesystem, network, clock or process-global access and it never treats
//! a service location as evidence.
//!
//! A valid boundary response is locally complete: the canonical policy bytes
//! and decision frames are inline in the signed portable records. Neither a
//! network call nor a hosted retention service is needed for local acceptance.
//! JSON projections and transport mechanics belong to the adapter crate.

use std::fmt;

use crate::change_proof::{canonical_policy_digest, Digest384};

/// Exact repository-ID length at this boundary.
pub const HOSTED_POLICY_REPOSITORY_LEN: usize = 16;
/// Exact SHA-384 binding-digest length at this boundary.
pub const HOSTED_POLICY_DIGEST_LEN: usize = 48;
/// Maximum branch or target-log name bytes.
pub const MAX_HOSTED_POLICY_TARGET_BYTES: usize = 4_096;
/// Maximum canonical policy bytes accepted through this adapter boundary (the M4 policy-record limit).
pub const MAX_HOSTED_POLICY_BYTES: usize = 262_144;
/// Maximum decision frames in one signed decision record.
pub const MAX_HOSTED_POLICY_DECISION_FRAMES: usize = 256;
/// Maximum bytes in one framed `(rule, decision, reason)` item.
pub const MAX_HOSTED_POLICY_DECISION_FRAME_BYTES: usize = 4_096;
/// Maximum bytes in one decision-frame field.
pub const MAX_HOSTED_POLICY_DECISION_FIELD_BYTES: usize = 4_096;

/// Semantic failure at the hosted-policy boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostedPolicyErrorKind {
    /// Caller-supplied pins or typed facts are outside the boundary shape.
    MalformedInput,
    /// The release does not bind the expected repository, target, policy, epoch or version.
    ReleaseBindingMismatch,
    /// The release policy digest does not match its exact inline policy bytes.
    PolicyDigestMismatch,
    /// The release does not carry the predecessor binding needed for epoch continuity.
    PredecessorBindingMismatch,
    /// The decision does not bind the release and proposal exactly.
    DecisionBindingMismatch,
    /// No machine-readable decision frames were supplied.
    MissingDecisionFrames,
    /// A bounded hosted-policy input exceeds the adapter resource budget.
    ResourceLimit,
    /// A decision frame is not exactly three bounded framed byte strings.
    DecisionFrameMalformed,
    /// The response claims network access is required for local acceptance.
    NetworkRequired,
    /// The response claims hosted retention is required for local acceptance.
    RetentionRequired,
}

impl HostedPolicyErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_HOSTED_POLICY_MALFORMED",
            Self::ReleaseBindingMismatch => "ERR_HOSTED_POLICY_RELEASE_BINDING",
            Self::PolicyDigestMismatch => "ERR_HOSTED_POLICY_DIGEST",
            Self::PredecessorBindingMismatch => "ERR_HOSTED_POLICY_PREDECESSOR",
            Self::DecisionBindingMismatch => "ERR_HOSTED_POLICY_DECISION_BINDING",
            Self::MissingDecisionFrames => "ERR_HOSTED_POLICY_DECISIONS_MISSING",
            Self::ResourceLimit => "ERR_HOSTED_POLICY_RESOURCE_LIMIT",
            Self::DecisionFrameMalformed => "ERR_HOSTED_POLICY_DECISION_FRAME",
            Self::NetworkRequired => "ERR_HOSTED_POLICY_NETWORK_REQUIRED",
            Self::RetentionRequired => "ERR_HOSTED_POLICY_RETENTION_REQUIRED",
        }
    }
}

/// One typed hosted-policy boundary refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyError {
    /// Failure kind.
    pub kind: HostedPolicyErrorKind,
    /// Stable field or frame position useful for diagnostics.
    pub position: &'static str,
}

impl HostedPolicyError {
    fn new(kind: HostedPolicyErrorKind, position: &'static str) -> Self {
        Self { kind, position }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for HostedPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.kind.code(), self.position)
    }
}

impl std::error::Error for HostedPolicyError {}

/// Exact caller-side evaluation pins.
///
/// These pins come from the local proposal/policy evaluation context, never
/// from the hosted response itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostedPolicyExpected<'a> {
    /// Exact repository ID.
    pub repository: [u8; HOSTED_POLICY_REPOSITORY_LEN],
    /// Canonical branch or target-log name bytes.
    pub branch_or_target: &'a [u8],
    /// Exact policy identity.
    pub policy_id: [u8; HOSTED_POLICY_DIGEST_LEN],
    /// Expected policy epoch.
    pub epoch: u64,
    /// Expected policy version.
    pub version: u64,
    /// Canonical domain-separated digest of the exact policy bytes.
    pub policy_digest: [u8; HOSTED_POLICY_DIGEST_LEN],
    /// Canonical digest of the exact proposal under evaluation.
    pub proposal_digest: [u8; HOSTED_POLICY_DIGEST_LEN],
}

/// Typed facts extracted from one authenticated portable policy release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyReleaseFacts {
    /// Repository ID claimed by the signed release.
    pub repository: Vec<u8>,
    /// Branch or target claimed by the signed release.
    pub branch_or_target: Vec<u8>,
    /// Policy identity claimed by the signed release.
    pub policy_id: Vec<u8>,
    /// Policy epoch claimed by the signed release.
    pub epoch: u64,
    /// Policy version claimed by the signed release.
    pub version: u64,
    /// Policy digest claimed by the signed release.
    pub policy_digest: Vec<u8>,
    /// Empty for epoch zero, otherwise the exact predecessor policy digest.
    pub predecessor_policy_digest: Vec<u8>,
    /// Complete inline canonical policy bytes.
    pub policy_bytes: Vec<u8>,
}

/// Typed facts extracted from one authenticated portable policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyDecisionFacts {
    /// Repository ID claimed by the signed decision.
    pub repository: Vec<u8>,
    /// Branch or target claimed by the signed decision.
    pub branch_or_target: Vec<u8>,
    /// Policy identity claimed by the signed decision.
    pub policy_id: Vec<u8>,
    /// Policy epoch claimed by the signed decision.
    pub epoch: u64,
    /// Policy version claimed by the signed decision.
    pub version: u64,
    /// Policy digest claimed by the signed decision.
    pub policy_digest: Vec<u8>,
    /// Proposal digest claimed by the signed decision.
    pub proposal_digest: Vec<u8>,
    /// Canonical exact `(rule, decision, reason)` frames.
    pub decision_frames: Vec<Vec<u8>>,
}

/// Accepted locally complete policy evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPolicyBoundaryAcceptance {
    /// Recomputed canonical digest of the inline policy bytes.
    pub policy_digest: Digest384,
    /// Exact proposal digest bound by the signed decision.
    pub proposal_digest: Digest384,
    /// Number of exact machine-readable decision frames.
    pub decision_frame_count: usize,
    /// Length of the inline portable policy bytes.
    pub policy_byte_len: usize,
}

impl HostedPolicyBoundaryAcceptance {
    /// Whether the accepted evidence is sufficient without a network call.
    /// This is constant by construction for this boundary.
    pub const fn network_required(&self) -> bool {
        false
    }

    /// Whether the accepted evidence requires a hosted retention service.
    /// This is constant by construction for this boundary.
    pub const fn retention_service_required(&self) -> bool {
        false
    }
}

fn malformed(position: &'static str) -> HostedPolicyError {
    HostedPolicyError::new(HostedPolicyErrorKind::MalformedInput, position)
}

fn valid_expected(expected: &HostedPolicyExpected<'_>) -> bool {
    !expected.branch_or_target.is_empty()
        && expected.branch_or_target.len() <= MAX_HOSTED_POLICY_TARGET_BYTES
}

fn release_binds_expected(
    expected: &HostedPolicyExpected<'_>,
    release: &HostedPolicyReleaseFacts,
) -> bool {
    release.repository == expected.repository.as_slice()
        && release.branch_or_target == expected.branch_or_target
        && release.policy_id == expected.policy_id.as_slice()
        && release.epoch == expected.epoch
        && release.version == expected.version
}

fn decision_binds_release(
    decision: &HostedPolicyDecisionFacts,
    release: &HostedPolicyReleaseFacts,
) -> bool {
    decision.repository == release.repository
        && decision.branch_or_target == release.branch_or_target
        && decision.policy_id == release.policy_id
        && decision.epoch == release.epoch
        && decision.version == release.version
        && decision.policy_digest == release.policy_digest
}

fn read_u32(frame: &[u8], position: usize) -> Result<(u32, usize), HostedPolicyError> {
    let end = position
        .checked_add(4)
        .ok_or_else(|| malformed("decision frame length"))?;
    let bytes = frame
        .get(position..end)
        .ok_or_else(|| malformed("decision frame length"))?;
    let mut array = [0u8; 4];
    array.copy_from_slice(bytes);
    Ok((u32::from_be_bytes(array), end))
}

/// Validates one canonical frame of exactly three non-empty bounded byte
/// strings: rule, decision and reason. Rule and decision are non-empty;
/// reason may be empty. This is structural validation only;
/// policy semantics remain with the local evaluator.
pub fn validate_decision_frame(frame: &[u8]) -> Result<(), HostedPolicyError> {
    if frame.is_empty() || frame.len() > MAX_HOSTED_POLICY_DECISION_FRAME_BYTES {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame length",
        ));
    }
    let (count, mut position) = read_u32(frame, 0)?;
    if count != 3 {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame item count",
        ));
    }
    for item_index in 0..3 {
        let (len, after_len) = read_u32(frame, position)?;
        let len = usize::try_from(len).map_err(|_| malformed("decision frame item length"))?;
        if (len == 0 && item_index != 2) || len > MAX_HOSTED_POLICY_DECISION_FIELD_BYTES {
            return Err(HostedPolicyError::new(
                HostedPolicyErrorKind::DecisionFrameMalformed,
                match item_index {
                    0 => "rule",
                    1 => "decision",
                    _ => "reason",
                },
            ));
        }
        let end = after_len
            .checked_add(len)
            .ok_or_else(|| malformed("decision frame item length"))?;
        if frame.get(after_len..end).is_none() {
            return Err(HostedPolicyError::new(
                HostedPolicyErrorKind::DecisionFrameMalformed,
                "decision frame item bytes",
            ));
        }
        position = end;
    }
    if position != frame.len() {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame trailing bytes",
        ));
    }
    Ok(())
}

/// Evaluates authenticated hosted-policy facts against exact local pins.
///
/// The caller must already have verified the portable record signatures and
/// authorized their signer. This function deliberately has no key type, clock,
/// time source, filesystem path, network client or retention handle. The
/// `network_required` and `retention_required` booleans are explicit transport
/// assertions projected by the adapter; either being true is a refusal even
/// though the inline bytes would otherwise be complete.
pub fn evaluate_hosted_policy_boundary(
    expected: &HostedPolicyExpected<'_>,
    release: &HostedPolicyReleaseFacts,
    decision: &HostedPolicyDecisionFacts,
    network_required: bool,
    retention_required: bool,
) -> Result<HostedPolicyBoundaryAcceptance, HostedPolicyError> {
    if !valid_expected(expected) {
        return Err(malformed("expected policy pins"));
    }
    if release.policy_bytes.is_empty() {
        return Err(malformed("policy bytes"));
    }
    if release.policy_bytes.len() > MAX_HOSTED_POLICY_BYTES {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ResourceLimit,
            "policy bytes",
        ));
    }
    if release.policy_digest.len() != HOSTED_POLICY_DIGEST_LEN {
        return Err(malformed("policy digest"));
    }
    let predecessor_valid = if release.epoch == 0 {
        release.predecessor_policy_digest.is_empty()
    } else {
        release.predecessor_policy_digest.len() == HOSTED_POLICY_DIGEST_LEN
    };
    if !predecessor_valid {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::PredecessorBindingMismatch,
            "predecessor policy digest",
        ));
    }
    if !release_binds_expected(expected, release) {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ReleaseBindingMismatch,
            "signed policy release",
        ));
    }
    let computed_policy_digest = canonical_policy_digest(&release.policy_bytes);
    if release.policy_digest != computed_policy_digest {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::PolicyDigestMismatch,
            "policy digest",
        ));
    }
    if computed_policy_digest != expected.policy_digest {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ReleaseBindingMismatch,
            "policy digest",
        ));
    }
    if !decision_binds_release(decision, release)
        || decision.proposal_digest != expected.proposal_digest.as_slice()
    {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionBindingMismatch,
            "signed policy decision",
        ));
    }
    if decision.decision_frames.is_empty() {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::MissingDecisionFrames,
            "decision frames",
        ));
    }
    if decision.decision_frames.len() > MAX_HOSTED_POLICY_DECISION_FRAMES {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::ResourceLimit,
            "decision frames",
        ));
    }
    if decision
        .decision_frames
        .iter()
        .zip(decision.decision_frames.iter().skip(1))
        .any(|(prior, next)| prior >= next)
    {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::DecisionFrameMalformed,
            "decision frame order",
        ));
    }
    for frame in &decision.decision_frames {
        validate_decision_frame(frame)?;
    }
    if network_required {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::NetworkRequired,
            "local acceptance",
        ));
    }
    if retention_required {
        return Err(HostedPolicyError::new(
            HostedPolicyErrorKind::RetentionRequired,
            "local acceptance",
        ));
    }

    let mut proposal_digest = [0u8; HOSTED_POLICY_DIGEST_LEN];
    proposal_digest.copy_from_slice(&decision.proposal_digest);
    Ok(HostedPolicyBoundaryAcceptance {
        policy_digest: computed_policy_digest,
        proposal_digest,
        decision_frame_count: decision.decision_frames.len(),
        policy_byte_len: release.policy_bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(rule: &[u8], decision: &[u8], reason: &[u8]) -> Vec<u8> {
        let mut out = 3u32.to_be_bytes().to_vec();
        for item in [rule, decision, reason] {
            out.extend_from_slice(&u32::try_from(item.len()).unwrap().to_be_bytes());
            out.extend_from_slice(item);
        }
        out
    }

    fn fixture() -> (
        HostedPolicyExpected<'static>,
        HostedPolicyReleaseFacts,
        HostedPolicyDecisionFacts,
    ) {
        let policy_bytes = b"portable policy bytes".to_vec();
        let digest = canonical_policy_digest(&policy_bytes);
        let expected = HostedPolicyExpected {
            repository: [7; 16],
            branch_or_target: b"refs/heads/main",
            policy_id: [8; 48],
            epoch: 1,
            version: 3,
            policy_digest: digest,
            proposal_digest: [5; 48],
        };
        let release = HostedPolicyReleaseFacts {
            repository: vec![7; 16],
            branch_or_target: b"refs/heads/main".to_vec(),
            policy_id: vec![8; 48],
            epoch: 1,
            version: 3,
            policy_digest: digest.to_vec(),
            predecessor_policy_digest: vec![6; 48],
            policy_bytes,
        };
        let decision = HostedPolicyDecisionFacts {
            repository: vec![7; 16],
            branch_or_target: b"refs/heads/main".to_vec(),
            policy_id: vec![8; 48],
            epoch: 1,
            version: 3,
            policy_digest: digest.to_vec(),
            proposal_digest: vec![5; 48],
            decision_frames: vec![frame(b"path-scope", b"allow", b"within scope")],
        };
        (expected, release, decision)
    }

    #[test]
    fn positive_boundary_is_locally_complete() {
        let (expected, release, decision) = fixture();
        let accepted =
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false).unwrap();
        assert_eq!(accepted.decision_frame_count, 1);
        assert!(!accepted.network_required());
        assert!(!accepted.retention_service_required());
    }

    #[test]
    fn epoch_zero_version_zero_boundary_is_accepted() {
        let (mut expected, mut release, mut decision) = fixture();
        expected.epoch = 0;
        expected.version = 0;
        release.epoch = 0;
        release.version = 0;
        release.predecessor_policy_digest.clear();
        decision.epoch = 0;
        decision.version = 0;
        assert!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false).is_ok()
        );
    }

    #[test]
    fn digest_and_binding_mutants_are_refused() {
        let (expected, release, decision) = fixture();
        let mut bad_release = release.clone();
        bad_release.policy_digest[0] ^= 1;
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &bad_release, &decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::PolicyDigestMismatch
        );

        let mut bad_decision = decision.clone();
        bad_decision.epoch = 2;
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &bad_decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::DecisionBindingMismatch
        );
    }

    #[test]
    fn network_or_retention_requirement_is_refused() {
        let (expected, release, decision) = fixture();
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, true, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::NetworkRequired
        );
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, true)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::RetentionRequired
        );
    }

    #[test]
    fn malformed_frame_shape_is_refused() {
        assert!(validate_decision_frame(&[]).is_err());
        assert!(validate_decision_frame(&2u32.to_be_bytes()).is_err());
        let mut trailing = frame(b"rule", b"allow", b"reason");
        trailing.push(0);
        assert!(validate_decision_frame(&trailing).is_err());

        let (expected, release, mut decision) = fixture();
        let repeated = decision.decision_frames[0].clone();
        decision.decision_frames.push(repeated);
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::DecisionFrameMalformed
        );

        decision.decision_frames = vec![
            frame(b"automated-actor-warrant", b"allow", b"warrant present"),
            frame(b"path-scope", b"allow", b"within scope"),
        ];
        assert_eq!(
            evaluate_hosted_policy_boundary(&expected, &release, &decision, false, false)
                .unwrap_err()
                .kind,
            HostedPolicyErrorKind::DecisionFrameMalformed
        );
    }
}
