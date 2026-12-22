//! Quarantine-trigger evaluation over the actual merged delta (task 2.12).
//!
//! This module is deliberately sans-I/O. It composes the hard-authorization
//! evaluator with server-produced detector facts; it does not scan bytes,
//! verify signatures, compute hashes, admit companion records, or trust a
//! candidate's evidence claims. The caller must supply the exact signed prior
//! policy, the server-recomputed merged delta, and detector evidence already
//! decoded and authenticated by the server pipeline.
//!
//! The composition is fail-closed:
//!
//! - mass-delete, protected-path, CI-path and rewrite rules are evaluated by
//!   hard authorization against both rename endpoints and actual object kinds;
//! - every required detector binding in the signed policy must be covered by
//!   exactly one canonical scan result for the exact candidate, scope, engine
//!   and authorized rule manifest;
//! - verdict `unknown`, skipped bytes, incomplete logical-byte coverage, a
//!   disabled or uncalibrated detector, or absent evidence is missing required
//!   evidence. It is held when the policy has a missing-evidence hold and is
//!   otherwise refused;
//! - a tier-1 finding is quarantine evidence even when the scan later became
//!   unknown. Every such finding must be covered by a policy secret hold or
//!   the write is refused;
//! - a detector provider with signing capability, live verification, or a
//!   candidate-controlled suppression that was actually applied invalidates
//!   the run rather than making it clean; and
//! - inline client-supplied receipts, hold records, scan results, clean
//!   claims or scanner-control fields are never a bypass.
//!
//! Error positions are zero-based evidence, finding, inline-item or delta
//! indexes. Error text carries no path, secret, key or account bytes.

use std::collections::BTreeSet;
use std::fmt;

use crate::detector_provider_adapter::ActualUseFact;
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_identity::hard_authorization::{
    evaluate_land_authorization_with_evaluated_detectors, validate_delta, AuthorizationError,
    HoldTrigger, LandAuthorizationInput, PolicyDecision,
};
use pqvcs_server_ops::rule_manifest::{RuleManifest, RuleTier};
use pqvcs_server_ops::scan_evidence::{FindingTier, ScanEvidence, Verdict};
use pqvcs_server_ops::scan_input::MAX_LOGICAL_BYTES;
use pqvcs_wire::policy::{Policy, Rule};

/// A candidate-inline item that can never participate in the server decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InlineBypassKind {
    /// A client-supplied `policyreceipt/v1` or inline duplicate decision.
    PolicyReceipt,
    /// A client-supplied `holdsubject/v1`.
    HoldSubject,
    /// A client-supplied `holdapproval/v1` or standalone vote.
    HoldApproval,
    /// A client-supplied `scanevidence/v1` record.
    ScanEvidence,
    /// An untyped candidate claim that scanning passed or content is clean.
    ScanCleanClaim,
    /// A candidate-controlled scanner selection, skip or suppression field.
    ScannerControl,
}

/// Server-supplied detector evidence for one scan run.
///
/// `manifest_digest` is the caller-computed SHA-384 of the exact canonical
/// `rulemanifest/v1` payload. The core intentionally computes no hash. The
/// capability/calibration booleans are server facts, not candidate claims:
/// they mean a signed capability/promotion gate enabled this exact detector
/// configuration. The three negative provider facts are hard invalidating
/// facts when true; absence of the facts must be established by the server
/// adapter before it supplies the evidence.
#[derive(Debug, Clone, Copy)]
pub struct DetectorEvidence<'a> {
    /// Decoded scan output.
    pub scan: &'a ScanEvidence,
    /// Decoded rule manifest named by the scan output.
    pub manifest: &'a RuleManifest,
    /// SHA-384 of the exact canonical manifest payload bytes.
    pub manifest_digest: [u8; 48],
    /// Whether the signed capability manifest enables this detector format.
    pub capability_enabled: bool,
    /// Whether this exact engine/ruleset passed the recorded promotion gate.
    pub calibrated: bool,
    /// Whether the detector provider had any signing capability.
    pub provider_has_signing_capability: bool,
    /// Whether live credential verification was used.
    pub live_verification_used: ActualUseFact,
    /// Whether candidate-controlled inline suppression was applied.
    pub inline_suppression_applied: ActualUseFact,
    /// Whether server-side input preparation validated exact logical
    /// reconstruction, declared binary/UTF-16 coverage, and the bounded
    /// window/overlap plan for this candidate.
    pub bounded_input_validated: bool,
    /// Logical input bytes the server reconstructed for this exact candidate.
    pub expected_logical_bytes: u64,
}

/// Coarse status of detector evidence after validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScanStatus {
    /// The active signed policy has no detector binding.
    NotRequired,
    /// Every required detector completed with no findings.
    Clean,
    /// At least one tier-1 finding is present.
    Tier1Secret,
    /// Scanning completed with advisory tier-2 findings only.
    AdvisoryOnly,
    /// Required scan evidence is absent, unknown or incomplete.
    MissingEvidence,
}

/// Validated outcome for one policy detector binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorReport {
    /// Zero-based policy rule index of the detector binding.
    pub rule_index: usize,
    /// Required engine digest.
    pub engine: [u8; 48],
    /// Required authorized rule-manifest digest.
    pub rule_set: [u8; 48],
    /// Whether evidence occupied this binding.
    pub evidence_present: bool,
    /// The bounded verdict when evidence was present.
    pub verdict: Option<Verdict>,
    /// Whether this binding is missing required evidence.
    pub missing_evidence: bool,
    /// Actual post-image paths with tier-1 findings, sorted and unique.
    pub tier1_paths: Vec<Vec<u8>>,
    /// Number of tier-2 advisory findings.
    pub advisory_findings: usize,
}

/// Detector validation summary. It contains identifiers, digests, counts and
/// paths only; scan findings never carry raw secret bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// Overall status.
    pub status: ScanStatus,
    /// One report for each detector binding in policy order.
    pub detectors: Vec<DetectorReport>,
    /// Union of tier-1 finding paths across detectors.
    pub tier1_paths: Vec<Vec<u8>>,
    /// Whether any required detector evidence is missing or incomplete.
    pub missing_evidence: bool,
}

/// Successful quarantine-trigger evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineReport {
    /// Hard-authorization decision over the derived actual delta.
    pub decision: PolicyDecision,
    /// Detector scan status.
    pub scan: ScanReport,
}

/// Why trigger evaluation refused before or after hard authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TriggerErrorKind {
    /// The candidate carried inline decision/scan material or scanner control.
    InlineBypass,
    /// More than one evidence item claimed the same policy detector binding.
    DuplicateDetectorEvidence,
    /// Evidence was not canonical, not ruled by its manifest, or exceeded the
    /// supported overlap span.
    InvalidScanEvidence,
    /// Evidence named the wrong scope, candidate, manifest, detector binding
    /// or a path outside the actual post-image delta.
    ScanScopeMismatch,
    /// The detector provider had signing capability.
    DetectorProviderHadSigningCapability,
    /// Live credential verification was used.
    LiveVerificationUsed,
    /// A failed scan could not establish whether live credential verification was used.
    LiveVerificationNotEstablished,
    /// Candidate-controlled suppression was applied by the scanner.
    InlineSuppressionApplied,
    /// A failed scan could not establish whether candidate-controlled suppression was applied.
    InlineSuppressionNotEstablished,
    /// A tier-1 hit was not covered by a policy secret hold.
    SecretNotHeld,
    /// Missing required evidence had no missing-evidence hold to open.
    MissingRequiredEvidence,
}

impl TriggerErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InlineBypass => "ERR_QUARANTINE_INLINE_BYPASS",
            Self::DuplicateDetectorEvidence => "ERR_QUARANTINE_DUPLICATE_DETECTOR_EVIDENCE",
            Self::InvalidScanEvidence => "ERR_QUARANTINE_INVALID_SCAN_EVIDENCE",
            Self::ScanScopeMismatch => "ERR_QUARANTINE_SCAN_SCOPE_MISMATCH",
            Self::DetectorProviderHadSigningCapability => {
                "ERR_QUARANTINE_DETECTOR_PROVIDER_SIGNING_CAPABILITY"
            }
            Self::LiveVerificationUsed => "ERR_QUARANTINE_LIVE_VERIFICATION_USED",
            Self::LiveVerificationNotEstablished => {
                "ERR_QUARANTINE_LIVE_VERIFICATION_NOT_ESTABLISHED"
            }
            Self::InlineSuppressionApplied => "ERR_QUARANTINE_INLINE_SUPPRESSION_APPLIED",
            Self::InlineSuppressionNotEstablished => {
                "ERR_QUARANTINE_INLINE_SUPPRESSION_NOT_ESTABLISHED"
            }
            Self::SecretNotHeld => "ERR_QUARANTINE_SECRET_NOT_HELD",
            Self::MissingRequiredEvidence => "ERR_QUARANTINE_MISSING_REQUIRED_EVIDENCE",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::InvalidScanEvidence | Self::DuplicateDetectorEvidence => ErrorClass::InvalidInput,
            Self::ScanScopeMismatch => ErrorClass::Conflict,
            Self::InlineBypass
            | Self::DetectorProviderHadSigningCapability
            | Self::LiveVerificationUsed
            | Self::LiveVerificationNotEstablished
            | Self::InlineSuppressionApplied
            | Self::InlineSuppressionNotEstablished
            | Self::SecretNotHeld
            | Self::MissingRequiredEvidence => ErrorClass::Policy,
        }
    }
}

/// Exact trigger-evaluation refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TriggerError {
    kind: TriggerErrorKind,
    position: usize,
}

impl TriggerError {
    const fn new(kind: TriggerErrorKind, position: usize) -> Self {
        Self { kind, position }
    }

    /// Refusal kind.
    pub const fn kind(self) -> TriggerErrorKind {
        self.kind
    }

    /// Zero-based item relevant to the refusal.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        self.kind.class()
    }
}

impl fmt::Display for TriggerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at item {}", self.code(), self.position)
    }
}

impl std::error::Error for TriggerError {}

/// Error returned by quarantine-trigger evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum QuarantineError {
    /// Detector/trigger composition refusal.
    Trigger(TriggerError),
    /// Hard-authorization refusal after the delta facts were derived.
    Authorization(AuthorizationError),
}

impl QuarantineError {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Trigger(error) => error.code(),
            Self::Authorization(error) => error.code(),
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::Trigger(error) => error.class(),
            Self::Authorization(error) => error.class(),
        }
    }
}

impl fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Trigger(error) => error.fmt(f),
            Self::Authorization(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for QuarantineError {}

impl From<AuthorizationError> for QuarantineError {
    fn from(error: AuthorizationError) -> Self {
        Self::Authorization(error)
    }
}

impl From<TriggerError> for QuarantineError {
    fn from(error: TriggerError) -> Self {
        Self::Trigger(error)
    }
}

/// Evaluation input. Every reference names server-authenticated pre-state or
/// pipeline data; no field is a candidate claim of authority.
#[derive(Debug, Clone)]
pub struct QuarantineInput<'a> {
    /// Land authorization input whose delta is the server-recomputed actual delta.
    pub land: LandAuthorizationInput<'a>,
    /// Exact signed candidate payload ID being evaluated.
    pub candidate: TypedId,
    /// Exact scan-evidence context expected for this evaluation.
    pub scan_context: Ctx,
    /// Inline items found in the candidate envelope. Their indexes are the
    /// adapter's zero-based candidate-item indexes.
    pub inline_items: &'a [InlineBypassKind],
    /// Server-side detector evidence items.
    pub detector_evidence: &'a [DetectorEvidence<'a>],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DetectorBinding {
    rule_index: usize,
    engine: [u8; 48],
    rule_set: [u8; 48],
}

fn detector_bindings(policy: &Policy) -> Vec<DetectorBinding> {
    let mut out = Vec::new();
    for (rule_index, rule) in policy.rules.iter().enumerate() {
        if let Rule::Detector { engine, rule_set } = rule {
            out.push(DetectorBinding {
                rule_index,
                engine: *engine,
                rule_set: *rule_set,
            });
        }
    }
    out
}

fn canonical_scan(scan: &ScanEvidence) -> bool {
    scan.encode()
        .ok()
        .and_then(|bytes| ScanEvidence::decode(&bytes).ok())
        .is_some_and(|decoded| decoded == *scan)
}

fn canonical_manifest(manifest: &RuleManifest) -> bool {
    manifest
        .encode()
        .ok()
        .and_then(|bytes| RuleManifest::decode(&bytes).ok())
        .is_some_and(|decoded| decoded == *manifest)
}

fn validate_carriers(evidence: &DetectorEvidence<'_>, index: usize) -> Result<(), TriggerError> {
    if !canonical_scan(evidence.scan)
        || !canonical_manifest(evidence.manifest)
        || evidence.manifest.rules.is_empty()
    {
        return Err(TriggerError::new(
            TriggerErrorKind::InvalidScanEvidence,
            index,
        ));
    }
    Ok(())
}

fn bind_evidence<'a>(
    bindings: &[DetectorBinding],
    evidence_items: &'a [DetectorEvidence<'a>],
) -> Result<Vec<Option<(usize, &'a DetectorEvidence<'a>)>>, TriggerError> {
    let mut slots: Vec<Option<(usize, &DetectorEvidence<'_>)>> = vec![None; bindings.len()];
    for (evidence_index, evidence) in evidence_items.iter().enumerate() {
        validate_carriers(evidence, evidence_index)?;
        let matching = bindings.iter().position(|binding| {
            binding.engine == evidence.manifest.engine_digest
                && binding.rule_set == evidence.manifest_digest
        });
        let Some(binding_index) = matching else {
            return Err(TriggerError::new(
                TriggerErrorKind::ScanScopeMismatch,
                evidence_index,
            ));
        };
        if slots.get(binding_index).is_some_and(|slot| slot.is_some()) {
            return Err(TriggerError::new(
                TriggerErrorKind::DuplicateDetectorEvidence,
                evidence_index,
            ));
        }
        if let Some(slot) = slots.get_mut(binding_index) {
            *slot = Some((evidence_index, evidence));
        }
    }
    Ok(slots)
}

fn validate_evidence_scope(
    evidence: &DetectorEvidence<'_>,
    input: &QuarantineInput<'_>,
    evidence_index: usize,
) -> Result<(), TriggerError> {
    let scan = evidence.scan;
    if scan.ctx != input.scan_context || scan.candidate != input.candidate {
        return Err(TriggerError::new(
            TriggerErrorKind::ScanScopeMismatch,
            evidence_index,
        ));
    }
    if scan.rule_manifest.alg != HashAlg::Sha384
        || scan.rule_manifest.digest.as_slice() != evidence.manifest_digest
    {
        return Err(TriggerError::new(
            TriggerErrorKind::ScanScopeMismatch,
            evidence_index,
        ));
    }
    if evidence.provider_has_signing_capability {
        return Err(TriggerError::new(
            TriggerErrorKind::DetectorProviderHadSigningCapability,
            evidence_index,
        ));
    }
    match evidence.live_verification_used {
        ActualUseFact::ConfirmedPresent => {
            return Err(TriggerError::new(
                TriggerErrorKind::LiveVerificationUsed,
                evidence_index,
            ));
        }
        ActualUseFact::Unestablished => {
            return Err(TriggerError::new(
                TriggerErrorKind::LiveVerificationNotEstablished,
                evidence_index,
            ));
        }
        ActualUseFact::ConfirmedAbsent => {}
    }
    match evidence.inline_suppression_applied {
        ActualUseFact::ConfirmedPresent => {
            return Err(TriggerError::new(
                TriggerErrorKind::InlineSuppressionApplied,
                evidence_index,
            ));
        }
        ActualUseFact::Unestablished => {
            return Err(TriggerError::new(
                TriggerErrorKind::InlineSuppressionNotEstablished,
                evidence_index,
            ));
        }
        ActualUseFact::ConfirmedAbsent => {}
    }
    Ok(())
}

fn validate_findings(
    evidence: &DetectorEvidence<'_>,
    post_image_paths: &BTreeSet<Vec<u8>>,
) -> Result<(BTreeSet<Vec<u8>>, usize), TriggerError> {
    let mut tier1_paths = BTreeSet::new();
    let mut advisory = 0usize;
    for (finding_index, finding) in evidence.scan.findings.iter().enumerate() {
        let rule = evidence
            .manifest
            .rules
            .iter()
            .find(|rule| rule.rule_id == finding.rule_id);
        let Some(rule) = rule else {
            return Err(TriggerError::new(
                TriggerErrorKind::InvalidScanEvidence,
                finding_index,
            ));
        };
        let tier_matches = matches!(
            (rule.tier, finding.tier),
            (RuleTier::Quarantine, FindingTier::Tier1) | (RuleTier::Advisory, FindingTier::Tier2)
        );
        if !tier_matches {
            return Err(TriggerError::new(
                TriggerErrorKind::InvalidScanEvidence,
                finding_index,
            ));
        }
        if !post_image_paths.contains(&finding.path) {
            return Err(TriggerError::new(
                TriggerErrorKind::ScanScopeMismatch,
                finding_index,
            ));
        }
        let span = finding.end_offset.saturating_sub(finding.start_offset);
        if span > evidence.manifest.overlap_bytes {
            return Err(TriggerError::new(
                TriggerErrorKind::InvalidScanEvidence,
                finding_index,
            ));
        }
        match finding.tier {
            FindingTier::Tier1 => {
                tier1_paths.insert(finding.path.clone());
            }
            FindingTier::Tier2 => advisory = advisory.saturating_add(1),
        }
    }
    Ok((tier1_paths, advisory))
}

fn evaluate_one_detector(
    binding: DetectorBinding,
    evidence: Option<&DetectorEvidence<'_>>,
    input: &QuarantineInput<'_>,
    post_image_paths: &BTreeSet<Vec<u8>>,
    evidence_index: usize,
) -> Result<DetectorReport, TriggerError> {
    let Some(evidence) = evidence else {
        return Ok(DetectorReport {
            rule_index: binding.rule_index,
            engine: binding.engine,
            rule_set: binding.rule_set,
            evidence_present: false,
            verdict: None,
            missing_evidence: true,
            tier1_paths: Vec::new(),
            advisory_findings: 0,
        });
    };
    validate_evidence_scope(evidence, input, evidence_index)?;
    let (tier1_set, advisory) = validate_findings(evidence, post_image_paths)?;
    let max_logical_bytes = u64::try_from(MAX_LOGICAL_BYTES).unwrap_or(u64::MAX);
    let missing = !evidence.capability_enabled
        || !evidence.calibrated
        || !evidence.bounded_input_validated
        || evidence.manifest.overlap_bytes == 0
        || evidence.expected_logical_bytes > max_logical_bytes
        || evidence.scan.verdict == Verdict::Unknown
        || evidence.scan.skipped_bytes != 0
        || evidence.scan.scanned_bytes != evidence.expected_logical_bytes;
    Ok(DetectorReport {
        rule_index: binding.rule_index,
        engine: binding.engine,
        rule_set: binding.rule_set,
        evidence_present: true,
        verdict: Some(evidence.scan.verdict),
        missing_evidence: missing,
        tier1_paths: tier1_set.into_iter().collect(),
        advisory_findings: advisory,
    })
}

fn evaluate_scan(input: &QuarantineInput<'_>) -> Result<ScanReport, TriggerError> {
    if input.scan_context.domain != input.land.scope.domain
        || input.scan_context.repo != input.land.scope.repo
        || input.scan_context.policy_epoch != input.land.scope.epoch
    {
        return Err(TriggerError::new(TriggerErrorKind::ScanScopeMismatch, 0));
    }
    let bindings = detector_bindings(input.land.policy);
    if bindings.is_empty() {
        if input.detector_evidence.is_empty() {
            return Ok(ScanReport {
                status: ScanStatus::NotRequired,
                detectors: Vec::new(),
                tier1_paths: Vec::new(),
                missing_evidence: false,
            });
        }
        return Err(TriggerError::new(TriggerErrorKind::ScanScopeMismatch, 0));
    }
    let slots = bind_evidence(&bindings, input.detector_evidence)?;
    let mut post_image_paths = BTreeSet::new();
    for entry in &input.land.delta.entries {
        if !matches!(
            entry.after_kind,
            pqvcs_server_identity::hard_authorization::TreeObjectKind::Absent
        ) {
            post_image_paths.insert(entry.path.clone());
        }
    }
    let mut detectors = Vec::new();
    let mut all_tier1 = BTreeSet::new();
    let mut any_missing = false;
    let mut any_advisory = false;
    let mut expected_logical_bytes: Option<u64> = None;
    for (binding_index, binding) in bindings.iter().copied().enumerate() {
        let selected = slots.get(binding_index).copied().flatten();
        let (evidence, evidence_index) = match selected {
            Some((index, evidence)) => (Some(evidence), index),
            None => (None, 0),
        };
        if let Some(item) = evidence {
            if let Some(expected) = expected_logical_bytes {
                if expected != item.expected_logical_bytes {
                    return Err(TriggerError::new(
                        TriggerErrorKind::ScanScopeMismatch,
                        evidence_index,
                    ));
                }
            } else {
                expected_logical_bytes = Some(item.expected_logical_bytes);
            }
        }
        let report =
            evaluate_one_detector(binding, evidence, input, &post_image_paths, evidence_index)?;
        any_missing |= report.missing_evidence;
        any_advisory |= report.advisory_findings != 0;
        for path in &report.tier1_paths {
            all_tier1.insert(path.clone());
        }
        detectors.push(report);
    }
    let tier1_paths: Vec<Vec<u8>> = all_tier1.into_iter().collect();
    let status = if !tier1_paths.is_empty() {
        ScanStatus::Tier1Secret
    } else if any_missing {
        ScanStatus::MissingEvidence
    } else if any_advisory {
        ScanStatus::AdvisoryOnly
    } else {
        ScanStatus::Clean
    };
    Ok(ScanReport {
        status,
        detectors,
        tier1_paths,
        missing_evidence: any_missing,
    })
}

fn secret_hold_covers(decision: &PolicyDecision, path: &[u8]) -> bool {
    match decision {
        PolicyDecision::Held { requirements, .. } => requirements.iter().any(|requirement| {
            requirement.trigger == HoldTrigger::Secret
                && requirement
                    .matched_paths
                    .iter()
                    .any(|matched| matched.as_slice() == path)
        }),
        PolicyDecision::Allowed { .. } => false,
    }
}

fn missing_evidence_covers_path(decision: &PolicyDecision, path: &[u8]) -> bool {
    match decision {
        PolicyDecision::Held { requirements, .. } => requirements.iter().any(|requirement| {
            requirement.trigger == HoldTrigger::MissingEvidence
                && requirement
                    .matched_paths
                    .iter()
                    .any(|matched| matched.as_slice() == path)
        }),
        PolicyDecision::Allowed { .. } => false,
    }
}

fn missing_evidence_covers_entry(
    decision: &PolicyDecision,
    entry: &pqvcs_server_identity::hard_authorization::TreeDeltaEntry,
) -> bool {
    missing_evidence_covers_path(decision, &entry.path)
        && entry
            .rename_source
            .as_ref()
            .is_none_or(|source| missing_evidence_covers_path(decision, source))
}

/// Evaluates detector evidence and quarantine triggers, then runs hard
/// authorization over the derived delta. The returned `Held` decision is only
/// a trigger decision; opening, releasing, expiring or vetoing the durable
/// hold remains the separate hold-lifecycle boundary.
pub fn evaluate_quarantine_triggers(
    input: QuarantineInput<'_>,
) -> Result<QuarantineReport, QuarantineError> {
    if let Some((index, _)) = input.inline_items.iter().enumerate().next() {
        return Err(TriggerError::new(TriggerErrorKind::InlineBypass, index).into());
    }
    validate_delta(input.land.delta).map_err(QuarantineError::Authorization)?;
    let scan = evaluate_scan(&input).map_err(QuarantineError::Trigger)?;

    let mut derived_delta = input.land.delta.clone();
    for entry in &mut derived_delta.entries {
        if scan.tier1_paths.iter().any(|path| path == &entry.path) {
            entry.tier_a_secret = true;
        }
        if scan.missing_evidence {
            entry.required_evidence_missing = true;
        }
    }
    let land = LandAuthorizationInput {
        prestate: input.land.prestate,
        policy: input.land.policy,
        scope: input.land.scope,
        actor_account: input.land.actor_account,
        actor_key: input.land.actor_key,
        window: input.land.window,
        delta: &derived_delta,
    };
    let decision = evaluate_land_authorization_with_evaluated_detectors(land)
        .map_err(QuarantineError::Authorization)?;

    for (index, entry) in derived_delta.entries.iter().enumerate() {
        if entry.tier_a_secret && !secret_hold_covers(&decision, &entry.path) {
            return Err(TriggerError::new(TriggerErrorKind::SecretNotHeld, index).into());
        }
        if entry.required_evidence_missing && !missing_evidence_covers_entry(&decision, entry) {
            return Err(TriggerError::new(TriggerErrorKind::MissingRequiredEvidence, index).into());
        }
    }
    Ok(QuarantineReport { decision, scan })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::rec_codec::HashAlg;
    use pqvcs_server_identity::governance_test_fixtures as auth;
    use pqvcs_server_identity::hard_authorization::{
        AssuranceLevel, DeltaChange, HoldRequirement, TreeDeltaEntry, TreeObjectKind,
    };
    use pqvcs_server_ops::rule_manifest::RuleEntry;
    use pqvcs_server_ops::scan_evidence::Finding;
    use pqvcs_wire::policy::Rule;

    // Feature: m4-server-core, Property AT-C03/AT-C09: quarantine triggers and no bypass

    const PROPOSER: u8 = 0xac;
    const ENGINE: [u8; 48] = [0x41; 48];
    const MANIFEST_DIGEST: [u8; 48] = [0x52; 48];

    fn typed(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn scan_ctx() -> Ctx {
        Ctx {
            domain: [0xd0; 16],
            journal: [0x10; 16],
            repo: Some([0x20; 16]),
            target_log: [0x20; 16],
            policy_epoch: 3,
        }
    }

    fn detector() -> Rule {
        Rule::Detector {
            engine: ENGINE,
            rule_set: MANIFEST_DIGEST,
        }
    }

    fn manifest() -> RuleManifest {
        RuleManifest {
            engine_id: b"engine-1".to_vec(),
            engine_digest: ENGINE,
            overlap_bytes: 4_096,
            rules: vec![
                RuleEntry {
                    rule_id: b"rule-a".to_vec(),
                    tier: RuleTier::Quarantine,
                    rule_digest: [0x61; 48],
                },
                RuleEntry {
                    rule_id: b"rule-b".to_vec(),
                    tier: RuleTier::Advisory,
                    rule_digest: [0x62; 48],
                },
            ],
        }
    }

    fn finding(tier: FindingTier, path: &[u8]) -> Finding {
        let rule_id = if tier == FindingTier::Tier1 {
            b"rule-a".to_vec()
        } else {
            b"rule-b".to_vec()
        };
        Finding {
            rule_id,
            tier,
            path: path.to_vec(),
            start_offset: 10,
            end_offset: 20,
        }
    }

    fn scan(verdict: Verdict, findings: Vec<Finding>, scanned: u64, skipped: u64) -> ScanEvidence {
        ScanEvidence {
            ctx: scan_ctx(),
            candidate: typed(9),
            rule_manifest: TypedId {
                alg: HashAlg::Sha384,
                digest: MANIFEST_DIGEST.to_vec(),
            },
            verdict,
            scanned_bytes: scanned,
            skipped_bytes: skipped,
            findings,
        }
    }

    fn evidence<'a>(scan: &'a ScanEvidence, manifest: &'a RuleManifest) -> DetectorEvidence<'a> {
        DetectorEvidence {
            scan,
            manifest,
            manifest_digest: MANIFEST_DIGEST,
            capability_enabled: true,
            calibrated: true,
            provider_has_signing_capability: false,
            live_verification_used: ActualUseFact::ConfirmedAbsent,
            inline_suppression_applied: ActualUseFact::ConfirmedAbsent,
            bounded_input_validated: true,
            expected_logical_bytes: 100,
        }
    }

    fn policy(rules: Vec<Rule>) -> pqvcs_wire::policy::Policy {
        auth::policy_with_rules(3, rules)
    }

    fn base_rules() -> Vec<Rule> {
        vec![auth::grant(PROPOSER, b"**", 1), auth::merge(b"**", 1)]
    }

    fn evaluate<'a>(
        policy: &'a pqvcs_wire::policy::Policy,
        delta: &'a pqvcs_server_identity::hard_authorization::TreeDelta,
        evidence_items: &'a [DetectorEvidence<'a>],
    ) -> Result<QuarantineReport, QuarantineError> {
        let prestate = auth::prestate();
        let input = QuarantineInput {
            land: auth::land_input(&prestate, policy, delta),
            candidate: typed(9),
            scan_context: scan_ctx(),
            inline_items: &[],
            detector_evidence: evidence_items,
        };
        evaluate_quarantine_triggers(input)
    }

    fn good_delta() -> pqvcs_server_identity::hard_authorization::TreeDelta {
        auth::delta(vec![auth::entry(b"src/lib.rs")])
    }

    fn ev<'a>(scan: &'a ScanEvidence, manifest: &'a RuleManifest) -> DetectorEvidence<'a> {
        evidence(scan, manifest)
    }

    fn trigger_error(
        result: Result<QuarantineReport, QuarantineError>,
    ) -> (TriggerErrorKind, usize) {
        match result {
            Err(QuarantineError::Trigger(error)) => (error.kind(), error.position()),
            other => panic!("expected trigger error, got {other:?}"),
        }
    }

    #[test]
    fn positive_clean_scan_and_no_trigger_allows() {
        let manifest = manifest();
        let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        let evidence_items = [ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &evidence_items).expect("clean scan passes");
        assert_eq!(report.scan.status, ScanStatus::Clean);
        assert!(!report.scan.missing_evidence);
        assert!(matches!(report.decision, PolicyDecision::Allowed { .. }));
    }

    #[test]
    fn positive_advisory_scan_is_not_quarantine() {
        let manifest = manifest();
        let scan = scan(
            Verdict::HitTier2Only,
            vec![finding(FindingTier::Tier2, b"src/lib.rs")],
            100,
            0,
        );
        let evidence_items = [ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &evidence_items).expect("advisory evidence");
        assert_eq!(report.scan.status, ScanStatus::AdvisoryOnly);
        assert_eq!(report.scan.detectors[0].advisory_findings, 1);
        assert!(matches!(report.decision, PolicyDecision::Allowed { .. }));
    }

    #[test]
    fn positive_mass_delete_protected_ci_and_rewrite_triggers_hold() {
        for (trigger, paths, mutate) in [
            (1u64, vec![b"src/a".as_slice(), b"src/b".as_slice()], 0u8),
            (2, vec![b"src/lib.rs".as_slice()], 1),
            (3, vec![b"src/lib.rs".as_slice()], 1),
            (4, vec![b"src/lib.rs".as_slice()], 2),
        ] {
            let parameter = if trigger == 1 { 2 } else { 0 };
            let mut rules = base_rules();
            rules.push(auth::hold(trigger, b"src/**", parameter));
            let policy = policy(rules);
            let entries: Vec<TreeDeltaEntry> = if trigger == 1 {
                paths.iter().map(|path| auth::delete_entry(path)).collect()
            } else {
                let mut entry = auth::entry(paths[0]);
                entry.rewrite = mutate == 2;
                vec![entry]
            };
            let delta = auth::delta(entries);
            let report = evaluate(&policy, &delta, &[]).expect("trigger evaluates");
            let PolicyDecision::Held {
                reason,
                requirements,
                ..
            } = report.decision
            else {
                panic!("expected hold for trigger {trigger}");
            };
            assert_eq!(reason, HoldTrigger::from_u64(trigger).unwrap());
            assert_eq!(requirements.len(), 1);
        }
    }

    #[test]
    fn positive_tier1_hit_is_held_by_secret_rule() {
        let manifest = manifest();
        let scan = scan(
            Verdict::HitTier1,
            vec![finding(FindingTier::Tier1, b"src/lib.rs")],
            100,
            0,
        );
        let evidence_items = [ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(auth::hold(5, b"src/**", 0));
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &evidence_items).expect("secret is held");
        assert_eq!(report.scan.status, ScanStatus::Tier1Secret);
        let PolicyDecision::Held { requirements, .. } = report.decision else {
            panic!("expected secret hold");
        };
        assert!(requirements.iter().any(|requirement: &HoldRequirement| {
            requirement.trigger == HoldTrigger::Secret
                && requirement.matched_paths == vec![b"src/lib.rs".to_vec()]
        }));
    }

    #[test]
    fn conjunctive_detector_bindings_each_require_matching_evidence() {
        const ENGINE2: [u8; 48] = [0x42; 48];
        const MANIFEST2_DIGEST: [u8; 48] = [0x53; 48];
        let manifest1 = manifest();
        let mut manifest2 = manifest();
        manifest2.engine_digest = ENGINE2;
        let scan1 = scan(Verdict::Clean, Vec::new(), 100, 0);
        let mut scan2 = scan(Verdict::Clean, Vec::new(), 100, 0);
        scan2.rule_manifest.digest = MANIFEST2_DIGEST.to_vec();
        let mut item2 = ev(&scan2, &manifest2);
        item2.manifest_digest = MANIFEST2_DIGEST;
        let evidence_items = [ev(&scan1, &manifest1), item2];
        let mut rules = base_rules();
        rules.push(detector());
        rules.push(Rule::Detector {
            engine: ENGINE2,
            rule_set: MANIFEST2_DIGEST,
        });
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &evidence_items).expect("both detectors pass");
        assert_eq!(report.scan.status, ScanStatus::Clean);
        assert_eq!(report.scan.detectors.len(), 2);
        assert!(matches!(report.decision, PolicyDecision::Allowed { .. }));

        let missing_one = [ev(&scan1, &manifest1)];
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &missing_one)),
            (TriggerErrorKind::MissingRequiredEvidence, 0)
        );
    }

    #[test]
    fn scan_context_must_match_the_signed_land_policy_scope() {
        let policy = policy(base_rules());
        let delta = good_delta();
        let prestate = auth::prestate();
        let mut context = scan_ctx();
        context.policy_epoch = 4;
        let input = QuarantineInput {
            land: auth::land_input(&prestate, &policy, &delta),
            candidate: typed(9),
            scan_context: context,
            inline_items: &[],
            detector_evidence: &[],
        };
        assert_eq!(
            trigger_error(evaluate_quarantine_triggers(input)),
            (TriggerErrorKind::ScanScopeMismatch, 0)
        );
    }

    #[test]
    fn multiple_detectors_cannot_claim_different_logical_input_sizes() {
        const ENGINE2: [u8; 48] = [0x42; 48];
        const MANIFEST2_DIGEST: [u8; 48] = [0x53; 48];
        let manifest1 = manifest();
        let mut manifest2 = manifest();
        manifest2.engine_digest = ENGINE2;
        let scan1 = scan(Verdict::Clean, Vec::new(), 100, 0);
        let mut scan2 = scan(Verdict::Clean, Vec::new(), 99, 0);
        scan2.rule_manifest.digest = MANIFEST2_DIGEST.to_vec();
        let mut item2 = ev(&scan2, &manifest2);
        item2.manifest_digest = MANIFEST2_DIGEST;
        item2.expected_logical_bytes = 99;
        let evidence_items = [ev(&scan1, &manifest1), item2];
        let mut rules = base_rules();
        rules.push(detector());
        rules.push(Rule::Detector {
            engine: ENGINE2,
            rule_set: MANIFEST2_DIGEST,
        });
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (TriggerErrorKind::ScanScopeMismatch, 1)
        );
    }

    #[test]
    fn empty_rule_manifest_is_never_vacuously_clean() {
        let mut empty = manifest();
        empty.rules.clear();
        let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        let evidence_items = [ev(&scan, &empty)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (TriggerErrorKind::InvalidScanEvidence, 0)
        );
    }

    #[test]
    fn every_candidate_inline_bypass_item_is_refused_before_evaluation() {
        let policy = policy(base_rules());
        let delta = good_delta();
        let prestate = auth::prestate();
        for (index, kind) in [
            InlineBypassKind::PolicyReceipt,
            InlineBypassKind::HoldSubject,
            InlineBypassKind::HoldApproval,
            InlineBypassKind::ScanEvidence,
            InlineBypassKind::ScanCleanClaim,
            InlineBypassKind::ScannerControl,
        ]
        .into_iter()
        .enumerate()
        {
            let mut items = vec![InlineBypassKind::ScanCleanClaim];
            items[0] = kind;
            let input = QuarantineInput {
                land: auth::land_input(&prestate, &policy, &delta),
                candidate: typed(9),
                scan_context: scan_ctx(),
                inline_items: &items,
                detector_evidence: &[],
            };
            let result = evaluate_quarantine_triggers(input);
            assert_eq!(
                trigger_error(result),
                (TriggerErrorKind::InlineBypass, 0),
                "kind {kind:?} fixture index {index}"
            );
        }
    }

    #[test]
    fn missing_detector_evidence_opens_missing_evidence_hold_when_policy_has_one() {
        let mut rules = base_rules();
        rules.push(auth::hold(6, b"src/**", 0));
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &[]).expect("missing evidence holds");
        assert_eq!(report.scan.status, ScanStatus::MissingEvidence);
        assert!(report.scan.missing_evidence);
        let PolicyDecision::Held { requirements, .. } = report.decision else {
            panic!("expected missing-evidence hold");
        };
        assert!(requirements
            .iter()
            .any(|r| r.trigger == HoldTrigger::MissingEvidence));
    }

    #[test]
    fn missing_detector_evidence_is_refused_without_a_missing_evidence_hold() {
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &[])),
            (TriggerErrorKind::MissingRequiredEvidence, 0)
        );
    }

    #[test]
    fn missing_evidence_hold_must_cover_every_actual_touched_path() {
        let mut rules = base_rules();
        rules.push(auth::hold(6, b"docs/**", 0));
        rules.push(detector());
        let policy = policy(rules);
        let delta = auth::delta(vec![
            auth::entry(b"src/lib.rs"),
            auth::entry(b"docs/readme.md"),
        ]);
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &[])),
            (TriggerErrorKind::MissingRequiredEvidence, 0)
        );
    }

    #[test]
    fn missing_evidence_covering_both_rename_endpoints_can_hold() {
        let mut rules = base_rules();
        rules.push(auth::hold(6, b"**", 0));
        rules.push(detector());
        let policy = policy(rules);
        let mut rename = auth::entry(b"src/new.rs");
        rename.change = DeltaChange::Rename;
        rename.rename_source = Some(b"docs/old.rs".to_vec());
        let delta = auth::delta(vec![rename]);
        let report = evaluate(&policy, &delta, &[]).expect("both endpoints covered");
        assert!(report.scan.missing_evidence);
        assert!(matches!(report.decision, PolicyDecision::Held { .. }));
    }

    #[test]
    fn preexisting_missing_evidence_fact_is_held_or_refused_without_scan_policy() {
        let mut missing_entry = auth::entry(b"src/lib.rs");
        missing_entry.required_evidence_missing = true;
        let delta = auth::delta(vec![missing_entry]);

        let mut held_rules = base_rules();
        held_rules.push(auth::hold(6, b"src/**", 0));
        let held_policy = policy(held_rules);
        let report = evaluate(&held_policy, &delta, &[]).expect("preexisting fact holds");
        assert!(matches!(report.decision, PolicyDecision::Held { .. }));

        let unheld_policy = policy(base_rules());
        assert_eq!(
            trigger_error(evaluate(&unheld_policy, &delta, &[])),
            (TriggerErrorKind::MissingRequiredEvidence, 0)
        );
    }

    #[test]
    fn preexisting_tier1_fact_is_held_or_refused_without_scan_policy() {
        let mut secret_entry = auth::entry(b"src/lib.rs");
        secret_entry.tier_a_secret = true;
        let delta = auth::delta(vec![secret_entry]);

        let mut held_rules = base_rules();
        held_rules.push(auth::hold(5, b"src/**", 0));
        let held_policy = policy(held_rules);
        let report = evaluate(&held_policy, &delta, &[]).expect("preexisting secret holds");
        assert!(matches!(report.decision, PolicyDecision::Held { .. }));

        let unheld_policy = policy(base_rules());
        assert_eq!(
            trigger_error(evaluate(&unheld_policy, &delta, &[])),
            (TriggerErrorKind::SecretNotHeld, 0)
        );
    }

    #[test]
    fn unknown_incomplete_uncalibrated_or_disabled_scan_is_missing_evidence() {
        for mutate in 0..8 {
            let mut manifest = manifest();
            let mut scan = scan(Verdict::Clean, Vec::new(), 100, 0);
            let mut calibrated = true;
            let mut capability_enabled = true;
            let mut bounded_input_validated = true;
            let mut item_expected_logical_bytes = 100;
            match mutate {
                0 => scan.verdict = Verdict::Unknown,
                1 => {
                    scan.verdict = Verdict::HitTier2Only;
                    scan.findings = vec![finding(FindingTier::Tier2, b"src/lib.rs")];
                    scan.skipped_bytes = 1;
                }
                2 => scan.scanned_bytes = 99,
                3 => calibrated = false,
                4 => capability_enabled = false,
                5 => manifest.overlap_bytes = 0,
                6 => bounded_input_validated = false,
                _ => {
                    let oversized = u64::try_from(MAX_LOGICAL_BYTES)
                        .unwrap_or(u64::MAX)
                        .saturating_add(1);
                    item_expected_logical_bytes = oversized;
                    scan.scanned_bytes = oversized;
                }
            }
            let mut item = evidence(&scan, &manifest);
            item.calibrated = calibrated;
            item.capability_enabled = capability_enabled;
            item.bounded_input_validated = bounded_input_validated;
            item.expected_logical_bytes = item_expected_logical_bytes;
            let evidence_items = [item];
            let mut rules = base_rules();
            rules.push(auth::hold(6, b"src/**", 0));
            rules.push(detector());
            let policy = policy(rules);
            let delta = good_delta();
            let report =
                evaluate(&policy, &delta, &evidence_items).expect("incomplete evidence holds");
            assert!(report.scan.missing_evidence, "mutate {mutate}");
            assert!(matches!(report.decision, PolicyDecision::Held { .. }));
        }
    }

    #[test]
    fn wrong_candidate_context_manifest_or_surplus_evidence_is_scope_mismatch() {
        for mutate in 0..4 {
            let manifest = manifest();
            let mut scan = scan(Verdict::Clean, Vec::new(), 100, 0);
            let mut manifest_digest = MANIFEST_DIGEST;
            match mutate {
                0 => scan.candidate = typed(8),
                1 => scan.ctx.policy_epoch = 4,
                2 => scan.rule_manifest.digest = vec![0x99; 48],
                _ => manifest_digest = [0x99; 48],
            }
            let mut item = evidence(&scan, &manifest);
            item.manifest_digest = manifest_digest;
            let evidence_items = [item];
            let mut rules = base_rules();
            rules.push(detector());
            let policy = policy(rules);
            let delta = good_delta();
            assert_eq!(
                trigger_error(evaluate(&policy, &delta, &evidence_items)),
                (TriggerErrorKind::ScanScopeMismatch, 0),
                "mutate {mutate}"
            );
        }
    }

    #[test]
    fn signing_live_verification_or_applied_inline_suppression_never_passes() {
        for (mutate, kind) in [
            (0u8, TriggerErrorKind::DetectorProviderHadSigningCapability),
            (1, TriggerErrorKind::LiveVerificationUsed),
            (2, TriggerErrorKind::InlineSuppressionApplied),
        ] {
            let manifest = manifest();
            let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
            let mut item = evidence(&scan, &manifest);
            match mutate {
                0 => item.provider_has_signing_capability = true,
                1 => item.live_verification_used = ActualUseFact::ConfirmedPresent,
                _ => item.inline_suppression_applied = ActualUseFact::ConfirmedPresent,
            }
            let evidence_items = [item];
            let mut rules = base_rules();
            rules.push(detector());
            let policy = policy(rules);
            let delta = good_delta();
            assert_eq!(
                trigger_error(evaluate(&policy, &delta, &evidence_items)),
                (kind, 0)
            );
        }
    }

    #[test]
    fn unestablished_actual_use_facts_are_invalid_not_missing_evidence() {
        for (mutate, kind) in [
            (0u8, TriggerErrorKind::LiveVerificationNotEstablished),
            (1, TriggerErrorKind::InlineSuppressionNotEstablished),
        ] {
            let manifest = manifest();
            let scan = scan(Verdict::Unknown, Vec::new(), 0, 100);
            let mut item = evidence(&scan, &manifest);
            if mutate == 0 {
                item.live_verification_used = ActualUseFact::Unestablished;
            } else {
                item.inline_suppression_applied = ActualUseFact::Unestablished;
            }
            let evidence_items = [item];
            let mut rules = base_rules();
            rules.push(detector());
            let policy = policy(rules);
            let delta = good_delta();
            assert_eq!(
                trigger_error(evaluate(&policy, &delta, &evidence_items)),
                (kind, 0)
            );
        }
    }

    #[test]
    fn tier1_hit_without_covering_secret_hold_is_refused() {
        let manifest = manifest();
        let scan = scan(
            Verdict::HitTier1,
            vec![finding(FindingTier::Tier1, b"src/lib.rs")],
            100,
            0,
        );
        let evidence_items = [ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (TriggerErrorKind::SecretNotHeld, 0)
        );
    }

    #[test]
    fn duplicate_evidence_for_one_detector_is_refused() {
        let manifest = manifest();
        let scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        let evidence_items = [ev(&scan, &manifest), ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (TriggerErrorKind::DuplicateDetectorEvidence, 1)
        );
    }

    #[test]
    fn finding_rule_path_and_span_are_validated_against_manifest_and_actual_delta() {
        for (mutate, kind) in [
            (0u8, TriggerErrorKind::InvalidScanEvidence),
            (1, TriggerErrorKind::InvalidScanEvidence),
            (2, TriggerErrorKind::ScanScopeMismatch),
            (3, TriggerErrorKind::InvalidScanEvidence),
        ] {
            let manifest = manifest();
            let mut hit = finding(FindingTier::Tier1, b"src/lib.rs");
            match mutate {
                0 => hit.rule_id = b"unknown-rule".to_vec(),
                1 => hit.tier = FindingTier::Tier2,
                2 => hit.path = b"src/other.rs".to_vec(),
                _ => hit.end_offset = 10 + 4_097,
            }
            let verdict = if hit.tier == FindingTier::Tier1 {
                Verdict::HitTier1
            } else {
                Verdict::HitTier2Only
            };
            let scan = scan(verdict, vec![hit], 100, 0);
            let evidence_items = [ev(&scan, &manifest)];
            let mut rules = base_rules();
            rules.push(detector());
            let policy = policy(rules);
            let delta = good_delta();
            assert_eq!(
                trigger_error(evaluate(&policy, &delta, &evidence_items)),
                (kind, 0),
                "mutate {mutate}"
            );
        }
    }

    #[test]
    fn noncanonical_scan_or_manifest_is_not_trusted() {
        let manifest = manifest();
        let mut scan = scan(Verdict::Clean, Vec::new(), 100, 0);
        scan.skipped_bytes = 1;
        let evidence_items = [ev(&scan, &manifest)];
        let mut rules = base_rules();
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        assert_eq!(
            trigger_error(evaluate(&policy, &delta, &evidence_items)),
            (TriggerErrorKind::InvalidScanEvidence, 0)
        );
    }

    #[test]
    fn protected_ci_rename_endpoint_and_gitlink_facts_still_reach_hard_authorization() {
        let mut rules = base_rules();
        rules.push(auth::hold(3, b".github/**", 0));
        let policy = policy(rules);
        let mut rename = auth::entry(b"src/workflow.yml");
        rename.change = DeltaChange::Rename;
        rename.rename_source = Some(b".github/workflows/ci.yml".to_vec());
        rename.before_kind = TreeObjectKind::Symlink;
        rename.after_kind = TreeObjectKind::Symlink;
        let delta = auth::delta(vec![rename]);
        let report = evaluate(&policy, &delta, &[]).expect("rename endpoints evaluated");
        let PolicyDecision::Held { requirements, .. } = report.decision else {
            panic!("expected CI-path hold");
        };
        assert_eq!(requirements[0].trigger, HoldTrigger::CiPath);
        assert!(requirements[0]
            .matched_paths
            .contains(&b".github/workflows/ci.yml".to_vec()));
    }

    #[test]
    fn strongest_assurance_and_earliest_ttl_survive_scan_fact_derivation() {
        let manifest = manifest();
        let scan = scan(
            Verdict::HitTier1,
            vec![finding(FindingTier::Tier1, b"src/lib.rs")],
            100,
            1,
        );
        let evidence_items = [ev(&scan, &manifest)];
        let mut secret = auth::hold(5, b"src/**", 0);
        let Rule::Hold {
            assurance: secret_assurance,
            ttl_ms: secret_ttl,
            ..
        } = &mut secret
        else {
            panic!("hold")
        };
        *secret_assurance = 2;
        *secret_ttl = 900;
        let mut missing = auth::hold(6, b"src/**", 0);
        let Rule::Hold { ttl_ms, .. } = &mut missing else {
            panic!("hold")
        };
        *ttl_ms = 400;
        let mut rules = base_rules();
        rules.push(secret);
        rules.push(missing);
        rules.push(detector());
        let policy = policy(rules);
        let delta = good_delta();
        let report = evaluate(&policy, &delta, &evidence_items).expect("conjunctive holds");
        let PolicyDecision::Held {
            requirements,
            assurance,
            ttl_ms,
            reason,
            ..
        } = report.decision
        else {
            panic!("expected conjunctive holds");
        };
        assert_eq!(requirements.len(), 2);
        assert_eq!(assurance, AssuranceLevel::IndependentAccount);
        assert_eq!(ttl_ms, 400);
        assert_eq!(reason, HoldTrigger::Secret);
        assert!(report.scan.missing_evidence);
    }
}
