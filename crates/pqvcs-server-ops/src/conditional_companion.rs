//! Conditional companion checkpoint evidence gate (M4 task 5.100).
//!
//! The checkpoint is a sans-I/O verifier for the FD-00E companion scope. It
//! does not parse or cryptographically verify a signed manifest, execute a
//! feature, or inspect an evidence archive. The host supplies typed facts after
//! doing those things. This module's contract is narrower and deterministic:
//!
//! - the signed manifest must be schema-exact, signature-bound, authorized and
//!   closed over every checkpoint capability;
//! - each capability must be explicitly enabled or disabled by that signed
//!   manifest, never by a tag, library, CLI flag or recommendation;
//! - an enabled capability needs non-vacuous positive conformance evidence and
//!   repeated, state-preserving off-profile refusal evidence;
//! - a disabled capability needs repeated, state-preserving refusal evidence at
//!   install, admission and replay; and
//! - evidence rows are exact for the manifest state. Missing rows are
//!   incomplete and evidence of the wrong polarity is not interchangeable.
//!
//! The canonical capability inventory is the checkpoint boundary for the
//! review, CI/scan, agent, redaction and export/release companion families. It
//! deliberately separates scan evidence from CI check evidence because the two
//! wire families and requirement sets are independently gated. `HttpProofExport`
//! covers the optional HTTP export lane only; the free offline export remains a
//! core capability and is never made conditional by this gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use pqvcs_server_error::error::ErrorClass;

/// Schema/version identifier for checkpoint evaluation input.
pub const CONDITIONAL_COMPANION_SCHEMA_VERSION: &str = "m4-conditional-companion/v1";
/// Required schema/version identifier for the signed FD-00E manifest.
pub const FD00E_MANIFEST_SCHEMA_VERSION: &str = "m4-fd00e-capability-manifest/v1";

/// Broad feature family named by the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompanionFamily {
    /// Review admission and carry-forward.
    Review,
    /// CI evidence and secret-scan evidence.
    Ci,
    /// Agent-run, delegation and intent companion behavior.
    Agent,
    /// Redaction and regional privacy execution.
    Redaction,
    /// Export, release and distribution companion behavior.
    Export,
}

impl CompanionFamily {
    /// Stable machine-readable family identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Ci => "ci",
            Self::Agent => "agent",
            Self::Redaction => "redaction",
            Self::Export => "export",
        }
    }
}

/// One optional companion capability closed over by task 5.100.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompanionCapability {
    /// `review-verdict/v1` admission and carry-forward behavior.
    ReviewCompanion,
    /// `checkstmt/v1` plus `evidencemanifest/v1` CI evidence.
    CiEvidence,
    /// Detector rule, scan-evidence and differential-scan behavior.
    ScanEvidence,
    /// Release-manifest authentication, monotonicity and closure.
    ArtifactRelease,
    /// Extended agent-run terminal outcome behavior.
    AgentRunExtended,
    /// Signed/named intent object binding for agent workflows.
    IntentBinding,
    /// Redaction execution, tombstones and physical disposal.
    RedactionExecution,
    /// Regional body-bearing Git closure admission.
    RegionalGitBody,
    /// Optional HTTP proof-export lane whose parity is proven against offline export.
    HttpProofExport,
}

impl CompanionCapability {
    /// Every checkpoint capability in deterministic order.
    pub const fn all() -> [Self; 9] {
        [
            Self::ReviewCompanion,
            Self::CiEvidence,
            Self::ScanEvidence,
            Self::ArtifactRelease,
            Self::AgentRunExtended,
            Self::IntentBinding,
            Self::RedactionExecution,
            Self::RegionalGitBody,
            Self::HttpProofExport,
        ]
    }

    /// Stable machine-readable capability identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ReviewCompanion => "review-companion",
            Self::CiEvidence => "ci-evidence",
            Self::ScanEvidence => "scan-evidence",
            Self::ArtifactRelease => "artifact-release",
            Self::AgentRunExtended => "agentrun-extended",
            Self::IntentBinding => "intent-binding",
            Self::RedactionExecution => "redaction-execution",
            Self::RegionalGitBody => "regional-git-body",
            Self::HttpProofExport => "http-proof-export",
        }
    }

    /// Checkpoint family containing this capability.
    pub const fn family(self) -> CompanionFamily {
        match self {
            Self::ReviewCompanion => CompanionFamily::Review,
            Self::CiEvidence | Self::ScanEvidence => CompanionFamily::Ci,
            Self::AgentRunExtended | Self::IntentBinding => CompanionFamily::Agent,
            Self::RedactionExecution | Self::RegionalGitBody => CompanionFamily::Redaction,
            Self::ArtifactRelease | Self::HttpProofExport => CompanionFamily::Export,
        }
    }

    /// Requirement identifiers whose conditional evidence belongs to this capability.
    pub const fn requirements(self) -> &'static [&'static str] {
        match self {
            Self::ReviewCompanion => &["10.5"],
            Self::CiEvidence => &["11.4"],
            Self::ScanEvidence => &["10.4", "10.6"],
            Self::ArtifactRelease => &["12.1", "12.2", "12.3"],
            Self::AgentRunExtended => &["11.1", "11.2", "11.3", "11.5", "11.6"],
            Self::IntentBinding => &["11.1", "11.2", "11.3", "11.5"],
            Self::RedactionExecution => &["13.1", "13.2", "13.3", "13.4"],
            Self::RegionalGitBody => &["13.1", "13.3"],
            Self::HttpProofExport => &["14.3"],
        }
    }

    /// Companion capabilities that must also be enabled before this one can be enabled.
    ///
    /// Regional admission of body-bearing Git material is never independent of
    /// the redaction execution lane: the privacy gate requires both the regional
    /// authorization and the redaction/restore execution capability. Other
    /// companion decisions are independent and are deliberately not implied.
    pub const fn companion_dependencies(self) -> &'static [Self] {
        match self {
            Self::RegionalGitBody => &[Self::RedactionExecution],
            Self::ReviewCompanion
            | Self::CiEvidence
            | Self::ScanEvidence
            | Self::ArtifactRelease
            | Self::AgentRunExtended
            | Self::IntentBinding
            | Self::RedactionExecution
            | Self::HttpProofExport => &[],
        }
    }
}

/// Explicit signed-manifest decision for one capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CapabilityDecision {
    /// The signed FD-00E manifest enables the capability.
    Enabled,
    /// The signed FD-00E manifest disables the capability.
    Disabled,
}

impl CapabilityDecision {
    /// Stable machine-readable decision identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }
}

/// The exact refusal lane a refusal artifact attests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefusalEvidenceKind {
    /// Enabled capability invoked with an inactive profile.
    OffProfile,
    /// Disabled capability invoked at install time.
    DisabledInstall,
    /// Disabled capability invoked at admission time.
    DisabledAdmission,
    /// Disabled capability invoked during replay.
    DisabledReplay,
}

impl RefusalEvidenceKind {
    /// Stable machine-readable lane identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::OffProfile => "off-profile",
            Self::DisabledInstall => "install",
            Self::DisabledAdmission => "admission",
            Self::DisabledReplay => "replay",
        }
    }
}

/// Activation provenance facts for one signed entry.
///
/// `signed_manifest_selected` must be true. Every other channel must be false:
/// presence of a tag, library, CLI flag or recommendation is never activation
/// evidence and must never override an explicit off state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationFacts {
    /// The exact signed manifest entry selected this state.
    pub signed_manifest_selected: bool,
    /// A record/tag presence check was used as activation evidence.
    pub tag_presence_used: bool,
    /// Library or dependency presence was used as activation evidence.
    pub library_presence_used: bool,
    /// A CLI/configuration flag was used as activation evidence.
    pub cli_flag_used: bool,
    /// A recommendation or default was treated as activation evidence.
    pub recommendation_used: bool,
}

impl ActivationFacts {
    /// Canonical provenance: signed-manifest selection only.
    pub const fn signed_manifest_only() -> Self {
        Self {
            signed_manifest_selected: true,
            tag_presence_used: false,
            library_presence_used: false,
            cli_flag_used: false,
            recommendation_used: false,
        }
    }

    fn has_forbidden(self) -> bool {
        self.tag_presence_used
            || self.library_presence_used
            || self.cli_flag_used
            || self.recommendation_used
    }
}

/// One explicit entry in the signed FD-00E capability manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityEntry {
    /// Capability whose state is decided.
    pub capability: CompanionCapability,
    /// Explicit on/off state.
    pub decision: CapabilityDecision,
    /// Activation provenance for the decision.
    pub activation: ActivationFacts,
}

/// Typed facts about the signed FD-00E manifest.
///
/// Cryptographic verification is outside this sans-I/O gate. The host must
/// supply a nonzero immutable manifest digest, a nonzero compensating-refusal
/// digest, a nonzero signature digest and affirmative verified/binding/authorized
/// facts. Any negative or unestablished fact makes the manifest incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFd00eManifest<'a> {
    /// Manifest schema version; must be [`FD00E_MANIFEST_SCHEMA_VERSION`].
    pub schema_version: &'a str,
    /// SHA-256 of the exact signed manifest bytes.
    pub manifest_sha256: [u8; 32],
    /// SHA-256 of the compensating-refusal section or artifact.
    pub compensating_refusals_sha256: [u8; 32],
    /// Stable signer identity; no whitespace or control characters.
    pub signer_identity: &'a str,
    /// SHA-256 of the exact signature artifact/transcript.
    pub signature_sha256: [u8; 32],
    /// The signature verification succeeded.
    pub signature_verified: bool,
    /// The verified signature is over the exact manifest digest supplied here.
    pub signature_binds_manifest: bool,
    /// The signer is authorized for FD-00E scope decisions.
    pub signer_authorized: bool,
    /// Explicit entries for checkpoint capabilities.
    pub entries: &'a [CapabilityEntry],
}

/// One positive conformance artifact for an enabled capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositiveArtifact<'a> {
    /// Capability whose behavior this artifact attests.
    pub capability: CompanionCapability,
    /// SHA-256 of the exact signed manifest this evidence was produced for.
    pub manifest_sha256: [u8; 32],
    /// SHA-256 of the immutable artifact or transcript.
    pub artifact_sha256: [u8; 32],
    /// Stable producer identity; no whitespace or control characters.
    pub producer: &'a str,
    /// Exact test or execution selector; no whitespace or control characters.
    pub test_selector: &'a str,
    /// Number of positive conformance cases that passed; must be nonzero.
    pub passed_cases: u64,
    /// Requirement identifiers covered by this artifact.
    pub requirements: &'a [&'a str],
}

/// One observed refusal at a controlled point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefusalObservation<'a> {
    /// Stable exact refusal code beginning with `ERR_`.
    pub code: &'a str,
    /// Exact error/position reported by the producing check.
    pub position: u64,
    /// SHA-256 of relevant durable state immediately before the attempt.
    pub state_before_sha256: [u8; 32],
    /// SHA-256 of the same durable state immediately after the refusal.
    pub state_after_sha256: [u8; 32],
}

/// Deterministic refusal evidence: two controlled repetitions of one refusal.
///
/// The first and repeated observations must have the same refusal code and
/// position. In each observation the before/after durable-state digests must be
/// equal, proving the refusal left state unchanged. Exact equality of the full
/// observation pair is required so a retry cannot silently weaken either the
/// refusal or the state-preservation evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalEvidence<'a> {
    /// Exact refusal lane attested by the artifact.
    pub kind: RefusalEvidenceKind,
    /// Capability whose behavior this artifact attests.
    pub capability: CompanionCapability,
    /// SHA-256 of the exact signed manifest this evidence was produced for.
    pub manifest_sha256: [u8; 32],
    /// SHA-256 of the immutable artifact or transcript.
    pub artifact_sha256: [u8; 32],
    /// Stable producer identity; no whitespace or control characters.
    pub producer: &'a str,
    /// Exact test or execution selector; no whitespace or control characters.
    pub test_selector: &'a str,
    /// First controlled refusal observation.
    pub first: RefusalObservation<'a>,
    /// Independent controlled repetition of the same refusal.
    pub repeated: RefusalObservation<'a>,
}

/// Evidence rows for one capability. The evaluator interprets presence and
/// absence according to the signed manifest state:
///
/// - enabled: `positive` nonempty and `off_profile_refusal` present;
/// - disabled: `install_refusal`, `admission_refusal` and `replay_refusal`
///   present, with no positive or off-profile evidence substituted for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityEvidence<'a> {
    /// Capability these rows describe.
    pub capability: CompanionCapability,
    /// Positive conformance artifacts.
    pub positive: Vec<PositiveArtifact<'a>>,
    /// Repeated state-preserving refusal when invoked outside an active profile.
    pub off_profile_refusal: Option<RefusalEvidence<'a>>,
    /// Repeated state-preserving install refusal for a disabled capability.
    pub install_refusal: Option<RefusalEvidence<'a>>,
    /// Repeated state-preserving admission refusal for a disabled capability.
    pub admission_refusal: Option<RefusalEvidence<'a>>,
    /// Repeated state-preserving replay refusal for a disabled capability.
    pub replay_refusal: Option<RefusalEvidence<'a>>,
}

impl<'a> CapabilityEvidence<'a> {
    /// Empty row used before evidence is attached.
    pub const fn empty(capability: CompanionCapability) -> Self {
        Self {
            capability,
            positive: Vec::new(),
            off_profile_refusal: None,
            install_refusal: None,
            admission_refusal: None,
            replay_refusal: None,
        }
    }
}

/// Classified ways checkpoint evidence can be incomplete or inconsistent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConditionalCompanionIncomplete {
    /// Top-level checkpoint evidence schema is not supported.
    pub wrong_schema_version: bool,
    /// FD-00E manifest schema is not supported.
    pub wrong_manifest_schema_version: bool,
    /// Manifest signature, scope binding or signer authorization is absent/unverified.
    pub unsigned_or_unauthorized_manifest: bool,
    /// Missing, zero or malformed manifest/signature/compensating-refusal pins or identities.
    pub invalid_manifest_pins: Vec<String>,
    /// Capability entries absent from the signed manifest.
    pub missing_capabilities: Vec<CompanionCapability>,
    /// Capability entries appearing more than once in the signed manifest.
    pub duplicate_capabilities: Vec<CompanionCapability>,
    /// Entries whose provenance uses a forbidden activation channel or omits signed selection.
    pub invalid_activation_provenance: Vec<CompanionCapability>,
    /// Capabilities with no evidence row at all.
    pub missing_evidence_rows: Vec<CompanionCapability>,
    /// Capabilities with more than one evidence row.
    pub duplicate_evidence_rows: Vec<CompanionCapability>,
    /// Enabled capabilities with missing positive or off-profile evidence.
    pub missing_enabled_evidence: Vec<String>,
    /// Disabled capabilities with missing install/admission/replay evidence.
    pub missing_disabled_refusals: Vec<String>,
    /// Evidence of the wrong polarity for the signed state.
    pub unexpected_evidence: Vec<String>,
    /// Evidence bound to the wrong capability or signed manifest digest.
    pub wrong_evidence_bindings: Vec<String>,
    /// Refusal evidence whose attested lane differs from the lane where it was offered.
    pub wrong_refusal_kind: Vec<String>,
    /// Enabled capabilities whose required companion dependencies are not enabled.
    pub missing_capability_dependencies: Vec<String>,
    /// Malformed positive artifacts.
    pub invalid_positive_evidence: Vec<String>,
    /// Enabled capability requirements with no positive artifact coverage.
    pub missing_positive_requirements: Vec<String>,
    /// Positive artifacts claiming requirements outside their capability.
    pub unexpected_positive_requirements: Vec<String>,
    /// Malformed refusal artifacts.
    pub invalid_refusal_evidence: Vec<String>,
    /// Refusal repetitions whose code/position/state evidence differs.
    pub nondeterministic_refusals: Vec<String>,
    /// Refusals whose before/after durable-state digest changed.
    pub state_changing_refusals: Vec<String>,
}

impl ConditionalCompanionIncomplete {
    fn any(&self) -> bool {
        self.wrong_schema_version
            || self.wrong_manifest_schema_version
            || self.unsigned_or_unauthorized_manifest
            || !self.invalid_manifest_pins.is_empty()
            || !self.missing_capabilities.is_empty()
            || !self.duplicate_capabilities.is_empty()
            || !self.invalid_activation_provenance.is_empty()
            || !self.missing_evidence_rows.is_empty()
            || !self.duplicate_evidence_rows.is_empty()
            || !self.missing_enabled_evidence.is_empty()
            || !self.missing_disabled_refusals.is_empty()
            || !self.unexpected_evidence.is_empty()
            || !self.wrong_evidence_bindings.is_empty()
            || !self.wrong_refusal_kind.is_empty()
            || !self.missing_capability_dependencies.is_empty()
            || !self.invalid_positive_evidence.is_empty()
            || !self.missing_positive_requirements.is_empty()
            || !self.unexpected_positive_requirements.is_empty()
            || !self.invalid_refusal_evidence.is_empty()
            || !self.nondeterministic_refusals.is_empty()
            || !self.state_changing_refusals.is_empty()
    }
}

/// Checkpoint evaluation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalCompanionError {
    /// Evidence is incomplete, inconsistent, wrongly scoped or non-deterministic.
    Incomplete(Box<ConditionalCompanionIncomplete>),
}

impl ConditionalCompanionError {
    /// Canonical broad error class.
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::Incomplete(_) => ErrorClass::InvalidInput,
        }
    }
}

impl fmt::Display for ConditionalCompanionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "ERR_CONDITIONAL_COMPANION_INCOMPLETE missing_capabilities={} duplicate_capabilities={} missing_rows={} duplicate_rows={} missing_enabled={} missing_disabled={} unexpected={} wrong_bindings={} wrong_refusal_kind={} missing_dependencies={} invalid_positive={} missing_requirements={} invalid_refusals={} nondeterministic={} state_changing={} wrong_schema={} wrong_manifest_schema={} unsigned={}",
                report.missing_capabilities.len(),
                report.duplicate_capabilities.len(),
                report.missing_evidence_rows.len(),
                report.duplicate_evidence_rows.len(),
                report.missing_enabled_evidence.len(),
                report.missing_disabled_refusals.len(),
                report.unexpected_evidence.len(),
                report.wrong_evidence_bindings.len(),
                report.wrong_refusal_kind.len(),
                report.missing_capability_dependencies.len(),
                report.invalid_positive_evidence.len(),
                report.missing_positive_requirements.len(),
                report.invalid_refusal_evidence.len(),
                report.nondeterministic_refusals.len(),
                report.state_changing_refusals.len(),
                report.wrong_schema_version,
                report.wrong_manifest_schema_version,
                report.unsigned_or_unauthorized_manifest,
            ),
        }
    }
}
impl std::error::Error for ConditionalCompanionError {}

/// Counts proven by a successful checkpoint evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConditionalCompanionVerification {
    /// Number of explicitly enabled capabilities.
    pub enabled_capabilities: usize,
    /// Number of explicitly disabled capabilities.
    pub disabled_capabilities: usize,
    /// Number of positive artifacts accepted.
    pub positive_artifacts: usize,
    /// Number of off-profile refusal lanes accepted.
    pub off_profile_refusals: usize,
    /// Number of disabled install/admission/replay lanes accepted.
    pub deterministic_refusal_lanes: usize,
}

fn nonzero_digest(digest: &[u8; 32]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}

fn valid_identity(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && text
            .bytes()
            .all(|byte| byte.is_ascii() && !byte.is_ascii_control() && !byte.is_ascii_whitespace())
}

fn valid_refusal_code(code: &str) -> bool {
    code.len() <= 256
        && code.strip_prefix("ERR_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        })
}

fn sorted_unique<T: Ord + Copy>(values: impl Iterator<Item = T>) -> Vec<T> {
    let mut out: Vec<_> = values.collect();
    out.sort();
    out.dedup();
    out
}

fn label(capability: CompanionCapability, lane: &str) -> String {
    format!("{}:{lane}", capability.id())
}

fn validate_manifest<'a>(
    report: &mut ConditionalCompanionIncomplete,
    manifest: &SignedFd00eManifest<'a>,
) -> BTreeMap<CompanionCapability, CapabilityDecision> {
    if manifest.schema_version != FD00E_MANIFEST_SCHEMA_VERSION {
        report.wrong_manifest_schema_version = true;
    }
    if !nonzero_digest(&manifest.manifest_sha256) {
        report
            .invalid_manifest_pins
            .push("manifest_sha256".to_owned());
    }
    if !nonzero_digest(&manifest.compensating_refusals_sha256) {
        report
            .invalid_manifest_pins
            .push("compensating_refusals_sha256".to_owned());
    }
    if !nonzero_digest(&manifest.signature_sha256) {
        report
            .invalid_manifest_pins
            .push("signature_sha256".to_owned());
    }
    if !valid_identity(manifest.signer_identity) {
        report
            .invalid_manifest_pins
            .push("signer_identity".to_owned());
    }
    if !manifest.signature_verified
        || !manifest.signature_binds_manifest
        || !manifest.signer_authorized
    {
        report.unsigned_or_unauthorized_manifest = true;
    }

    let mut decisions = BTreeMap::new();
    for entry in manifest.entries {
        if decisions.insert(entry.capability, entry.decision).is_some() {
            report.duplicate_capabilities.push(entry.capability);
        }
        if !entry.activation.signed_manifest_selected || entry.activation.has_forbidden() {
            report.invalid_activation_provenance.push(entry.capability);
        }
    }
    for capability in CompanionCapability::all() {
        if !decisions.contains_key(&capability) {
            report.missing_capabilities.push(capability);
        }
    }
    report.missing_capabilities = sorted_unique(report.missing_capabilities.iter().copied());
    report.duplicate_capabilities = sorted_unique(report.duplicate_capabilities.iter().copied());
    report.invalid_activation_provenance =
        sorted_unique(report.invalid_activation_provenance.iter().copied());
    decisions
}

fn validate_positive_artifact<'a>(artifact: &PositiveArtifact<'a>) -> Vec<&'a str> {
    let mut invalid = Vec::new();
    if !nonzero_digest(&artifact.artifact_sha256) {
        invalid.push("artifact_sha256");
    }
    if !valid_identity(artifact.producer) {
        invalid.push("producer");
    }
    if !valid_identity(artifact.test_selector) {
        invalid.push("test_selector");
    }
    if artifact.passed_cases == 0 {
        invalid.push("passed_cases");
    }
    if artifact.requirements.is_empty() {
        invalid.push("requirements");
    }
    let mut seen = BTreeSet::new();
    let mut duplicate = false;
    for requirement in artifact.requirements {
        if !seen.insert(*requirement) {
            duplicate = true;
        }
    }
    if duplicate {
        invalid.push("requirements.duplicate");
    }
    if invalid.is_empty() {
        Vec::new()
    } else {
        invalid
    }
}

fn validate_positive<'a>(
    report: &mut ConditionalCompanionIncomplete,
    capability: CompanionCapability,
    manifest_sha256: &[u8; 32],
    artifacts: &[PositiveArtifact<'a>],
) -> usize {
    let owned: BTreeSet<_> = capability.requirements().iter().copied().collect();
    let mut covered = BTreeSet::new();
    for (index, artifact) in artifacts.iter().enumerate() {
        if artifact.capability != capability {
            report.wrong_evidence_bindings.push(format!(
                "{}:positive[{index}]:capability:{}",
                capability.id(),
                artifact.capability.id()
            ));
        }
        if artifact.manifest_sha256 != *manifest_sha256 {
            report.wrong_evidence_bindings.push(format!(
                "{}:positive[{index}]:manifest_sha256",
                capability.id()
            ));
        }
        let invalid = validate_positive_artifact(artifact);
        for field in invalid {
            report
                .invalid_positive_evidence
                .push(format!("{}:positive[{index}]:{field}", capability.id()));
        }
        for requirement in artifact.requirements {
            if owned.contains(requirement) {
                covered.insert(*requirement);
            } else {
                report.unexpected_positive_requirements.push(format!(
                    "{}:{requirement}:positive[{index}]",
                    capability.id()
                ));
            }
        }
    }
    for requirement in owned {
        if !covered.contains(requirement) {
            report
                .missing_positive_requirements
                .push(format!("{}:{requirement}", capability.id()));
        }
    }
    artifacts.len()
}

fn validate_refusal(
    report: &mut ConditionalCompanionIncomplete,
    capability: CompanionCapability,
    manifest_sha256: &[u8; 32],
    expected_kind: RefusalEvidenceKind,
    evidence: &RefusalEvidence<'_>,
) {
    let lane = expected_kind.id();
    if evidence.kind != expected_kind {
        report.wrong_refusal_kind.push(format!(
            "{}:{lane}:attested:{}",
            capability.id(),
            evidence.kind.id()
        ));
    }
    if evidence.capability != capability {
        report.wrong_evidence_bindings.push(format!(
            "{}:{lane}:capability:{}",
            capability.id(),
            evidence.capability.id()
        ));
    }
    if evidence.manifest_sha256 != *manifest_sha256 {
        report
            .wrong_evidence_bindings
            .push(format!("{}:{lane}:manifest_sha256", capability.id()));
    }
    if !nonzero_digest(&evidence.artifact_sha256) {
        report
            .invalid_refusal_evidence
            .push(format!("{}:{lane}:artifact_sha256", capability.id()));
    }
    if !valid_identity(evidence.producer) {
        report
            .invalid_refusal_evidence
            .push(format!("{}:{lane}:producer", capability.id()));
    }
    if !valid_identity(evidence.test_selector) {
        report
            .invalid_refusal_evidence
            .push(format!("{}:{lane}:test_selector", capability.id()));
    }
    for (name, observation) in [("first", evidence.first), ("repeated", evidence.repeated)] {
        if !valid_refusal_code(observation.code) {
            report
                .invalid_refusal_evidence
                .push(format!("{}:{lane}:{name}.code", capability.id()));
        }
        if !nonzero_digest(&observation.state_before_sha256)
            || !nonzero_digest(&observation.state_after_sha256)
        {
            report
                .invalid_refusal_evidence
                .push(format!("{}:{lane}:{name}.state_digest", capability.id()));
        }
        if observation.state_before_sha256 != observation.state_after_sha256 {
            report
                .state_changing_refusals
                .push(format!("{}:{lane}:{name}", capability.id()));
        }
    }
    if evidence.first != evidence.repeated {
        report
            .nondeterministic_refusals
            .push(label(capability, lane));
    }
}

fn validate_enabled<'a>(
    report: &mut ConditionalCompanionIncomplete,
    manifest_sha256: &[u8; 32],
    row: &CapabilityEvidence<'a>,
) -> (usize, usize) {
    let capability = row.capability;
    if row.positive.is_empty() {
        report
            .missing_enabled_evidence
            .push(label(capability, "positive"));
    }
    if row.off_profile_refusal.is_none() {
        report
            .missing_enabled_evidence
            .push(label(capability, "off-profile"));
    }
    for (lane, present) in [
        ("install", row.install_refusal.is_some()),
        ("admission", row.admission_refusal.is_some()),
        ("replay", row.replay_refusal.is_some()),
    ] {
        if present {
            report.unexpected_evidence.push(label(capability, lane));
        }
    }
    let positives = validate_positive(report, capability, manifest_sha256, &row.positive);
    let mut off_profile = 0usize;
    if let Some(evidence) = &row.off_profile_refusal {
        validate_refusal(
            report,
            capability,
            manifest_sha256,
            RefusalEvidenceKind::OffProfile,
            evidence,
        );
        off_profile = 1usize;
    }
    (positives, off_profile)
}

fn validate_disabled<'a>(
    report: &mut ConditionalCompanionIncomplete,
    manifest_sha256: &[u8; 32],
    row: &CapabilityEvidence<'a>,
) -> usize {
    let capability = row.capability;
    if !row.positive.is_empty() {
        report
            .unexpected_evidence
            .push(label(capability, "positive"));
    }
    if row.off_profile_refusal.is_some() {
        report
            .unexpected_evidence
            .push(label(capability, "off-profile"));
    }
    let mut lanes = 0usize;
    for (kind, evidence) in [
        (RefusalEvidenceKind::DisabledInstall, &row.install_refusal),
        (
            RefusalEvidenceKind::DisabledAdmission,
            &row.admission_refusal,
        ),
        (RefusalEvidenceKind::DisabledReplay, &row.replay_refusal),
    ] {
        let lane = kind.id();
        match evidence {
            Some(evidence) => {
                validate_refusal(report, capability, manifest_sha256, kind, evidence);
                lanes = lanes.saturating_add(1);
            }
            None => report
                .missing_disabled_refusals
                .push(label(capability, lane)),
        }
    }
    lanes
}

/// Evaluate the task-5.100 conditional companion checkpoint.
///
/// No mutation, fallback, default-on behavior or capability inference exists in
/// this evaluation. Every failure is accumulated into one deterministic report
/// so a malformed manifest cannot hide missing evidence behind the first error.
pub fn evaluate_conditional_companion_checkpoint(
    schema_version: &str,
    manifest: &SignedFd00eManifest<'_>,
    evidence_rows: &[CapabilityEvidence<'_>],
) -> Result<ConditionalCompanionVerification, ConditionalCompanionError> {
    let mut report = ConditionalCompanionIncomplete {
        wrong_schema_version: schema_version != CONDITIONAL_COMPANION_SCHEMA_VERSION,
        ..ConditionalCompanionIncomplete::default()
    };
    let decisions = validate_manifest(&mut report, manifest);

    let mut rows = BTreeMap::new();
    for row in evidence_rows {
        if rows.insert(row.capability, row).is_some() {
            report.duplicate_evidence_rows.push(row.capability);
        }
    }
    for capability in CompanionCapability::all() {
        if !rows.contains_key(&capability) {
            report.missing_evidence_rows.push(capability);
        }
    }
    report.duplicate_evidence_rows = sorted_unique(report.duplicate_evidence_rows.iter().copied());

    let mut verification = ConditionalCompanionVerification {
        enabled_capabilities: 0,
        disabled_capabilities: 0,
        positive_artifacts: 0,
        off_profile_refusals: 0,
        deterministic_refusal_lanes: 0,
    };
    for capability in CompanionCapability::all() {
        let (Some(decision), Some(row)) = (decisions.get(&capability), rows.get(&capability))
        else {
            continue;
        };
        match decision {
            CapabilityDecision::Enabled => {
                verification.enabled_capabilities =
                    verification.enabled_capabilities.saturating_add(1);
                for dependency in capability.companion_dependencies() {
                    if decisions.get(dependency) != Some(&CapabilityDecision::Enabled) {
                        report.missing_capability_dependencies.push(format!(
                            "{}->{}",
                            capability.id(),
                            dependency.id()
                        ));
                    }
                }
                let (positive, off_profile) =
                    validate_enabled(&mut report, &manifest.manifest_sha256, row);
                verification.positive_artifacts =
                    verification.positive_artifacts.saturating_add(positive);
                verification.off_profile_refusals = verification
                    .off_profile_refusals
                    .saturating_add(off_profile);
            }
            CapabilityDecision::Disabled => {
                verification.disabled_capabilities =
                    verification.disabled_capabilities.saturating_add(1);
                let lanes = validate_disabled(&mut report, &manifest.manifest_sha256, row);
                verification.deterministic_refusal_lanes = verification
                    .deterministic_refusal_lanes
                    .saturating_add(lanes);
            }
        }
    }

    report.invalid_manifest_pins.sort();
    report.invalid_manifest_pins.dedup();
    report.missing_enabled_evidence.sort();
    report.missing_enabled_evidence.dedup();
    report.missing_disabled_refusals.sort();
    report.missing_disabled_refusals.dedup();
    report.unexpected_evidence.sort();
    report.unexpected_evidence.dedup();
    report.wrong_evidence_bindings.sort();
    report.wrong_evidence_bindings.dedup();
    report.wrong_refusal_kind.sort();
    report.wrong_refusal_kind.dedup();
    report.missing_capability_dependencies.sort();
    report.missing_capability_dependencies.dedup();
    report.invalid_positive_evidence.sort();
    report.invalid_positive_evidence.dedup();
    report.missing_positive_requirements.sort();
    report.missing_positive_requirements.dedup();
    report.unexpected_positive_requirements.sort();
    report.unexpected_positive_requirements.dedup();
    report.invalid_refusal_evidence.sort();
    report.invalid_refusal_evidence.dedup();
    report.nondeterministic_refusals.sort();
    report.nondeterministic_refusals.dedup();
    report.state_changing_refusals.sort();
    report.state_changing_refusals.dedup();

    if report.any() {
        Err(ConditionalCompanionError::Incomplete(Box::new(report)))
    } else {
        Ok(verification)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REVIEW_REQS: &[&str] = &["10.5"];
    const CI_REQS: &[&str] = &["11.4"];
    const SCAN_REQS: &[&str] = &["10.4", "10.6"];
    const RELEASE_REQS: &[&str] = &["12.1", "12.2", "12.3"];
    const AGENT_REQS: &[&str] = &["11.1", "11.2", "11.3", "11.5", "11.6"];
    const INTENT_REQS: &[&str] = &["11.1", "11.2", "11.3", "11.5"];
    const REDACTION_REQS: &[&str] = &["13.1", "13.2", "13.3", "13.4"];
    const REGIONAL_REQS: &[&str] = &["13.1", "13.3"];
    const EXPORT_REQS: &[&str] = &["14.3"];

    fn digest(fill: u8) -> [u8; 32] {
        [fill; 32]
    }

    fn requirements(capability: CompanionCapability) -> &'static [&'static str] {
        match capability {
            CompanionCapability::ReviewCompanion => REVIEW_REQS,
            CompanionCapability::CiEvidence => CI_REQS,
            CompanionCapability::ScanEvidence => SCAN_REQS,
            CompanionCapability::ArtifactRelease => RELEASE_REQS,
            CompanionCapability::AgentRunExtended => AGENT_REQS,
            CompanionCapability::IntentBinding => INTENT_REQS,
            CompanionCapability::RedactionExecution => REDACTION_REQS,
            CompanionCapability::RegionalGitBody => REGIONAL_REQS,
            CompanionCapability::HttpProofExport => EXPORT_REQS,
        }
    }

    fn entry(capability: CompanionCapability, decision: CapabilityDecision) -> CapabilityEntry {
        CapabilityEntry {
            capability,
            decision,
            activation: ActivationFacts::signed_manifest_only(),
        }
    }

    fn manifest<'a>(entries: &'a [CapabilityEntry]) -> SignedFd00eManifest<'a> {
        SignedFd00eManifest {
            schema_version: FD00E_MANIFEST_SCHEMA_VERSION,
            manifest_sha256: digest(0x11),
            compensating_refusals_sha256: digest(0x12),
            signer_identity: "fd00e-signer",
            signature_sha256: digest(0x13),
            signature_verified: true,
            signature_binds_manifest: true,
            signer_authorized: true,
            entries,
        }
    }

    fn entries(decision: CapabilityDecision) -> Vec<CapabilityEntry> {
        CompanionCapability::all()
            .into_iter()
            .map(|capability| entry(capability, decision))
            .collect()
    }

    fn positive(capability: CompanionCapability) -> PositiveArtifact<'static> {
        PositiveArtifact {
            capability,
            manifest_sha256: digest(0x11),
            artifact_sha256: digest(0x21),
            producer: "checkpoint-tests",
            test_selector: "conditional_companion::tests::positive",
            passed_cases: 1,
            requirements: requirements(capability),
        }
    }

    fn observation(code: &'static str, fill: u8) -> RefusalObservation<'static> {
        RefusalObservation {
            code,
            position: 0,
            state_before_sha256: digest(fill),
            state_after_sha256: digest(fill),
        }
    }

    fn refusal_for(
        capability: CompanionCapability,
        kind: RefusalEvidenceKind,
    ) -> RefusalEvidence<'static> {
        let observation = observation("ERR_RECORD_NOT_ENABLED", 0x31);
        RefusalEvidence {
            kind,
            capability,
            manifest_sha256: digest(0x11),
            artifact_sha256: digest(0x32),
            producer: "checkpoint-tests",
            test_selector: kind.id(),
            first: observation,
            repeated: observation,
        }
    }

    fn evidence_row(
        capability: CompanionCapability,
        decision: CapabilityDecision,
    ) -> CapabilityEvidence<'static> {
        let mut row = CapabilityEvidence::empty(capability);
        match decision {
            CapabilityDecision::Enabled => {
                row.off_profile_refusal =
                    Some(refusal_for(capability, RefusalEvidenceKind::OffProfile));
            }
            CapabilityDecision::Disabled => {
                row.install_refusal = Some(refusal_for(
                    capability,
                    RefusalEvidenceKind::DisabledInstall,
                ));
                row.admission_refusal = Some(refusal_for(
                    capability,
                    RefusalEvidenceKind::DisabledAdmission,
                ));
                row.replay_refusal =
                    Some(refusal_for(capability, RefusalEvidenceKind::DisabledReplay));
            }
        }
        row
    }

    fn rows_for(decision: CapabilityDecision) -> Vec<CapabilityEvidence<'static>> {
        CompanionCapability::all()
            .into_iter()
            .map(|capability| {
                let mut row = evidence_row(capability, decision);
                if decision == CapabilityDecision::Enabled {
                    row.positive = vec![positive(capability)];
                }
                row
            })
            .collect()
    }

    fn evaluate(
        entries: &[CapabilityEntry],
        rows: &[CapabilityEvidence<'static>],
    ) -> Result<ConditionalCompanionVerification, ConditionalCompanionError> {
        let manifest = manifest(entries);
        evaluate_conditional_companion_checkpoint(
            CONDITIONAL_COMPANION_SCHEMA_VERSION,
            &manifest,
            rows,
        )
    }

    fn incomplete(
        result: Result<ConditionalCompanionVerification, ConditionalCompanionError>,
    ) -> ConditionalCompanionIncomplete {
        match result {
            Err(ConditionalCompanionError::Incomplete(report)) => *report,
            Ok(_) => panic!("checkpoint unexpectedly passed"),
        }
    }

    #[test]
    fn canonical_inventory_is_closed_and_covers_the_checkpoint_families() {
        let capabilities = CompanionCapability::all();
        assert_eq!(capabilities.len(), 9);
        let mut ids = BTreeSet::new();
        let mut families = BTreeSet::new();
        for capability in capabilities {
            assert!(ids.insert(capability.id()));
            assert!(!capability.requirements().is_empty());
            families.insert(capability.family().id());
        }
        assert_eq!(
            families,
            BTreeSet::from(["review", "ci", "agent", "redaction", "export"])
        );
        assert_eq!(
            CompanionCapability::ScanEvidence.requirements(),
            &["10.4", "10.6"]
        );
        assert_eq!(
            CompanionCapability::HttpProofExport.requirements(),
            &["14.3"]
        );
        let covered = capabilities
            .iter()
            .flat_map(|capability| capability.requirements().iter().copied())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            covered,
            BTreeSet::from([
                "10.4", "10.5", "10.6", "11.1", "11.2", "11.3", "11.4", "11.5", "11.6", "12.1",
                "12.2", "12.3", "13.1", "13.2", "13.3", "13.4", "14.3",
            ])
        );
        assert_eq!(
            CompanionCapability::RegionalGitBody.companion_dependencies(),
            &[CompanionCapability::RedactionExecution]
        );
    }

    #[test]
    fn all_disabled_manifest_passes_with_three_deterministic_lanes_each() {
        let entries = entries(CapabilityDecision::Disabled);
        let rows = rows_for(CapabilityDecision::Disabled);
        let verified = evaluate(&entries, &rows).unwrap();
        assert_eq!(verified.enabled_capabilities, 0);
        assert_eq!(verified.disabled_capabilities, 9);
        assert_eq!(verified.positive_artifacts, 0);
        assert_eq!(verified.off_profile_refusals, 0);
        assert_eq!(verified.deterministic_refusal_lanes, 27);
    }

    #[test]
    fn all_enabled_manifest_passes_with_positive_and_off_profile_evidence() {
        let entries = entries(CapabilityDecision::Enabled);
        let rows = rows_for(CapabilityDecision::Enabled);
        let verified = evaluate(&entries, &rows).unwrap();
        assert_eq!(verified.enabled_capabilities, 9);
        assert_eq!(verified.disabled_capabilities, 0);
        assert_eq!(verified.positive_artifacts, 9);
        assert_eq!(verified.off_profile_refusals, 9);
        assert_eq!(verified.deterministic_refusal_lanes, 0);
    }

    #[test]
    fn mixed_signed_states_require_their_own_evidence_polarities() {
        let entries = CompanionCapability::all()
            .into_iter()
            .map(|capability| {
                let decision = if matches!(
                    capability,
                    CompanionCapability::ReviewCompanion
                        | CompanionCapability::ScanEvidence
                        | CompanionCapability::HttpProofExport
                ) {
                    CapabilityDecision::Enabled
                } else {
                    CapabilityDecision::Disabled
                };
                entry(capability, decision)
            })
            .collect::<Vec<_>>();
        let rows = entries
            .iter()
            .map(|entry| {
                let mut row = evidence_row(entry.capability, entry.decision);
                if entry.decision == CapabilityDecision::Enabled {
                    row.positive = vec![positive(entry.capability)];
                }
                row
            })
            .collect::<Vec<_>>();
        let verified = evaluate(&entries, &rows).unwrap();
        assert_eq!(verified.enabled_capabilities, 3);
        assert_eq!(verified.disabled_capabilities, 6);
        assert_eq!(verified.positive_artifacts, 3);
        assert_eq!(verified.off_profile_refusals, 3);
        assert_eq!(verified.deterministic_refusal_lanes, 18);
    }

    #[test]
    fn wrong_schema_unsigned_manifest_bad_pins_and_activation_channels_fail() {
        let mut entries = entries(CapabilityDecision::Disabled);
        if let Some(first) = entries.first_mut() {
            first.activation.cli_flag_used = true;
        }
        let rows = rows_for(CapabilityDecision::Disabled);
        let mut manifest = manifest(&entries);
        manifest.schema_version = "m4-fd00e-capability-manifest/v0";
        manifest.manifest_sha256 = [0; 32];
        manifest.signature_verified = false;
        manifest.signer_identity = "not stable";
        let report = incomplete(evaluate_conditional_companion_checkpoint(
            "m4-conditional-companion/v0",
            &manifest,
            &rows,
        ));
        assert!(report.wrong_schema_version);
        assert!(report.wrong_manifest_schema_version);
        assert!(report.unsigned_or_unauthorized_manifest);
        assert!(report
            .invalid_manifest_pins
            .iter()
            .any(|pin| pin == "manifest_sha256"));
        assert!(report
            .invalid_manifest_pins
            .iter()
            .any(|pin| pin == "signer_identity"));
        assert_eq!(
            report.invalid_activation_provenance,
            vec![CompanionCapability::ReviewCompanion]
        );
    }

    #[test]
    fn missing_and_duplicate_manifest_entries_are_not_explicit_scope_decisions() {
        let mut entries = entries(CapabilityDecision::Disabled);
        entries.push(entries[0]);
        entries.remove(1);
        let rows = rows_for(CapabilityDecision::Disabled);
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(
            report.duplicate_capabilities,
            vec![CompanionCapability::ReviewCompanion]
        );
        assert_eq!(
            report.missing_capabilities,
            vec![CompanionCapability::CiEvidence]
        );
    }

    #[test]
    fn enabled_capability_needs_nonempty_positive_and_off_profile_refusal() {
        let entries = entries(CapabilityDecision::Enabled);
        let rows = CompanionCapability::all()
            .into_iter()
            .map(CapabilityEvidence::empty)
            .collect::<Vec<_>>();
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(report.missing_evidence_rows.len(), 0);
        assert_eq!(report.missing_enabled_evidence.len(), 18);
        assert!(report
            .missing_enabled_evidence
            .contains(&"review-companion:positive".to_owned()));
        assert!(report
            .missing_enabled_evidence
            .contains(&"review-companion:off-profile".to_owned()));
    }

    #[test]
    fn enabled_positive_artifact_must_be_nonvacuous_and_owned() {
        let entries = entries(CapabilityDecision::Enabled);
        let mut rows = rows_for(CapabilityDecision::Enabled);
        let first = rows
            .first_mut()
            .and_then(|row| row.positive.first_mut())
            .unwrap();
        first.passed_cases = 0;
        first.artifact_sha256 = [0; 32];
        first.requirements = &["10.5", "not-a-requirement", "10.5"];
        let report = incomplete(evaluate(&entries, &rows));
        assert!(report
            .invalid_positive_evidence
            .iter()
            .any(|failure| failure.contains("artifact_sha256")));
        assert!(report
            .invalid_positive_evidence
            .iter()
            .any(|failure| failure.contains("passed_cases")));
        assert!(report
            .invalid_positive_evidence
            .iter()
            .any(|failure| failure.contains("requirements.duplicate")));
        assert!(report
            .unexpected_positive_requirements
            .iter()
            .any(|failure| failure.contains("not-a-requirement")));
    }

    #[test]
    fn enabled_positive_coverage_must_include_every_owned_requirement() {
        let entries = entries(CapabilityDecision::Enabled);
        let mut rows = rows_for(CapabilityDecision::Enabled);
        rows[2].positive[0].requirements = &["10.4"];
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(
            report.missing_positive_requirements,
            vec!["scan-evidence:10.6".to_owned()]
        );
    }

    #[test]
    fn disabled_capability_needs_install_admission_and_replay_refusals() {
        let entries = entries(CapabilityDecision::Disabled);
        let mut rows = rows_for(CapabilityDecision::Disabled);
        rows[0].install_refusal = None;
        rows[1].admission_refusal = None;
        rows[2].replay_refusal = None;
        rows[3].positive = vec![positive(CompanionCapability::ArtifactRelease)];
        rows[4].off_profile_refusal = Some(refusal_for(
            CompanionCapability::AgentRunExtended,
            RefusalEvidenceKind::OffProfile,
        ));
        let report = incomplete(evaluate(&entries, &rows));
        assert!(report
            .missing_disabled_refusals
            .contains(&"review-companion:install".to_owned()));
        assert!(report
            .missing_disabled_refusals
            .contains(&"ci-evidence:admission".to_owned()));
        assert!(report
            .missing_disabled_refusals
            .contains(&"scan-evidence:replay".to_owned()));
        assert!(report
            .unexpected_evidence
            .contains(&"artifact-release:positive".to_owned()));
        assert!(report
            .unexpected_evidence
            .contains(&"agentrun-extended:off-profile".to_owned()));
    }

    #[test]
    fn enabled_capability_cannot_substitute_disabled_lanes_for_off_profile_evidence() {
        let entries = entries(CapabilityDecision::Enabled);
        let mut rows = rows_for(CapabilityDecision::Enabled);
        rows[0].install_refusal = Some(refusal_for(
            CompanionCapability::ReviewCompanion,
            RefusalEvidenceKind::DisabledInstall,
        ));
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(
            report.unexpected_evidence,
            vec!["review-companion:install".to_owned()]
        );
    }

    #[test]
    fn refusal_metadata_and_state_digests_must_be_well_formed() {
        let entries = entries(CapabilityDecision::Disabled);
        let mut rows = rows_for(CapabilityDecision::Disabled);
        let mut bad = refusal_for(
            CompanionCapability::ReviewCompanion,
            RefusalEvidenceKind::DisabledInstall,
        );
        bad.artifact_sha256 = [0; 32];
        bad.producer = "bad producer";
        bad.test_selector = "";
        bad.first.code = "not-enabled";
        bad.first.state_before_sha256 = [0; 32];
        rows[0].install_refusal = Some(bad);
        let report = incomplete(evaluate(&entries, &rows));
        for expected in [
            "artifact_sha256",
            "producer",
            "test_selector",
            "first.code",
            "first.state_digest",
        ] {
            assert!(
                report
                    .invalid_refusal_evidence
                    .iter()
                    .any(|failure| failure.contains(expected)),
                "missing {expected}"
            );
        }
    }

    #[test]
    fn state_changing_refusal_is_not_unchanged_state_evidence() {
        let entries = entries(CapabilityDecision::Disabled);
        let mut rows = rows_for(CapabilityDecision::Disabled);
        let mut bad = refusal_for(
            CompanionCapability::ReviewCompanion,
            RefusalEvidenceKind::DisabledAdmission,
        );
        bad.first.state_after_sha256 = digest(0x99);
        bad.repeated = bad.first;
        rows[0].admission_refusal = Some(bad);
        let report = incomplete(evaluate(&entries, &rows));
        assert!(report
            .state_changing_refusals
            .contains(&"review-companion:admission:first".to_owned()));
        assert!(report
            .state_changing_refusals
            .contains(&"review-companion:admission:repeated".to_owned()));
    }

    #[test]
    fn different_repeated_refusal_is_not_deterministic() {
        let entries = entries(CapabilityDecision::Disabled);
        let mut rows = rows_for(CapabilityDecision::Disabled);
        let mut bad = refusal_for(
            CompanionCapability::ReviewCompanion,
            RefusalEvidenceKind::DisabledReplay,
        );
        bad.repeated.code = "ERR_RECORD_MALFORMED";
        rows[0].replay_refusal = Some(bad);
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(
            report.nondeterministic_refusals,
            vec!["review-companion:replay".to_owned()]
        );
    }

    #[test]
    fn duplicate_and_missing_evidence_rows_are_reported_without_hiding_state_failures() {
        let entries = entries(CapabilityDecision::Disabled);
        let mut rows = rows_for(CapabilityDecision::Disabled);
        let duplicate = rows[0].clone();
        rows.remove(1);
        rows.push(duplicate);
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(
            report.missing_evidence_rows,
            vec![CompanionCapability::CiEvidence]
        );
        assert_eq!(
            report.duplicate_evidence_rows,
            vec![CompanionCapability::ReviewCompanion]
        );
    }

    #[test]
    fn enabled_regional_git_body_requires_redaction_execution() {
        let entries = CompanionCapability::all()
            .into_iter()
            .map(|capability| {
                let decision = if capability == CompanionCapability::RegionalGitBody {
                    CapabilityDecision::Enabled
                } else {
                    CapabilityDecision::Disabled
                };
                entry(capability, decision)
            })
            .collect::<Vec<_>>();
        let rows = entries
            .iter()
            .map(|entry| {
                let mut row = evidence_row(entry.capability, entry.decision);
                if entry.decision == CapabilityDecision::Enabled {
                    row.positive = vec![positive(entry.capability)];
                }
                row
            })
            .collect::<Vec<_>>();
        let report = incomplete(evaluate(&entries, &rows));
        assert_eq!(
            report.missing_capability_dependencies,
            vec!["regional-git-body->redaction-execution".to_owned()]
        );
    }

    #[test]
    fn evidence_must_bind_the_exact_capability_manifest_and_refusal_lane() {
        let entries = entries(CapabilityDecision::Enabled);
        let mut rows = rows_for(CapabilityDecision::Enabled);
        rows[0].positive[0].capability = CompanionCapability::CiEvidence;
        rows[0].positive[0].manifest_sha256 = digest(0x99);
        if let Some(off_profile) = &mut rows[0].off_profile_refusal {
            off_profile.kind = RefusalEvidenceKind::DisabledAdmission;
            off_profile.manifest_sha256 = digest(0x98);
        }
        let report = incomplete(evaluate(&entries, &rows));
        assert!(report
            .wrong_evidence_bindings
            .contains(&"review-companion:positive[0]:capability:ci-evidence".to_owned()));
        assert!(report
            .wrong_evidence_bindings
            .contains(&"review-companion:positive[0]:manifest_sha256".to_owned()));
        assert!(report
            .wrong_evidence_bindings
            .contains(&"review-companion:off-profile:manifest_sha256".to_owned()));
        assert_eq!(
            report.wrong_refusal_kind,
            vec!["review-companion:off-profile:attested:admission".to_owned()]
        );
    }

    #[test]
    fn error_display_is_stable_and_success_counts_are_deterministic() {
        let entries = entries(CapabilityDecision::Disabled);
        let rows = rows_for(CapabilityDecision::Disabled);
        let verified = evaluate(&entries, &rows).unwrap();
        assert_eq!(verified.deterministic_refusal_lanes, 27);

        let report = incomplete(evaluate(&entries, &[]));
        let error = ConditionalCompanionError::Incomplete(Box::new(report));
        let text = error.to_string();
        assert!(text.starts_with("ERR_CONDITIONAL_COMPANION_INCOMPLETE"));
        assert!(text.contains("missing_rows=9"));
        assert_eq!(error.class(), ErrorClass::InvalidInput);
    }
}
