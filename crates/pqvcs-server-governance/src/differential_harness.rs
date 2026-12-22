//! Blind differential harness for the selected detector and Gitleaks 8.30.1 (task 5.10).
//!
//! The harness is a sans-I/O typed boundary. It composes the task-5.23 provider
//! adapter with one injected comparator seam; it does not spawn Gitleaks, read
//! its JSON, measure its executable, or claim that an external artifact exists.
//! A production host adapter must do those things and present only redacted,
//! typed comparator output here. The comparator identity is exact: tool
//! `gitleaks`, version `8.30.1`, full redaction, and a configuration digest
//! bound to the same authorized rule-manifest digest as the selected engine.
//!
//! Blinding is structural at this boundary and attested at the evidence
//! boundary. [`BlindCaseInput`] has no expected-finding or oracle-label field,
//! and the comparator request cannot see the selected engine's output. The
//! externally supplied [`BlindingDeclaration`] records the corpus, generator
//! and label-manifest digests plus the host fact that labels remained sealed
//! until after both runs. This module verifies that declaration's shape, not
//! the external fact itself.
//!
//! The comparison unit is one rule on one logical input file. Only complete
//! paired outputs are compared: selected unknowns, provider skips or failures,
//! adapter output capping, comparator skips/unknowns, malformed comparator
//! output and wrong-input comparator digests are inconclusive evidence, never
//! clean agreement. In complete outputs a rule/file pair is `BothClean`,
//! `BothMatched`, `CountMismatch`, `SelectedOnly` or `ComparatorOnly`.
//! Disagreements are recorded per rule with redacted counts and file indexes;
//! no input bytes, secret bytes, match text or rule-pattern bytes are present.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest;

use crate::detector_provider_adapter::{
    validate_scan_input_shape, AdapterRunReport, AdapterRunStatus, DetectorProvider,
    DetectorProviderAdapter, FileScanOutcome, ProviderSelection,
};
use crate::signed_rule_loader::{AuthorizedRuleSet, RuleSetVersion};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::seams::{
    ensure_adapter_profile, AdapterKind, AdapterProfile, SeamAdapter,
};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_server_ops::scan_input::{logical_input, reconstruct, LogicalInput};

/// Schema identifier for this typed evidence record.
pub const HARNESS_SCHEMA_VERSION: &str = "m4-detector-differential/v1";
/// Exact comparator tool identifier accepted by the harness.
pub const GITLEAKS_TOOL_ID: &[u8] = b"gitleaks";
/// Exact comparator version required by task 5.10.
pub const GITLEAKS_VERSION: &[u8] = b"8.30.1";
/// Largest opaque case identifier carried in a report.
pub const MAX_CASE_ID_BYTES: usize = 128;

const DEFAULT_MAX_CASES: usize = 4_096;
const DEFAULT_MAX_FILES_PER_CASE: usize = 1_024;
const DEFAULT_MAX_RULES: usize = 1_024;
const DEFAULT_MAX_FINDINGS_PER_FILE: usize = 4_096;
const DEFAULT_MAX_RECORDED_DISAGREEMENTS: usize = 4_096;
const DEFAULT_MAX_TOTAL_LOGICAL_BYTES: usize = pqvcs_server_ops::scan_input::MAX_LOGICAL_BYTES;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn u64_len(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u64_len(bytes.len()).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Finite limits for harness execution and evidence compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferentialLimits {
    max_cases: usize,
    max_files_per_case: usize,
    max_rules: usize,
    max_findings_per_file: usize,
    max_recorded_disagreements: usize,
    max_total_logical_bytes: usize,
}

impl DifferentialLimits {
    /// Constructs nonzero limits. The total logical-input cap may tighten but
    /// not exceed the scanner-input cap.
    pub fn new(
        max_cases: usize,
        max_files_per_case: usize,
        max_rules: usize,
        max_findings_per_file: usize,
        max_recorded_disagreements: usize,
        max_total_logical_bytes: usize,
    ) -> Result<Self, DifferentialError> {
        if max_cases == 0
            || max_files_per_case == 0
            || max_rules == 0
            || max_findings_per_file == 0
            || max_recorded_disagreements == 0
            || max_total_logical_bytes == 0
            || max_total_logical_bytes > pqvcs_server_ops::scan_input::MAX_LOGICAL_BYTES
        {
            Err(DifferentialError::new(
                DifferentialErrorKind::BoundExceeded,
                0,
                "limits",
            ))
        } else {
            Ok(Self {
                max_cases,
                max_files_per_case,
                max_rules,
                max_findings_per_file,
                max_recorded_disagreements,
                max_total_logical_bytes,
            })
        }
    }

    /// Conservative interface defaults.
    pub fn interface_default() -> Self {
        Self {
            max_cases: DEFAULT_MAX_CASES,
            max_files_per_case: DEFAULT_MAX_FILES_PER_CASE,
            max_rules: DEFAULT_MAX_RULES,
            max_findings_per_file: DEFAULT_MAX_FINDINGS_PER_FILE,
            max_recorded_disagreements: DEFAULT_MAX_RECORDED_DISAGREEMENTS,
            max_total_logical_bytes: DEFAULT_MAX_TOTAL_LOGICAL_BYTES,
        }
    }

    /// Maximum cases in one closed evidence inventory.
    pub const fn max_cases(self) -> usize {
        self.max_cases
    }

    /// Maximum files in one case.
    pub const fn max_files_per_case(self) -> usize {
        self.max_files_per_case
    }

    /// Maximum rules covered by one comparator configuration.
    pub const fn max_rules(self) -> usize {
        self.max_rules
    }

    /// Maximum comparator findings accepted for one file.
    pub const fn max_findings_per_file(self) -> usize {
        self.max_findings_per_file
    }

    /// Maximum detailed disagreement rows recorded in one case.
    pub const fn max_recorded_disagreements(self) -> usize {
        self.max_recorded_disagreements
    }

    /// Maximum logical bytes prepared for one case.
    pub const fn max_total_logical_bytes(self) -> usize {
        self.max_total_logical_bytes
    }
}

impl Default for DifferentialLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Why harness execution or compilation failed before evidence could be compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DifferentialErrorKind {
    /// An identifier, declaration or report shape is malformed.
    Malformed,
    /// Required evidence or coverage is missing.
    Incomplete,
    /// A closed inventory contains duplicates, orphans or inconsistent rows.
    RegistryIncomplete,
    /// A declared finite bound was exceeded.
    BoundExceeded,
    /// Exact scope, ruleset, input or identity pins differ.
    ScopeMismatch,
    /// The comparator is not exactly Gitleaks 8.30.1.
    ComparatorIdentityMismatch,
    /// The comparator output is not fully redacted.
    ComparatorRedactionNotFull,
    /// The comparator configuration does not cover exactly the authorized rules.
    ComparatorCoverageMismatch,
    /// The selected adapter refused before producing a scan report.
    AdapterRefused,
    /// A simulation adapter was presented when production evidence was required.
    SimulationAdapterInProduction,
}

impl DifferentialErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Malformed => "ERR_DIFFERENTIAL_MALFORMED",
            Self::Incomplete => "ERR_DIFFERENTIAL_INCOMPLETE",
            Self::RegistryIncomplete => "ERR_DIFFERENTIAL_REGISTRY_INCOMPLETE",
            Self::BoundExceeded => "ERR_DIFFERENTIAL_BOUND_EXCEEDED",
            Self::ScopeMismatch => "ERR_DIFFERENTIAL_SCOPE_MISMATCH",
            Self::ComparatorIdentityMismatch => "ERR_DIFFERENTIAL_COMPARATOR_IDENTITY_MISMATCH",
            Self::ComparatorRedactionNotFull => "ERR_DIFFERENTIAL_COMPARATOR_REDACTION_NOT_FULL",
            Self::ComparatorCoverageMismatch => "ERR_DIFFERENTIAL_COMPARATOR_COVERAGE_MISMATCH",
            Self::AdapterRefused => "ERR_DIFFERENTIAL_ADAPTER_REFUSED",
            Self::SimulationAdapterInProduction => "ERR_DIFFERENTIAL_SIMULATION_ADAPTER",
        }
    }

    /// Broad canonical error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::Malformed | Self::Incomplete | Self::RegistryIncomplete => {
                ErrorClass::InvalidInput
            }
            Self::BoundExceeded => ErrorClass::ResourceExhausted,
            Self::ScopeMismatch
            | Self::ComparatorIdentityMismatch
            | Self::ComparatorRedactionNotFull
            | Self::ComparatorCoverageMismatch
            | Self::AdapterRefused
            | Self::SimulationAdapterInProduction => ErrorClass::Policy,
        }
    }
}

/// Exact harness refusal. `position` is a case, file or rule index where one
/// applies and zero otherwise; `field` is stable diagnostic text. Neither input
/// bytes nor secret/rule-pattern bytes are exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferentialError {
    kind: DifferentialErrorKind,
    position: usize,
    field: &'static str,
}

impl DifferentialError {
    const fn new(kind: DifferentialErrorKind, position: usize, field: &'static str) -> Self {
        Self {
            kind,
            position,
            field,
        }
    }

    /// Refusal kind.
    pub const fn kind(self) -> DifferentialErrorKind {
        self.kind
    }

    /// Zero-based item position when applicable.
    pub const fn position(self) -> usize {
        self.position
    }

    /// Stable field or nested refusal name.
    pub const fn field(self) -> &'static str {
        self.field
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

impl fmt::Display for DifferentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at item {} field {}",
            self.code(),
            self.position,
            self.field
        )
    }
}

impl std::error::Error for DifferentialError {}

fn malformed(position: usize, field: &'static str) -> DifferentialError {
    DifferentialError::new(DifferentialErrorKind::Malformed, position, field)
}

fn scope(position: usize, field: &'static str) -> DifferentialError {
    DifferentialError::new(DifferentialErrorKind::ScopeMismatch, position, field)
}

fn registry(position: usize, field: &'static str) -> DifferentialError {
    DifferentialError::new(DifferentialErrorKind::RegistryIncomplete, position, field)
}

fn bound(position: usize, field: &'static str) -> DifferentialError {
    DifferentialError::new(DifferentialErrorKind::BoundExceeded, position, field)
}

/// Comparator output redaction state. Only `Full` is acceptable evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComparatorRedaction {
    /// Raw match or secret text may remain in the source output.
    None,
    /// Some but not all secret text is masked.
    Partial,
    /// Match and secret text are fully redacted before the typed boundary.
    Full,
}

/// Exact comparator identity and rule coverage.
///
/// The executable/configuration digests are host measurements. This boundary
/// checks exact equality and binding but does not measure either artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparatorIdentity {
    /// Tool identifier; must be `gitleaks`.
    pub tool_id: Vec<u8>,
    /// Tool version; must be `8.30.1`.
    pub version: Vec<u8>,
    /// SHA-384 of the exact comparator executable measured by the host.
    pub executable_digest: [u8; 48],
    /// SHA-384 of the exact generated comparator configuration.
    pub config_digest: [u8; 48],
    /// SHA-384 of the authorized `rulemanifest/v1` bytes translated into that configuration.
    pub ruleset_digest: [u8; 48],
    /// Rule identifiers covered by the comparator configuration, in canonical manifest order.
    pub covered_rules: Vec<Vec<u8>>,
    /// Redaction state of the typed comparator output.
    pub redaction: ComparatorRedaction,
}

impl ComparatorIdentity {
    /// Constructs an exact Gitleaks 8.30.1 identity with full redaction.
    pub fn gitleaks_8_30_1(
        executable_digest: [u8; 48],
        config_digest: [u8; 48],
        ruleset_digest: [u8; 48],
        covered_rules: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            tool_id: GITLEAKS_TOOL_ID.to_vec(),
            version: GITLEAKS_VERSION.to_vec(),
            executable_digest,
            config_digest,
            ruleset_digest,
            covered_rules,
            redaction: ComparatorRedaction::Full,
        }
    }
}

fn authorized_rule_ids(rules: &AuthorizedRuleSet<'_>) -> Vec<Vec<u8>> {
    rules
        .rules()
        .iter()
        .map(|rule| rule.rule_id().to_vec())
        .collect()
}

fn validate_comparator_identity(
    identity: &ComparatorIdentity,
    rules: &AuthorizedRuleSet<'_>,
    limits: DifferentialLimits,
) -> Result<(), DifferentialError> {
    if identity.tool_id != GITLEAKS_TOOL_ID || identity.version != GITLEAKS_VERSION {
        return Err(DifferentialError::new(
            DifferentialErrorKind::ComparatorIdentityMismatch,
            0,
            "identity",
        ));
    }
    if identity.redaction != ComparatorRedaction::Full {
        return Err(DifferentialError::new(
            DifferentialErrorKind::ComparatorRedactionNotFull,
            0,
            "redaction",
        ));
    }
    if identity.ruleset_digest != rules.version().manifest_digest {
        return Err(scope(0, "comparator.rulesetDigest"));
    }
    if rules.rules().len() > limits.max_rules {
        return Err(bound(rules.rules().len(), "rules.count"));
    }
    if identity.covered_rules != authorized_rule_ids(rules) {
        return Err(DifferentialError::new(
            DifferentialErrorKind::ComparatorCoverageMismatch,
            0,
            "coveredRules",
        ));
    }
    Ok(())
}

/// One logical input file presented to the comparator.
#[derive(Debug)]
pub struct ComparatorFileInput<'a> {
    /// Zero-based file index in the case.
    pub file_index: usize,
    /// Canonical case path used only for correlation.
    pub path: &'a [u8],
    /// Exact logical bytes after task-5.8 reconstruction and transcoding.
    pub logical_input: &'a LogicalInput,
    /// SHA-384 of those exact logical bytes.
    pub logical_digest: [u8; 48],
}

/// One blind comparator scan request. It deliberately has no expected-label
/// field and no selected-engine output.
#[derive(Debug)]
pub struct ComparatorScanRequest<'a, 'rules> {
    /// Opaque case identifier.
    pub case_id: &'a [u8],
    /// Exact authorized ruleset translated into comparator configuration.
    pub rules: &'a AuthorizedRuleSet<'rules>,
    /// Exact logical input files in case order.
    pub files: &'a [ComparatorFileInput<'a>],
    /// Maximum typed findings accepted for one file.
    pub max_findings_per_file: usize,
}

/// Why a comparator deliberately skipped one logical input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComparatorSkipReason {
    /// Input encoding or coverage is unsupported by Gitleaks.
    UnsupportedInput,
    /// Input exceeds the comparator or harness input bound.
    InputTooLarge,
    /// Comparator resource budget was exhausted.
    ResourceExhausted,
}

/// Why comparator output for one file is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComparatorUnknownKind {
    /// The comparator process crashed or exited abnormally.
    Crashed,
    /// The comparator could not be started or its output channel was unavailable.
    Unavailable,
    /// The comparator exceeded its external deadline.
    TimedOut,
    /// Typed comparator output was malformed, over-budget or internally inconsistent.
    InvalidOutput,
    /// Comparator output was not for the exact logical input in the pair.
    InputMismatch,
}

/// Redacted comparator finding coordinates. Coordinates are normalized
/// one-based inclusive byte line/column positions in the logical input, not
/// selected-engine byte spans. The type has no match or secret field by construction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ComparatorFinding {
    /// Rule identifier in the authorized manifest.
    pub rule_id: Vec<u8>,
    /// Comparator start line coordinate.
    pub start_line: u64,
    /// Comparator end line coordinate.
    pub end_line: u64,
    /// Comparator start column coordinate.
    pub start_column: u64,
    /// Comparator end column coordinate.
    pub end_column: u64,
}

/// Comparator outcome for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComparatorFileStatus {
    /// Complete output with no findings.
    Clean,
    /// Complete output with at least one finding.
    Matched,
    /// Deliberate pre-match skip; never clean agreement.
    Skipped(ComparatorSkipReason),
    /// Incomplete or failed output; never clean agreement.
    Unknown(ComparatorUnknownKind),
}

/// Typed comparator output for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparatorFileReport {
    /// Zero-based input file index.
    pub file_index: usize,
    /// Canonical path copied from the requested input file.
    pub path: Vec<u8>,
    /// SHA-384 of the logical bytes the comparator actually scanned.
    pub input_digest: [u8; 48],
    /// File outcome.
    pub status: ComparatorFileStatus,
    /// Redacted typed findings for this file.
    pub findings: Vec<ComparatorFinding>,
}

/// Typed comparator output for one blind case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparatorCaseReport {
    /// Per-file reports. Exactly one row per requested file is required.
    pub files: Vec<ComparatorFileReport>,
}

/// Why the whole comparator invocation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComparatorRunErrorKind {
    /// Process crashed or exited abnormally.
    Crashed,
    /// Comparator binary/channel unavailable.
    Unavailable,
    /// External deadline exceeded.
    TimedOut,
}

impl ComparatorRunErrorKind {
    const fn file_unknown(self) -> ComparatorUnknownKind {
        match self {
            Self::Crashed => ComparatorUnknownKind::Crashed,
            Self::Unavailable => ComparatorUnknownKind::Unavailable,
            Self::TimedOut => ComparatorUnknownKind::TimedOut,
        }
    }
}

/// Whole-comparator failure. There is no alternate-comparator fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComparatorRunFailure {
    /// Failure kind.
    pub kind: ComparatorRunErrorKind,
}

/// Injected Gitleaks comparator seam. Implementations outside this crate may
/// spawn and parse Gitleaks, but must fully redact secret/match text before
/// constructing typed findings and must enforce the per-file output bound.
pub trait DifferentialComparator: SeamAdapter {
    /// Exact comparator identity and covered rule inventory.
    fn identity(&self) -> ComparatorIdentity;

    /// Scans one blind logical-input case. A failure is terminal for this case;
    /// implementations must not substitute another comparator inside the run.
    fn scan_case(
        &mut self,
        request: ComparatorScanRequest<'_, '_>,
    ) -> Result<ComparatorCaseReport, ComparatorRunFailure>;
}

/// One blind case. The type has no expected-output or label field.
#[derive(Debug)]
pub struct BlindCaseInput<'a> {
    /// Nonempty printable ASCII opaque identifier, at most 128 bytes.
    pub case_id: &'a [u8],
    /// Exact selected-adapter scan input for this case.
    pub scan: crate::detector_provider_adapter::AdapterScanInput<'a>,
}

/// One typed entry in the canonical blind-case inventory.
///
/// The inventory contains only opaque case identifiers and logical-input-set
/// digests. It carries no oracle labels or expected findings. Its canonical
/// digest is the digest declared as [`BlindingDeclaration::case_manifest_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindCaseInventoryEntry<'a> {
    /// Opaque case identifier in canonical manifest order.
    pub case_id: &'a [u8],
    /// SHA-384 of the exact ordered logical-input set for this case.
    pub input_set_digest: [u8; 48],
}

/// Externally attested blinding provenance for the case corpus.
///
/// The digests pin immutable artifacts outside this core. The booleans are
/// host attestation inputs, not facts this module can verify. Compilation
/// refuses the evidence shape unless both are explicitly true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindingDeclaration {
    /// SHA-384 of the immutable blind-case manifest.
    pub case_manifest_digest: [u8; 48],
    /// SHA-384 of the sealed oracle-label manifest.
    pub label_manifest_digest: [u8; 48],
    /// SHA-384 of the exact case-generator artifact or source package.
    pub generator_digest: [u8; 48],
    /// Host attestation that the corpus and comparator configuration existed before the runs.
    pub generated_before_run: bool,
    /// Host attestation that oracle labels remained sealed until after both engine runs completed.
    pub labels_withheld_until_after_runs: bool,
}

impl BlindingDeclaration {
    fn validate(self) -> Result<(), DifferentialError> {
        if !self.generated_before_run {
            return Err(DifferentialError::new(
                DifferentialErrorKind::Incomplete,
                0,
                "blinding.generatedBeforeRun",
            ));
        }
        if !self.labels_withheld_until_after_runs {
            return Err(DifferentialError::new(
                DifferentialErrorKind::Incomplete,
                0,
                "blinding.labelsWithheld",
            ));
        }
        Ok(())
    }
}

/// Pairwise relation for one rule on one file in a complete paired run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PairwiseRelation {
    /// Neither engine reported the rule on this file.
    BothClean,
    /// Both engines reported the rule the same number of times.
    BothMatched,
    /// Both engines reported the rule, with different redacted occurrence counts.
    CountMismatch,
    /// Only the selected engine reported the rule.
    SelectedOnly,
    /// Only the Gitleaks comparator reported the rule.
    ComparatorOnly,
}

impl PairwiseRelation {
    /// Whether the relation is exact agreement.
    pub const fn is_agreement(self) -> bool {
        matches!(self, Self::BothClean | Self::BothMatched)
    }
}

/// Whether the outputs of a case could be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseComparisonStatus {
    /// Both sides completed and every rule/file pair was compared.
    Compared,
    /// At least one side was unknown, skipped, invalid or not paired.
    Inconclusive,
}

/// Causes that make a case incomparable. Several may be true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncomparableCauses {
    /// Selected output was unknown, capped, skipped or otherwise incomplete.
    pub selected_incomplete: bool,
    /// Comparator output was unknown or deliberately skipped.
    pub comparator_incomplete: bool,
    /// Comparator output was malformed or did not bind to the exact input digests.
    pub comparator_pairing_invalid: bool,
}

impl IncomparableCauses {
    /// Whether any cause is present.
    pub const fn any(self) -> bool {
        self.selected_incomplete || self.comparator_incomplete || self.comparator_pairing_invalid
    }
}

/// Aggregate comparator status corresponding to one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComparatorRunStatus {
    /// Every file completed with no findings.
    Clean,
    /// Every file completed and at least one finding exists.
    Matched,
    /// At least one file was skipped, unknown, malformed or incorrectly paired.
    Unknown,
}

/// Redacted detailed disagreement row for one rule/file pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDisagreement {
    /// Zero-based file index inside the case.
    pub file_index: usize,
    /// Zero-based rule index in canonical manifest order.
    pub rule_index: usize,
    /// Rule identifier copied from the manifest.
    pub rule_id: Vec<u8>,
    /// Rule tier copied from the manifest.
    pub tier: RuleTier,
    /// Exact pairwise relation; never an agreement row.
    pub relation: PairwiseRelation,
    /// Number of distinct selected-engine findings at this rule/file pair.
    pub selected_count: u64,
    /// Number of distinct comparator findings at this rule/file pair.
    pub comparator_count: u64,
}

/// Per-rule counts inside one case. Units are rule×file observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseRuleSummary {
    /// Rule identifier copied from the manifest.
    pub rule_id: Vec<u8>,
    /// Rule tier copied from the manifest.
    pub tier: RuleTier,
    /// Compared rule×file observations.
    pub observations: u64,
    /// Both engines clean.
    pub both_clean: u64,
    /// Both engines matched with equal counts.
    pub both_matched: u64,
    /// Both engines matched with unequal counts.
    pub count_mismatches: u64,
    /// Selected-only observations.
    pub selected_only: u64,
    /// Comparator-only observations.
    pub comparator_only: u64,
    /// Observations where the selected engine reported at least one finding.
    pub selected_positive: u64,
    /// Observations where the comparator reported at least one finding.
    pub comparator_positive: u64,
}

/// Execution provenance written by the harness when a case is paired.
///
/// The fields are readable evidence but are not publicly writable. This keeps
/// a caller from constructing a production-looking case report outside
/// [`DifferentialHarness::run_case`]; compilation still validates the values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaseExecutionProvenance {
    harness_profile: AdapterProfile,
    detector_adapter_profile: AdapterProfile,
    selected_provider_kind: AdapterKind,
    comparator_kind: AdapterKind,
}

impl CaseExecutionProvenance {
    /// Harness profile under which the case was executed.
    pub const fn harness_profile(self) -> AdapterProfile {
        self.harness_profile
    }

    /// Detector-adapter admission profile used for the case.
    pub const fn detector_adapter_profile(self) -> AdapterProfile {
        self.detector_adapter_profile
    }

    /// Type-level kind of the selected provider admitted for the case.
    pub const fn selected_provider_kind(self) -> AdapterKind {
        self.selected_provider_kind
    }

    /// Type-level kind of the comparator admitted for the case.
    pub const fn comparator_kind(self) -> AdapterKind {
        self.comparator_kind
    }
}

/// Redacted paired result for one blind case.
#[derive(Debug, Clone)]
pub struct PairedCaseReport {
    /// Opaque case identifier.
    pub case_id: Vec<u8>,
    /// SHA-384 of the canonical ordered logical-input set digest preimage.
    pub input_set_digest: [u8; 48],
    /// Number of files in the case.
    pub file_count: u64,
    /// Number of rules in the authorized manifest.
    pub rule_count: u64,
    /// Exact selected ruleset version used to execute this case.
    pub ruleset_version: RuleSetVersion,
    /// Exact policy scope in which that ruleset was authorized for this case.
    pub policy_scope: PolicyScope,
    provenance: CaseExecutionProvenance,
    /// Comparator identity used for this case.
    pub comparator_identity: ComparatorIdentity,
    /// Selected adapter aggregate status.
    pub selected_status: AdapterRunStatus,
    /// Comparator aggregate status.
    pub comparator_status: ComparatorRunStatus,
    /// Whether rule/file pairs were compared.
    pub comparison: CaseComparisonStatus,
    /// Exact incomparable causes.
    pub incomparable_causes: IncomparableCauses,
    /// Compared rule×file observations.
    pub observations: u64,
    /// Exact agreements.
    pub agreements: u64,
    /// Total disagreements, including any not individually recorded because of the finite cap.
    pub disagreements: u64,
    /// Whether every disagreement is individually present in `disagreement_records`.
    pub disagreement_records_complete: bool,
    /// Per-rule counts for this case.
    pub rule_summaries: Vec<CaseRuleSummary>,
    /// Redacted disagreement details, bounded by the harness limit.
    pub disagreement_records: Vec<RuleDisagreement>,
}

impl PairedCaseReport {
    /// Execution provenance recorded by the harness.
    pub const fn execution_provenance(&self) -> CaseExecutionProvenance {
        self.provenance
    }
}

/// Per-rule aggregate counts across the closed case inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerRuleDifferentialSummary {
    /// Rule identifier copied from the manifest.
    pub rule_id: Vec<u8>,
    /// Rule tier copied from the manifest.
    pub tier: RuleTier,
    /// Compared rule×file observations.
    pub observations: u64,
    /// Both engines clean.
    pub both_clean: u64,
    /// Both engines matched with equal counts.
    pub both_matched: u64,
    /// Both engines matched with unequal counts.
    pub count_mismatches: u64,
    /// Selected-only observations.
    pub selected_only: u64,
    /// Comparator-only observations.
    pub comparator_only: u64,
    /// Observations where the selected engine reported at least one finding.
    pub selected_positive: u64,
    /// Observations where the comparator reported at least one finding.
    pub comparator_positive: u64,
}

/// Explicit selected-engine promotion bars supplied by the caller.
///
/// The harness invents no promotion policy. Every value is part of the
/// recorded evidence so a later promotion gate can review exact measurements
/// against the exact bars used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedEngineBars {
    /// Minimum blind paired cases in the closed inventory.
    pub min_paired_cases: u64,
    /// Minimum fully comparable cases.
    pub min_comparable_cases: u64,
    /// Maximum incomparable cases.
    pub max_incomparable_cases: u64,
    /// Minimum comparator-positive observations required for every rule.
    pub min_comparator_positive_observations_per_rule: u64,
    /// Maximum tier-1 observations missed by the selected engine (`ComparatorOnly`).
    pub max_tier1_comparator_only: u64,
    /// Maximum tier-1 observations reported only by the selected engine.
    pub max_tier1_selected_only: u64,
    /// Maximum advisory observations missed by the selected engine.
    pub max_advisory_comparator_only: u64,
    /// Maximum advisory observations reported only by the selected engine.
    pub max_advisory_selected_only: u64,
    /// Maximum observations where both matched but occurrence counts differed.
    pub max_count_mismatches: u64,
}

/// Bar dimension evaluated in the run report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BarDimension {
    /// Closed paired-case count.
    PairedCases,
    /// Fully comparable case count.
    ComparableCases,
    /// Incomparable case count.
    IncomparableCases,
    /// Minimum comparator-positive coverage across all rules.
    ComparatorPositiveCoveragePerRule,
    /// Tier-1 comparator-only disagreements.
    Tier1ComparatorOnly,
    /// Tier-1 selected-only disagreements.
    Tier1SelectedOnly,
    /// Advisory comparator-only disagreements.
    AdvisoryComparatorOnly,
    /// Advisory selected-only disagreements.
    AdvisorySelectedOnly,
    /// Count mismatches where both engines matched.
    CountMismatches,
    /// Cases whose detailed disagreement rows were truncated; must be zero.
    TruncatedDisagreementRecords,
}

/// Whether a bar is a minimum or maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BarKind {
    /// Pass when `actual >= bar`.
    Minimum,
    /// Pass when `actual <= bar`.
    Maximum,
}

/// One exact bar evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarEvaluation {
    /// Dimension measured.
    pub dimension: BarDimension,
    /// Minimum or maximum semantics.
    pub kind: BarKind,
    /// Exact bar supplied by the caller, or zero for mandatory complete records.
    pub bar: u64,
    /// Exact measured value.
    pub actual: u64,
    /// Whether this dimension passed.
    pub passed: bool,
}

/// Aggregate outcome against the supplied bars. This is not a universal
/// correctness claim; it is only the arithmetic result over this finite blind corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DifferentialRunOutcome {
    /// Every recorded bar passed.
    BarsMet,
    /// At least one recorded bar failed.
    BarsNotMet,
}

/// Closed redacted differential evidence record.
#[derive(Debug, Clone)]
pub struct DifferentialRunReport {
    /// Schema version.
    pub schema_version: String,
    /// Exact selected ruleset version/hash evidence.
    pub ruleset_version: RuleSetVersion,
    /// Exact comparator identity.
    pub comparator_identity: ComparatorIdentity,
    /// External blinding declaration.
    pub blinding: BlindingDeclaration,
    /// Exact bars used in evaluation.
    pub bars: SelectedEngineBars,
    /// Closed paired-case inventory in input order.
    pub cases: Vec<PairedCaseReport>,
    /// Aggregated per-rule counts.
    pub per_rule: Vec<PerRuleDifferentialSummary>,
    /// Every bar evaluation, including mandatory complete-record evidence.
    pub bar_evaluations: Vec<BarEvaluation>,
    /// Aggregate outcome against these finite bars.
    pub outcome: DifferentialRunOutcome,
    /// Closed paired cases.
    pub paired_cases: u64,
    /// Fully comparable cases.
    pub comparable_cases: u64,
    /// Incomparable cases.
    pub incomparable_cases: u64,
    /// Total disagreement observations.
    pub total_disagreements: u64,
}

struct PreparedFile<'a> {
    path: &'a [u8],
    logical: LogicalInput,
    digest: [u8; 48],
}

fn valid_case_id(case_id: &[u8]) -> bool {
    !case_id.is_empty()
        && case_id.len() <= MAX_CASE_ID_BYTES
        && case_id.iter().all(|byte| (0x21u8..=0x7eu8).contains(byte))
}

fn prepare_files<'a>(
    files: &[crate::detector_provider_adapter::AdapterFileInput<'a>],
    limits: DifferentialLimits,
) -> Result<Vec<PreparedFile<'a>>, DifferentialError> {
    if files.is_empty() {
        return Err(DifferentialError::new(
            DifferentialErrorKind::Incomplete,
            0,
            "case.files",
        ));
    }
    if files.len() > limits.max_files_per_case {
        return Err(bound(files.len(), "case.files"));
    }
    let mut prepared = Vec::with_capacity(files.len());
    let mut total = 0usize;
    for (file_index, file) in files.iter().enumerate() {
        let raw = reconstruct(file.chunks).map_err(|error| {
            DifferentialError::new(
                DifferentialErrorKind::Malformed,
                file_index,
                match error.kind {
                    pqvcs_server_ops::scan_input::ScanInputErrorKind::TooLarge => "input.tooLarge",
                    _ => "input.reconstruct",
                },
            )
        })?;
        let logical = logical_input(&raw).map_err(|error| {
            DifferentialError::new(
                DifferentialErrorKind::Malformed,
                file_index,
                match error.kind {
                    pqvcs_server_ops::scan_input::ScanInputErrorKind::Utf16OddLength => {
                        "input.utf16OddLength"
                    }
                    pqvcs_server_ops::scan_input::ScanInputErrorKind::Utf16Unpaired => {
                        "input.utf16Unpaired"
                    }
                    pqvcs_server_ops::scan_input::ScanInputErrorKind::TooLarge => "input.tooLarge",
                    _ => "input.logical",
                },
            )
        })?;
        total = total.saturating_add(logical.bytes().len());
        if total > limits.max_total_logical_bytes {
            return Err(bound(file_index, "case.totalLogicalBytes"));
        }
        let digest = sha384(logical.bytes());
        prepared.push(PreparedFile {
            path: file.path,
            logical,
            digest,
        });
    }
    Ok(prepared)
}

fn input_set_digest(prepared: &[PreparedFile<'_>]) -> [u8; 48] {
    let mut preimage = b"m4-detector-differential-inputset/v1\0".to_vec();
    preimage.extend_from_slice(&u64_len(prepared.len()).to_be_bytes());
    for (file_index, file) in prepared.iter().enumerate() {
        preimage.extend_from_slice(&u64_len(file_index).to_be_bytes());
        put_len_prefixed(&mut preimage, file.path);
        preimage.extend_from_slice(&file.digest);
        preimage.extend_from_slice(&u64_len(file.logical.bytes().len()).to_be_bytes());
    }
    sha384(&preimage)
}

/// Canonical SHA-384 digest of a typed blind-case inventory.
///
/// A host generating or compiling evidence uses this value as
/// [`BlindingDeclaration::case_manifest_digest`]. The preimage is domain
/// separated and binds canonical order, case identifiers and input-set digests;
/// it contains no labels or input bytes.
pub fn canonical_case_inventory_digest(entries: &[BlindCaseInventoryEntry<'_>]) -> [u8; 48] {
    let mut preimage = b"m4-detector-differential-case-inventory/v1\0".to_vec();
    preimage.extend_from_slice(&u64_len(entries.len()).to_be_bytes());
    for (entry_index, entry) in entries.iter().enumerate() {
        preimage.extend_from_slice(&u64_len(entry_index).to_be_bytes());
        put_len_prefixed(&mut preimage, entry.case_id);
        preimage.extend_from_slice(&entry.input_set_digest);
    }
    sha384(&preimage)
}

fn checked_total(
    left: u64,
    right: u64,
    position: usize,
    field: &'static str,
) -> Result<u64, DifferentialError> {
    left.checked_add(right)
        .ok_or_else(|| bound(position, field))
}

fn selected_complete(report: &AdapterRunReport) -> bool {
    matches!(
        report.status,
        AdapterRunStatus::Clean | AdapterRunStatus::Matched
    ) && !report.causes.any()
        && report.files.iter().all(|file| {
            matches!(
                file.outcome,
                FileScanOutcome::Clean | FileScanOutcome::Matched
            )
        })
}

fn comparator_status(files: &[ComparatorFileReport], pairing_valid: bool) -> ComparatorRunStatus {
    if !pairing_valid
        || files.iter().any(|file| {
            matches!(
                file.status,
                ComparatorFileStatus::Skipped(_) | ComparatorFileStatus::Unknown(_)
            )
        })
    {
        ComparatorRunStatus::Unknown
    } else if files
        .iter()
        .any(|file| matches!(file.status, ComparatorFileStatus::Matched))
    {
        ComparatorRunStatus::Matched
    } else {
        ComparatorRunStatus::Clean
    }
}

fn referenced_line_lengths(
    logical_bytes: &[u8],
    findings: &[ComparatorFinding],
) -> BTreeMap<u64, usize> {
    let needed: BTreeSet<u64> = findings
        .iter()
        .flat_map(|finding| [finding.start_line, finding.end_line])
        .filter(|line| *line > 0)
        .collect();
    let mut lengths = BTreeMap::new();
    let Some(&last_needed) = needed.iter().next_back() else {
        return lengths;
    };
    let mut line = 1u64;
    let mut len = 0usize;
    for byte in logical_bytes {
        if *byte == b'\n' {
            if needed.contains(&line) {
                lengths.insert(line, len);
            }
            if line >= last_needed {
                return lengths;
            }
            line = line.saturating_add(1);
            len = 0;
        } else {
            len = len.saturating_add(1);
        }
    }
    if needed.contains(&line) {
        lengths.insert(line, len);
    }
    lengths
}

fn valid_finding_shape(
    finding: &ComparatorFinding,
    known_rules: &BTreeSet<&[u8]>,
    line_lengths: &BTreeMap<u64, usize>,
) -> bool {
    if !known_rules.contains(finding.rule_id.as_slice())
        || finding.start_line == 0
        || finding.end_line < finding.start_line
        || finding.start_column == 0
        || finding.end_column == 0
        || (finding.start_line == finding.end_line && finding.end_column < finding.start_column)
    {
        return false;
    }
    let Some(start_len) = line_lengths.get(&finding.start_line) else {
        return false;
    };
    let Some(end_len) = line_lengths.get(&finding.end_line) else {
        return false;
    };
    finding.start_column <= u64_len(*start_len) && finding.end_column <= u64_len(*end_len)
}

fn validate_comparator_report(
    report: ComparatorCaseReport,
    expected: &[ComparatorFileInput<'_>],
    rules: &AuthorizedRuleSet<'_>,
    max_findings: usize,
) -> Result<Vec<ComparatorFileReport>, ()> {
    if report.files.len() != expected.len() {
        return Err(());
    }
    let known_rules: BTreeSet<&[u8]> = rules.rules().iter().map(|rule| rule.rule_id()).collect();
    let mut seen = BTreeSet::new();
    let mut rows = Vec::with_capacity(report.files.len());
    for mut row in report.files.into_iter() {
        if row.file_index >= expected.len() || !seen.insert(row.file_index) {
            return Err(());
        }
        let Some(input) = expected.get(row.file_index) else {
            return Err(());
        };
        if row.input_digest != input.logical_digest || row.path != input.path {
            return Err(());
        }
        let line_lengths = referenced_line_lengths(input.logical_input.bytes(), &row.findings);
        let mut valid = row.findings.len() <= max_findings
            && row
                .findings
                .iter()
                .all(|finding| valid_finding_shape(finding, &known_rules, &line_lengths));
        valid = valid
            && match row.status {
                ComparatorFileStatus::Clean => row.findings.is_empty(),
                ComparatorFileStatus::Matched => !row.findings.is_empty(),
                ComparatorFileStatus::Skipped(_) | ComparatorFileStatus::Unknown(_) => {
                    row.findings.is_empty()
                }
            };
        if !valid {
            row.status = ComparatorFileStatus::Unknown(ComparatorUnknownKind::InvalidOutput);
            row.findings.clear();
        }
        rows.push(row);
    }
    if seen.len() != expected.len() {
        return Err(());
    }
    rows.sort_by_key(|row| row.file_index);
    Ok(rows)
}

fn failure_reports(
    expected: &[ComparatorFileInput<'_>],
    failure: ComparatorRunFailure,
) -> Vec<ComparatorFileReport> {
    expected
        .iter()
        .map(|input| ComparatorFileReport {
            file_index: input.file_index,
            path: input.path.to_vec(),
            input_digest: input.logical_digest,
            status: ComparatorFileStatus::Unknown(failure.kind.file_unknown()),
            findings: Vec::new(),
        })
        .collect()
}

fn invalid_reports(expected: &[ComparatorFileInput<'_>]) -> Vec<ComparatorFileReport> {
    expected
        .iter()
        .map(|input| ComparatorFileReport {
            file_index: input.file_index,
            path: input.path.to_vec(),
            input_digest: input.logical_digest,
            status: ComparatorFileStatus::Unknown(ComparatorUnknownKind::InvalidOutput),
            findings: Vec::new(),
        })
        .collect()
}

struct CaseComparisonInput<'a, 'rules> {
    case_id: &'a [u8],
    input_digest: [u8; 48],
    file_count: usize,
    rules: &'a AuthorizedRuleSet<'rules>,
    comparator_identity: ComparatorIdentity,
    provenance: CaseExecutionProvenance,
    selected: &'a AdapterRunReport,
    comparator: &'a [ComparatorFileReport],
    pairing_valid: bool,
    limits: DifferentialLimits,
}

fn compare_case(input: CaseComparisonInput<'_, '_>) -> PairedCaseReport {
    let CaseComparisonInput {
        case_id,
        input_digest,
        file_count,
        rules,
        comparator_identity,
        provenance,
        selected,
        comparator,
        pairing_valid,
        limits,
    } = input;
    let selected_ok = selected_complete(selected);
    let comp_status = comparator_status(comparator, pairing_valid);
    let comparator_ok = pairing_valid
        && comparator.iter().all(|row| {
            matches!(
                row.status,
                ComparatorFileStatus::Clean | ComparatorFileStatus::Matched
            )
        });
    let causes = IncomparableCauses {
        selected_incomplete: !selected_ok,
        comparator_incomplete: !comparator_ok && pairing_valid,
        comparator_pairing_invalid: !pairing_valid,
    };
    let compared = selected_ok && comparator_ok;
    let comparison = if compared {
        CaseComparisonStatus::Compared
    } else {
        CaseComparisonStatus::Inconclusive
    };

    let mut summaries: Vec<CaseRuleSummary> = rules
        .rules()
        .iter()
        .map(|rule| CaseRuleSummary {
            rule_id: rule.rule_id().to_vec(),
            tier: rule.tier(),
            observations: 0,
            both_clean: 0,
            both_matched: 0,
            count_mismatches: 0,
            selected_only: 0,
            comparator_only: 0,
            selected_positive: 0,
            comparator_positive: 0,
        })
        .collect();
    let mut disagreement_records = Vec::new();
    let mut observations = 0u64;
    let mut agreements = 0u64;
    let mut disagreements = 0u64;
    let mut records_complete = true;

    if compared {
        let rule_indexes: BTreeMap<Vec<u8>, usize> = rules
            .rules()
            .iter()
            .enumerate()
            .map(|(rule_index, rule)| (rule.rule_id().to_vec(), rule_index))
            .collect();
        let mut path_to_file = BTreeMap::new();
        for row in comparator.iter() {
            path_to_file.insert(row.path.as_slice(), row.file_index);
        }
        let mut selected_positions: BTreeMap<(usize, usize), BTreeSet<(u64, u64)>> =
            BTreeMap::new();
        for finding in &selected.evidence.findings {
            let Some(rule_index) = rules
                .rules()
                .iter()
                .position(|rule| rule.rule_id() == finding.rule_id.as_slice())
            else {
                continue;
            };
            let Some(file_index) = path_to_file.get(finding.path.as_slice()).copied() else {
                continue;
            };
            selected_positions
                .entry((file_index, rule_index))
                .or_default()
                .insert((finding.start_offset, finding.end_offset));
        }
        for row in comparator.iter() {
            let mut comparator_positions: BTreeMap<usize, BTreeSet<(u64, u64, u64, u64)>> =
                BTreeMap::new();
            for finding in &row.findings {
                if let Some(rule_index) = rule_indexes.get(&finding.rule_id) {
                    comparator_positions
                        .entry(*rule_index)
                        .or_default()
                        .insert((
                            finding.start_line,
                            finding.end_line,
                            finding.start_column,
                            finding.end_column,
                        ));
                }
            }
            for (rule_index, summary) in summaries.iter_mut().enumerate() {
                let selected_count = selected_positions
                    .get(&(row.file_index, rule_index))
                    .map_or(0, BTreeSet::len);
                let comparator_count = comparator_positions
                    .get(&rule_index)
                    .map_or(0, BTreeSet::len);
                let relation = match (selected_count, comparator_count) {
                    (0, 0) => PairwiseRelation::BothClean,
                    (left, right) if left > 0 && right > 0 && left == right => {
                        PairwiseRelation::BothMatched
                    }
                    (left, right) if left > 0 && right > 0 => PairwiseRelation::CountMismatch,
                    (left, 0) if left > 0 => PairwiseRelation::SelectedOnly,
                    (0, right) if right > 0 => PairwiseRelation::ComparatorOnly,
                    _ => PairwiseRelation::BothClean,
                };
                observations = observations.saturating_add(1);
                summary.observations = summary.observations.saturating_add(1);
                if selected_count > 0 {
                    summary.selected_positive = summary.selected_positive.saturating_add(1);
                }
                if comparator_count > 0 {
                    summary.comparator_positive = summary.comparator_positive.saturating_add(1);
                }
                match relation {
                    PairwiseRelation::BothClean => {
                        summary.both_clean = summary.both_clean.saturating_add(1);
                    }
                    PairwiseRelation::BothMatched => {
                        summary.both_matched = summary.both_matched.saturating_add(1);
                    }
                    PairwiseRelation::CountMismatch => {
                        summary.count_mismatches = summary.count_mismatches.saturating_add(1);
                    }
                    PairwiseRelation::SelectedOnly => {
                        summary.selected_only = summary.selected_only.saturating_add(1);
                    }
                    PairwiseRelation::ComparatorOnly => {
                        summary.comparator_only = summary.comparator_only.saturating_add(1);
                    }
                }
                if relation.is_agreement() {
                    agreements = agreements.saturating_add(1);
                } else {
                    disagreements = disagreements.saturating_add(1);
                    if disagreement_records.len() < limits.max_recorded_disagreements {
                        let tier = rules
                            .rules()
                            .get(rule_index)
                            .map(|rule| rule.tier())
                            .unwrap_or(RuleTier::Advisory);
                        let rule_id = rules
                            .rules()
                            .get(rule_index)
                            .map(|rule| rule.rule_id().to_vec())
                            .unwrap_or_default();
                        disagreement_records.push(RuleDisagreement {
                            file_index: row.file_index,
                            rule_index,
                            rule_id,
                            tier,
                            relation,
                            selected_count: u64_len(selected_count),
                            comparator_count: u64_len(comparator_count),
                        });
                    } else {
                        records_complete = false;
                    }
                }
            }
        }
    }

    PairedCaseReport {
        case_id: case_id.to_vec(),
        input_set_digest: input_digest,
        file_count: u64_len(file_count),
        rule_count: u64_len(rules.rules().len()),
        ruleset_version: rules.version().clone(),
        policy_scope: rules.scope(),
        provenance,
        comparator_identity,
        selected_status: selected.status,
        comparator_status: comp_status,
        comparison,
        incomparable_causes: causes,
        observations,
        agreements,
        disagreements,
        disagreement_records_complete: records_complete,
        rule_summaries: summaries,
        disagreement_records,
    }
}

/// Differential harness bound to finite limits and adapter policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferentialHarness {
    limits: DifferentialLimits,
    profile: AdapterProfile,
}

impl DifferentialHarness {
    /// Creates a harness with explicit limits and adapter profile.
    pub const fn new(limits: DifferentialLimits, profile: AdapterProfile) -> Self {
        Self { limits, profile }
    }

    /// Finite harness limits.
    pub const fn limits(self) -> DifferentialLimits {
        self.limits
    }

    /// Required adapter profile.
    pub const fn profile(self) -> AdapterProfile {
        self.profile
    }

    /// Runs one blind paired case through the selected provider adapter and
    /// the injected Gitleaks comparator seam, then records the redacted comparison.
    pub fn run_case<P, C>(
        &self,
        detector_adapter: &DetectorProviderAdapter,
        selected_provider: &mut P,
        selection: ProviderSelection,
        comparator: &mut C,
        rules: &AuthorizedRuleSet<'_>,
        case: BlindCaseInput<'_>,
    ) -> Result<PairedCaseReport, DifferentialError>
    where
        P: DetectorProvider + ?Sized,
        C: DifferentialComparator + ?Sized,
    {
        if !valid_case_id(case.case_id) {
            return Err(malformed(0, "case.id"));
        }
        if ensure_adapter_profile(selected_provider, self.profile).is_err() {
            return Err(DifferentialError::new(
                DifferentialErrorKind::SimulationAdapterInProduction,
                0,
                "selectedProvider.profile",
            ));
        }
        if ensure_adapter_profile(comparator, self.profile).is_err() {
            return Err(DifferentialError::new(
                DifferentialErrorKind::SimulationAdapterInProduction,
                0,
                "comparator.profile",
            ));
        }
        let identity = comparator.identity();
        validate_comparator_identity(&identity, rules, self.limits)?;
        validate_scan_input_shape(detector_adapter.limits(), &case.scan).map_err(|error| {
            DifferentialError::new(
                DifferentialErrorKind::AdapterRefused,
                error.position(),
                error.code(),
            )
        })?;
        let prepared = prepare_files(&case.scan.files, self.limits)?;
        let input_digest = input_set_digest(&prepared);
        let comparator_inputs: Vec<_> = prepared
            .iter()
            .enumerate()
            .filter_map(|(file_index, prepared_file)| {
                case.scan
                    .files
                    .get(file_index)
                    .map(|input| ComparatorFileInput {
                        file_index,
                        path: input.path,
                        logical_input: &prepared_file.logical,
                        logical_digest: prepared_file.digest,
                    })
            })
            .collect();
        if comparator_inputs.len() != prepared.len() {
            return Err(malformed(0, "case.files"));
        }

        let selected = detector_adapter
            .scan(selected_provider, selection, rules, case.scan)
            .map_err(|error| {
                DifferentialError::new(
                    DifferentialErrorKind::AdapterRefused,
                    error.position(),
                    error.code(),
                )
            })?;

        let request = ComparatorScanRequest {
            case_id: case.case_id,
            rules,
            files: &comparator_inputs,
            max_findings_per_file: self.limits.max_findings_per_file,
        };
        let (comparator_rows, pairing_valid) = match comparator.scan_case(request) {
            Ok(report) => match validate_comparator_report(
                report,
                &comparator_inputs,
                rules,
                self.limits.max_findings_per_file,
            ) {
                Ok(rows) => (rows, true),
                Err(()) => (invalid_reports(&comparator_inputs), false),
            },
            Err(failure) => (failure_reports(&comparator_inputs, failure), true),
        };
        let provenance = CaseExecutionProvenance {
            harness_profile: self.profile,
            detector_adapter_profile: detector_adapter.profile(),
            selected_provider_kind: selected_provider.adapter_kind(),
            comparator_kind: comparator.adapter_kind(),
        };
        Ok(compare_case(CaseComparisonInput {
            case_id: case.case_id,
            input_digest,
            file_count: prepared.len(),
            rules,
            comparator_identity: identity,
            provenance,
            selected: &selected,
            comparator: &comparator_rows,
            pairing_valid,
            limits: self.limits,
        }))
    }

    /// Compiles a closed finite evidence record, per-rule disagreement totals
    /// and exact selected-engine bar evaluations.
    ///
    /// `case_inventory` is the typed canonical blind-case inventory in manifest
    /// order. Its canonical digest must be `blinding.case_manifest_digest`, and
    /// `cases` must correspond to it exactly: same order, case identifiers and
    /// input-set digests. This binds the closed evidence to the blind corpus
    /// without exposing oracle labels to the comparison boundary.
    pub fn compile_report(
        &self,
        rules: &AuthorizedRuleSet<'_>,
        comparator_identity: &ComparatorIdentity,
        blinding: BlindingDeclaration,
        bars: SelectedEngineBars,
        case_inventory: &[BlindCaseInventoryEntry<'_>],
        cases: &[PairedCaseReport],
    ) -> Result<DifferentialRunReport, DifferentialError> {
        validate_comparator_identity(comparator_identity, rules, self.limits)?;
        blinding.validate()?;
        if cases.is_empty() {
            return Err(DifferentialError::new(
                DifferentialErrorKind::Incomplete,
                0,
                "cases",
            ));
        }
        if cases.len() > self.limits.max_cases {
            return Err(bound(cases.len(), "cases.count"));
        }
        if case_inventory.len() != cases.len() {
            return Err(registry(0, "case.inventoryLength"));
        }
        let mut inventory_ids = BTreeSet::new();
        for (index, entry) in case_inventory.iter().enumerate() {
            if !valid_case_id(entry.case_id) {
                return Err(malformed(index, "inventory.caseId"));
            }
            if !inventory_ids.insert(entry.case_id) {
                return Err(registry(index, "inventory.caseDuplicate"));
            }
        }
        if canonical_case_inventory_digest(case_inventory) != blinding.case_manifest_digest {
            return Err(scope(0, "blinding.caseManifestDigest"));
        }

        let mut case_ids = BTreeSet::new();
        for (index, case) in cases.iter().enumerate() {
            if !valid_case_id(&case.case_id) {
                return Err(malformed(index, "case.id"));
            }
            if !case_ids.insert(case.case_id.clone()) {
                return Err(registry(index, "case.duplicate"));
            }
            let Some(inventory_entry) = case_inventory.get(index) else {
                return Err(registry(index, "case.inventoryLength"));
            };
            if inventory_entry.case_id != case.case_id.as_slice() {
                return Err(registry(index, "case.inventoryId"));
            }
            if inventory_entry.input_set_digest != case.input_set_digest {
                return Err(scope(index, "case.inputSetDigest"));
            }
            if case.comparator_identity != *comparator_identity {
                return Err(scope(index, "case.comparatorIdentity"));
            }
            let provenance = case.execution_provenance();
            if self.profile == AdapterProfile::Production
                && (provenance.harness_profile() != AdapterProfile::Production
                    || provenance.detector_adapter_profile() != AdapterProfile::Production
                    || provenance.selected_provider_kind() != AdapterKind::Production
                    || provenance.comparator_kind() != AdapterKind::Production)
            {
                return Err(DifferentialError::new(
                    DifferentialErrorKind::SimulationAdapterInProduction,
                    index,
                    "case.provenance",
                ));
            }
            if case.ruleset_version != *rules.version() || case.policy_scope != rules.scope() {
                return Err(scope(index, "case.rulesetVersion"));
            }
            if case.file_count == 0 {
                return Err(DifferentialError::new(
                    DifferentialErrorKind::Incomplete,
                    index,
                    "case.files",
                ));
            }
            let file_count =
                usize::try_from(case.file_count).map_err(|_| bound(index, "case.fileCount"))?;
            if file_count > self.limits.max_files_per_case {
                return Err(bound(index, "case.fileCount"));
            }
            if case.disagreement_records.len() > self.limits.max_recorded_disagreements {
                return Err(bound(index, "case.disagreementRecords"));
            }
            if case.rule_count != u64_len(rules.rules().len()) {
                return Err(scope(index, "case.ruleCount"));
            }
            if case.rule_summaries.len() != rules.rules().len() {
                return Err(registry(index, "case.ruleSummaries"));
            }
            let Some(expected_observations) = case.file_count.checked_mul(case.rule_count) else {
                return Err(bound(index, "case.observations"));
            };
            if case.comparison == CaseComparisonStatus::Compared
                && case.observations != expected_observations
            {
                return Err(registry(index, "case.observations"));
            }
            if case.comparison == CaseComparisonStatus::Inconclusive && case.observations != 0 {
                return Err(registry(index, "case.observations"));
            }
            if checked_total(
                case.agreements,
                case.disagreements,
                index,
                "case.agreementTotal",
            )? != case.observations
            {
                return Err(registry(index, "case.agreementTotal"));
            }
            if case.comparison == CaseComparisonStatus::Compared
                && (case.incomparable_causes.any()
                    || !matches!(
                        case.selected_status,
                        AdapterRunStatus::Clean | AdapterRunStatus::Matched
                    )
                    || !matches!(
                        case.comparator_status,
                        ComparatorRunStatus::Clean | ComparatorRunStatus::Matched
                    ))
            {
                return Err(registry(index, "case.comparisonCauses"));
            }
            if case.comparison == CaseComparisonStatus::Inconclusive
                && !case.incomparable_causes.any()
            {
                return Err(registry(index, "case.comparisonCauses"));
            }

            let mut summary_observations = 0u64;
            let mut summary_agreements = 0u64;
            let mut summary_disagreements = 0u64;
            for (rule_index, summary) in case.rule_summaries.iter().enumerate() {
                let Some(rule) = rules.rules().get(rule_index) else {
                    return Err(registry(index, "case.ruleSummaryRule"));
                };
                if summary.rule_id != rule.rule_id() || summary.tier != rule.tier() {
                    return Err(registry(index, "case.ruleSummaryRule"));
                }
                let expected_rule_observations = match case.comparison {
                    CaseComparisonStatus::Compared => case.file_count,
                    CaseComparisonStatus::Inconclusive => 0,
                };
                if summary.observations != expected_rule_observations {
                    return Err(registry(index, "case.ruleSummaryObservations"));
                }
                let relation_total = checked_total(
                    summary.both_clean,
                    summary.both_matched,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let relation_total = checked_total(
                    relation_total,
                    summary.count_mismatches,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let relation_total = checked_total(
                    relation_total,
                    summary.selected_only,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let relation_total = checked_total(
                    relation_total,
                    summary.comparator_only,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let selected_positive = checked_total(
                    summary.both_matched,
                    summary.count_mismatches,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let selected_positive = checked_total(
                    selected_positive,
                    summary.selected_only,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let comparator_positive = checked_total(
                    summary.both_matched,
                    summary.count_mismatches,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                let comparator_positive = checked_total(
                    comparator_positive,
                    summary.comparator_only,
                    index,
                    "case.ruleSummaryTotals",
                )?;
                if relation_total != summary.observations
                    || selected_positive != summary.selected_positive
                    || comparator_positive != summary.comparator_positive
                {
                    return Err(registry(index, "case.ruleSummaryTotals"));
                }
                summary_observations = checked_total(
                    summary_observations,
                    summary.observations,
                    index,
                    "case.summaryTotals",
                )?;
                let agreements = checked_total(
                    summary.both_clean,
                    summary.both_matched,
                    index,
                    "case.summaryTotals",
                )?;
                summary_agreements =
                    checked_total(summary_agreements, agreements, index, "case.summaryTotals")?;
                let disagreements = checked_total(
                    summary.count_mismatches,
                    summary.selected_only,
                    index,
                    "case.summaryTotals",
                )?;
                let disagreements = checked_total(
                    disagreements,
                    summary.comparator_only,
                    index,
                    "case.summaryTotals",
                )?;
                summary_disagreements = checked_total(
                    summary_disagreements,
                    disagreements,
                    index,
                    "case.summaryTotals",
                )?;
            }
            if summary_observations != case.observations
                || summary_agreements != case.agreements
                || summary_disagreements != case.disagreements
            {
                return Err(registry(index, "case.summaryTotals"));
            }

            let mut disagreement_keys = BTreeSet::new();
            let mut recorded_by_rule_relation: BTreeMap<(usize, PairwiseRelation), u64> =
                BTreeMap::new();
            for row in &case.disagreement_records {
                let valid_relation = match row.relation {
                    PairwiseRelation::BothClean | PairwiseRelation::BothMatched => false,
                    PairwiseRelation::CountMismatch => {
                        row.selected_count > 0
                            && row.comparator_count > 0
                            && row.selected_count != row.comparator_count
                    }
                    PairwiseRelation::SelectedOnly => {
                        row.selected_count > 0 && row.comparator_count == 0
                    }
                    PairwiseRelation::ComparatorOnly => {
                        row.selected_count == 0 && row.comparator_count > 0
                    }
                };
                let valid_rule = rules.rules().get(row.rule_index).is_some_and(|rule| {
                    rule.rule_id() == row.rule_id.as_slice() && rule.tier() == row.tier
                });
                if !valid_relation
                    || !valid_rule
                    || row.file_index >= file_count
                    || row.comparator_count > u64_len(self.limits.max_findings_per_file)
                    || !disagreement_keys.insert((row.file_index, row.rule_index))
                {
                    return Err(registry(index, "case.disagreementRow"));
                }
                let key = (row.rule_index, row.relation);
                let prior = recorded_by_rule_relation.get(&key).copied().unwrap_or(0);
                recorded_by_rule_relation.insert(
                    key,
                    checked_total(prior, 1, index, "case.disagreementDistribution")?,
                );
            }
            for (rule_index, summary) in case.rule_summaries.iter().enumerate() {
                for (relation, summary_count) in [
                    (PairwiseRelation::CountMismatch, summary.count_mismatches),
                    (PairwiseRelation::SelectedOnly, summary.selected_only),
                    (PairwiseRelation::ComparatorOnly, summary.comparator_only),
                ] {
                    let recorded = recorded_by_rule_relation
                        .get(&(rule_index, relation))
                        .copied()
                        .unwrap_or(0);
                    if (case.disagreement_records_complete && recorded != summary_count)
                        || (!case.disagreement_records_complete && recorded > summary_count)
                    {
                        return Err(registry(index, "case.disagreementDistribution"));
                    }
                }
            }
            let recorded = u64_len(case.disagreement_records.len());
            if case.disagreement_records_complete && recorded != case.disagreements {
                return Err(registry(index, "case.disagreementRecords"));
            }
            if !case.disagreement_records_complete && recorded > case.disagreements {
                return Err(registry(index, "case.disagreementRecords"));
            }
        }

        let mut per_rule: Vec<PerRuleDifferentialSummary> = rules
            .rules()
            .iter()
            .map(|rule| PerRuleDifferentialSummary {
                rule_id: rule.rule_id().to_vec(),
                tier: rule.tier(),
                observations: 0,
                both_clean: 0,
                both_matched: 0,
                count_mismatches: 0,
                selected_only: 0,
                comparator_only: 0,
                selected_positive: 0,
                comparator_positive: 0,
            })
            .collect();
        let mut comparable_cases = 0u64;
        let mut truncated_cases = 0u64;
        let mut total_disagreements = 0u64;
        for (case_index, case) in cases.iter().enumerate() {
            if case.comparison == CaseComparisonStatus::Compared {
                comparable_cases =
                    checked_total(comparable_cases, 1, case_index, "aggregate.comparableCases")?;
            }
            if !case.disagreement_records_complete {
                truncated_cases =
                    checked_total(truncated_cases, 1, case_index, "aggregate.truncatedCases")?;
            }
            total_disagreements = checked_total(
                total_disagreements,
                case.disagreements,
                case_index,
                "aggregate.totalDisagreements",
            )?;
            for (rule_index, summary) in case.rule_summaries.iter().enumerate() {
                let Some(total) = per_rule.get_mut(rule_index) else {
                    continue;
                };
                total.observations = checked_total(
                    total.observations,
                    summary.observations,
                    case_index,
                    "aggregate.ruleObservations",
                )?;
                total.both_clean = checked_total(
                    total.both_clean,
                    summary.both_clean,
                    case_index,
                    "aggregate.ruleBothClean",
                )?;
                total.both_matched = checked_total(
                    total.both_matched,
                    summary.both_matched,
                    case_index,
                    "aggregate.ruleBothMatched",
                )?;
                total.count_mismatches = checked_total(
                    total.count_mismatches,
                    summary.count_mismatches,
                    case_index,
                    "aggregate.ruleCountMismatches",
                )?;
                total.selected_only = checked_total(
                    total.selected_only,
                    summary.selected_only,
                    case_index,
                    "aggregate.ruleSelectedOnly",
                )?;
                total.comparator_only = checked_total(
                    total.comparator_only,
                    summary.comparator_only,
                    case_index,
                    "aggregate.ruleComparatorOnly",
                )?;
                total.selected_positive = checked_total(
                    total.selected_positive,
                    summary.selected_positive,
                    case_index,
                    "aggregate.ruleSelectedPositive",
                )?;
                total.comparator_positive = checked_total(
                    total.comparator_positive,
                    summary.comparator_positive,
                    case_index,
                    "aggregate.ruleComparatorPositive",
                )?;
            }
        }

        let paired_cases = u64_len(cases.len());
        let Some(incomparable_cases) = paired_cases.checked_sub(comparable_cases) else {
            return Err(registry(0, "cases.comparableTotal"));
        };
        let min_comparator_positive = per_rule
            .iter()
            .map(|summary| summary.comparator_positive)
            .min()
            .unwrap_or(0);
        let tier1_comparator_only = tier_total(&per_rule, RuleTier::Quarantine, |summary| {
            summary.comparator_only
        })?;
        let tier1_selected_only = tier_total(&per_rule, RuleTier::Quarantine, |summary| {
            summary.selected_only
        })?;
        let advisory_comparator_only = tier_total(&per_rule, RuleTier::Advisory, |summary| {
            summary.comparator_only
        })?;
        let advisory_selected_only = tier_total(&per_rule, RuleTier::Advisory, |summary| {
            summary.selected_only
        })?;
        let mut count_mismatches = 0u64;
        for row in &per_rule {
            count_mismatches = checked_total(
                count_mismatches,
                row.count_mismatches,
                0,
                "aggregate.countMismatches",
            )?;
        }

        let mut evaluations = vec![
            minimum_bar(
                BarDimension::PairedCases,
                bars.min_paired_cases,
                paired_cases,
            ),
            minimum_bar(
                BarDimension::ComparableCases,
                bars.min_comparable_cases,
                comparable_cases,
            ),
            maximum_bar(
                BarDimension::IncomparableCases,
                bars.max_incomparable_cases,
                incomparable_cases,
            ),
            minimum_bar(
                BarDimension::ComparatorPositiveCoveragePerRule,
                bars.min_comparator_positive_observations_per_rule,
                min_comparator_positive,
            ),
            maximum_bar(
                BarDimension::Tier1ComparatorOnly,
                bars.max_tier1_comparator_only,
                tier1_comparator_only,
            ),
            maximum_bar(
                BarDimension::Tier1SelectedOnly,
                bars.max_tier1_selected_only,
                tier1_selected_only,
            ),
            maximum_bar(
                BarDimension::AdvisoryComparatorOnly,
                bars.max_advisory_comparator_only,
                advisory_comparator_only,
            ),
            maximum_bar(
                BarDimension::AdvisorySelectedOnly,
                bars.max_advisory_selected_only,
                advisory_selected_only,
            ),
            maximum_bar(
                BarDimension::CountMismatches,
                bars.max_count_mismatches,
                count_mismatches,
            ),
            maximum_bar(
                BarDimension::TruncatedDisagreementRecords,
                0,
                truncated_cases,
            ),
        ];
        let outcome = if evaluations.iter().all(|evaluation| evaluation.passed) {
            DifferentialRunOutcome::BarsMet
        } else {
            DifferentialRunOutcome::BarsNotMet
        };
        evaluations.shrink_to_fit();

        Ok(DifferentialRunReport {
            schema_version: HARNESS_SCHEMA_VERSION.to_string(),
            ruleset_version: rules.version().clone(),
            comparator_identity: comparator_identity.clone(),
            blinding,
            bars,
            cases: cases.to_vec(),
            per_rule,
            bar_evaluations: evaluations,
            outcome,
            paired_cases,
            comparable_cases,
            incomparable_cases,
            total_disagreements,
        })
    }
}

impl Default for DifferentialHarness {
    fn default() -> Self {
        Self::new(DifferentialLimits::default(), AdapterProfile::Production)
    }
}

fn tier_total(
    rows: &[PerRuleDifferentialSummary],
    tier: RuleTier,
    value: impl Fn(&PerRuleDifferentialSummary) -> u64,
) -> Result<u64, DifferentialError> {
    let mut total = 0u64;
    for row in rows.iter().filter(|row| row.tier == tier) {
        total = checked_total(total, value(row), 0, "aggregate.tierTotal")?;
    }
    Ok(total)
}

fn minimum_bar(dimension: BarDimension, bar: u64, actual: u64) -> BarEvaluation {
    BarEvaluation {
        dimension,
        kind: BarKind::Minimum,
        bar,
        actual,
        passed: actual >= bar,
    }
}

fn maximum_bar(dimension: BarDimension, bar: u64, actual: u64) -> BarEvaluation {
    BarEvaluation {
        dimension,
        kind: BarKind::Maximum,
        bar,
        actual,
        passed: actual <= bar,
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property 11/AT-C07/AT-C09: differential harness
    use super::*;
    use crate::detector_provider_adapter::{
        AdapterFileInput, AdapterScanInput, DetectorAdapterLimits, EmbeddedDetectorProvider,
    };
    use crate::signed_rule_loader::{RuleBytes, RuleResolution, SignedRuleLoader};
    use pqvcs_server_foundation::rec_codec::{put_b, Ctx, HashAlg, TypedId};
    use pqvcs_server_foundation::seams::AdapterKind;
    use pqvcs_server_identity::hard_authorization::PolicyScope;
    use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
    use pqvcs_server_ops::scan_input::Coverage;
    use pqvcs_wire::policy::{Policy, Rule, Voter};
    use std::collections::VecDeque;

    const ENGINE: [u8; 48] = [0x51; 48];
    const TOKEN_RULE: &[u8] = br"\btok_[A-Z0-9]{8}\b";
    const ADVISORY_RULE: &[u8] = br"\badv_[A-Z0-9]{8}\b";

    fn strict_pk(fill: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_b(&mut out, b"ML-DSA-87").unwrap();
        put_b(&mut out, &vec![fill; 2_592]).unwrap();
        out
    }

    fn scope_with_epoch(epoch: u64) -> PolicyScope {
        PolicyScope {
            domain: [1; 16],
            repo: Some([2; 16]),
            epoch,
        }
    }

    fn scope() -> PolicyScope {
        scope_with_epoch(7)
    }

    fn policy_for_scope(manifest_digest: [u8; 48], policy_scope: PolicyScope) -> Policy {
        Policy {
            domain: policy_scope.domain,
            repo: policy_scope.repo,
            epoch: policy_scope.epoch,
            previous: vec![3; 48],
            proposer_account: [4; 16],
            proposer_key: [5; 48],
            update_threshold: 1,
            voters: vec![Voter {
                account: [6; 16],
                typed_pk: strict_pk(7),
                role: 1,
            }],
            e5_human: 4,
            e5_agent: 4,
            wait_enabled: true,
            max_requests: 1,
            request_lifetime_ms: 1,
            rules: vec![Rule::Detector {
                engine: ENGINE,
                rule_set: manifest_digest,
            }],
        }
    }

    fn ruleset_for_scope(
        specs: &[(&'static [u8], RuleTier, &'static [u8])],
        policy_scope: PolicyScope,
    ) -> AuthorizedRuleSet<'static> {
        let mut ordered: Vec<_> = specs.to_vec();
        ordered.sort_by(|left, right| left.0.cmp(right.0));
        let manifest = RuleManifest {
            engine_id: b"embedded-test-0".to_vec(),
            engine_digest: ENGINE,
            overlap_bytes: 64,
            rules: ordered
                .iter()
                .map(|(rule_id, tier, bytes)| RuleEntry {
                    rule_id: rule_id.to_vec(),
                    tier: *tier,
                    rule_digest: sha384(bytes),
                })
                .collect(),
        };
        let manifest_bytes: &'static [u8] =
            Box::leak(manifest.encode().unwrap().into_boxed_slice());
        let artifacts: &'static [RuleBytes<'static>] = Box::leak(
            ordered
                .iter()
                .map(|(rule_id, _, bytes)| RuleBytes { rule_id, bytes })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        let policy = policy_for_scope(sha384(manifest_bytes), policy_scope);
        SignedRuleLoader::new(&policy, policy_scope)
            .unwrap()
            .load(RuleResolution {
                engine_digest: ENGINE,
                manifest_bytes,
                rules: artifacts,
            })
            .unwrap()
    }

    fn ruleset(specs: &[(&'static [u8], RuleTier, &'static [u8])]) -> AuthorizedRuleSet<'static> {
        ruleset_for_scope(specs, scope())
    }

    fn token_ruleset() -> AuthorizedRuleSet<'static> {
        ruleset(&[(b"runtime-token", RuleTier::Quarantine, TOKEN_RULE)])
    }

    fn mixed_ruleset() -> AuthorizedRuleSet<'static> {
        ruleset(&[
            (b"advisory-rule", RuleTier::Advisory, ADVISORY_RULE),
            (b"quarantine-rule", RuleTier::Quarantine, TOKEN_RULE),
        ])
    }

    fn runtime_token(prefix: &[u8], first: u8) -> Vec<u8> {
        let mut token = prefix.to_vec();
        for index in 0..8u8 {
            token.push(first.saturating_add(index));
        }
        token
    }

    fn leaked_file(path: &'static [u8], bytes: &[u8]) -> AdapterFileInput<'static> {
        let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
        let chunks: &'static [&[u8]] = Box::leak(vec![bytes].into_boxed_slice());
        AdapterFileInput { path, chunks }
    }

    fn scan_input(files: Vec<AdapterFileInput<'static>>) -> AdapterScanInput<'static> {
        AdapterScanInput {
            scan_context: Ctx {
                domain: scope().domain,
                journal: [9; 16],
                repo: scope().repo,
                target_log: [10; 16],
                policy_epoch: scope().epoch,
            },
            candidate: TypedId {
                alg: HashAlg::Sha384,
                digest: vec![8; 48],
            },
            policy_scope: scope(),
            files,
        }
    }

    fn blind_case(
        case_id: &'static [u8],
        files: Vec<AdapterFileInput<'static>>,
    ) -> BlindCaseInput<'static> {
        BlindCaseInput {
            case_id,
            scan: scan_input(files),
        }
    }

    fn selection() -> ProviderSelection {
        ProviderSelection {
            engine_digest: ENGINE,
            provider_has_signing_capability: false,
        }
    }

    fn identity_for(rules: &AuthorizedRuleSet<'_>) -> ComparatorIdentity {
        ComparatorIdentity::gitleaks_8_30_1(
            sha384(b"test executable measurement"),
            sha384(b"test comparator configuration"),
            rules.version().manifest_digest,
            authorized_rule_ids(rules),
        )
    }

    fn blinding() -> BlindingDeclaration {
        BlindingDeclaration {
            case_manifest_digest: sha384(b"case manifest"),
            label_manifest_digest: sha384(b"sealed labels"),
            generator_digest: sha384(b"case generator"),
            generated_before_run: true,
            labels_withheld_until_after_runs: true,
        }
    }

    fn strict_bars() -> SelectedEngineBars {
        SelectedEngineBars {
            min_paired_cases: 1,
            min_comparable_cases: 1,
            max_incomparable_cases: 0,
            min_comparator_positive_observations_per_rule: 0,
            max_tier1_comparator_only: 0,
            max_tier1_selected_only: 0,
            max_advisory_comparator_only: 0,
            max_advisory_selected_only: 0,
            max_count_mismatches: 0,
        }
    }

    fn inventory_for(cases: &[PairedCaseReport]) -> Vec<BlindCaseInventoryEntry<'_>> {
        cases
            .iter()
            .map(|case| BlindCaseInventoryEntry {
                case_id: &case.case_id,
                input_set_digest: case.input_set_digest,
            })
            .collect()
    }

    fn blinding_for(inventory: &[BlindCaseInventoryEntry<'_>]) -> BlindingDeclaration {
        let mut declaration = blinding();
        declaration.case_manifest_digest = canonical_case_inventory_digest(inventory);
        declaration
    }

    fn compile_cases(
        rules: &AuthorizedRuleSet<'_>,
        bars: SelectedEngineBars,
        cases: &[PairedCaseReport],
    ) -> Result<DifferentialRunReport, DifferentialError> {
        compile_with_harness(&harness(), rules, bars, cases)
    }

    fn compile_with_harness(
        harness: &DifferentialHarness,
        rules: &AuthorizedRuleSet<'_>,
        bars: SelectedEngineBars,
        cases: &[PairedCaseReport],
    ) -> Result<DifferentialRunReport, DifferentialError> {
        let inventory = inventory_for(cases);
        harness.compile_report(
            rules,
            &identity_for(rules),
            blinding_for(&inventory),
            bars,
            &inventory,
            cases,
        )
    }

    enum ComparatorScript {
        Matches(Vec<(usize, Vec<u8>, usize)>),
        Findings(Vec<(usize, Vec<ComparatorFinding>)>),
        Clean,
        Failure(ComparatorRunErrorKind),
        EmptyReport,
    }

    struct ScriptComparator {
        identity: ComparatorIdentity,
        scripts: VecDeque<ComparatorScript>,
        calls: usize,
        seen_coverages: Vec<Coverage>,
        seen_digests: Vec<[u8; 48]>,
    }

    impl ScriptComparator {
        fn new(identity: ComparatorIdentity, scripts: Vec<ComparatorScript>) -> Self {
            Self {
                identity,
                scripts: scripts.into(),
                calls: 0,
                seen_coverages: Vec::new(),
                seen_digests: Vec::new(),
            }
        }
    }

    impl SeamAdapter for ScriptComparator {
        const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
    }

    impl DifferentialComparator for ScriptComparator {
        fn identity(&self) -> ComparatorIdentity {
            self.identity.clone()
        }

        fn scan_case(
            &mut self,
            request: ComparatorScanRequest<'_, '_>,
        ) -> Result<ComparatorCaseReport, ComparatorRunFailure> {
            self.calls = self.calls.saturating_add(1);
            self.seen_coverages = request
                .files
                .iter()
                .map(|file| file.logical_input.coverage())
                .collect();
            self.seen_digests = request
                .files
                .iter()
                .map(|file| file.logical_digest)
                .collect();
            let script = self.scripts.pop_front().unwrap_or(ComparatorScript::Clean);
            match script {
                ComparatorScript::Failure(kind) => Err(ComparatorRunFailure { kind }),
                ComparatorScript::EmptyReport => Ok(ComparatorCaseReport { files: Vec::new() }),
                ComparatorScript::Clean => Ok(ComparatorCaseReport {
                    files: request
                        .files
                        .iter()
                        .map(|input| ComparatorFileReport {
                            file_index: input.file_index,
                            path: input.path.to_vec(),
                            input_digest: input.logical_digest,
                            status: ComparatorFileStatus::Clean,
                            findings: Vec::new(),
                        })
                        .collect(),
                }),
                ComparatorScript::Matches(matches) => Ok(ComparatorCaseReport {
                    files: request
                        .files
                        .iter()
                        .map(|input| {
                            let mut findings = Vec::new();
                            for (file_index, rule_id, count) in &matches {
                                if *file_index == input.file_index {
                                    for repeat in 0..*count {
                                        findings.push(ComparatorFinding {
                                            rule_id: rule_id.clone(),
                                            start_line: 1,
                                            end_line: 1,
                                            start_column: 1,
                                            end_column: u64_len(repeat.saturating_add(2)),
                                        });
                                    }
                                }
                            }
                            ComparatorFileReport {
                                file_index: input.file_index,
                                path: input.path.to_vec(),
                                input_digest: input.logical_digest,
                                status: if findings.is_empty() {
                                    ComparatorFileStatus::Clean
                                } else {
                                    ComparatorFileStatus::Matched
                                },
                                findings,
                            }
                        })
                        .collect(),
                }),
                ComparatorScript::Findings(rows) => Ok(ComparatorCaseReport {
                    files: request
                        .files
                        .iter()
                        .map(|input| {
                            let findings = rows
                                .iter()
                                .find_map(|(file_index, findings)| {
                                    (*file_index == input.file_index).then(|| findings.clone())
                                })
                                .unwrap_or_default();
                            ComparatorFileReport {
                                file_index: input.file_index,
                                path: input.path.to_vec(),
                                input_digest: input.logical_digest,
                                status: if findings.is_empty() {
                                    ComparatorFileStatus::Clean
                                } else {
                                    ComparatorFileStatus::Matched
                                },
                                findings,
                            }
                        })
                        .collect(),
                }),
            }
        }
    }

    struct ProductionComparator(ScriptComparator);

    impl ProductionComparator {
        fn new(identity: ComparatorIdentity, scripts: Vec<ComparatorScript>) -> Self {
            Self(ScriptComparator::new(identity, scripts))
        }
    }

    impl SeamAdapter for ProductionComparator {
        const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
    }

    impl DifferentialComparator for ProductionComparator {
        fn identity(&self) -> ComparatorIdentity {
            self.0.identity()
        }

        fn scan_case(
            &mut self,
            request: ComparatorScanRequest<'_, '_>,
        ) -> Result<ComparatorCaseReport, ComparatorRunFailure> {
            self.0.scan_case(request)
        }
    }

    struct SimulationProvider;

    impl SeamAdapter for SimulationProvider {
        const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
    }

    impl DetectorProvider for SimulationProvider {
        fn scan_file(
            &mut self,
            _request: crate::detector_provider_adapter::ProviderScanRequest<'_, '_>,
        ) -> Result<
            crate::detector_provider_adapter::ProviderFileResponse,
            crate::detector_provider_adapter::ProviderRunFailure,
        > {
            Err(
                crate::detector_provider_adapter::ProviderRunFailure::unestablished(
                    crate::detector_provider_adapter::ProviderRunError::Unavailable,
                ),
            )
        }
    }

    fn harness() -> DifferentialHarness {
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Simulation)
    }

    fn run_case(
        rules: &AuthorizedRuleSet<'_>,
        comparator: &mut ScriptComparator,
        files: Vec<AdapterFileInput<'static>>,
    ) -> Result<PairedCaseReport, DifferentialError> {
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Simulation,
        );
        harness().run_case(
            &adapter,
            &mut provider,
            selection(),
            comparator,
            rules,
            blind_case(b"case-0001", files),
        )
    }

    fn bar(report: &DifferentialRunReport, dimension: BarDimension) -> BarEvaluation {
        report
            .bar_evaluations
            .iter()
            .copied()
            .find(|evaluation| evaluation.dimension == dimension)
            .unwrap()
    }

    #[test]
    fn positive_blind_pair_compares_and_records_strict_bars() {
        let rules = token_ruleset();
        let token = runtime_token(b"tok_", b'A');
        let mut content = b"prefix ".to_vec();
        content.extend_from_slice(&token);
        content.extend_from_slice(b" suffix");
        let mut comparator = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Matches(vec![(
                0,
                b"runtime-token".to_vec(),
                1,
            )])],
        );
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"src/generated.txt", &content)],
        )
        .unwrap();
        assert_eq!(comparator.calls, 1);
        assert_eq!(case.comparison, CaseComparisonStatus::Compared);
        assert_eq!(case.selected_status, AdapterRunStatus::Matched);
        assert_eq!(case.comparator_status, ComparatorRunStatus::Matched);
        assert_eq!(case.observations, 1);
        assert_eq!(case.agreements, 1);
        assert_eq!(case.disagreements, 0);
        assert!(case.disagreement_records.is_empty());
        assert_eq!(case.rule_summaries[0].both_matched, 1);

        let mut bars = strict_bars();
        bars.min_comparator_positive_observations_per_rule = 1;
        let report = compile_cases(&rules, bars, &[case]).unwrap();
        assert_eq!(report.schema_version, HARNESS_SCHEMA_VERSION);
        assert_eq!(report.outcome, DifferentialRunOutcome::BarsMet);
        assert_eq!(report.paired_cases, 1);
        assert_eq!(report.comparable_cases, 1);
        assert_eq!(report.per_rule[0].comparator_positive, 1);
        assert!(report.bar_evaluations.iter().all(|row| row.passed));
    }

    #[test]
    fn per_rule_selected_only_and_comparator_only_are_recorded_by_tier() {
        let rules = mixed_ruleset();
        let token = runtime_token(b"tok_", b'A');
        let mut content = b"token ".to_vec();
        content.extend_from_slice(&token);
        content.push(b' ');
        let files = vec![
            leaked_file(b"a.txt", &content),
            leaked_file(b"b.txt", b"benign"),
        ];
        let mut comparator = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Matches(vec![(
                1,
                b"advisory-rule".to_vec(),
                1,
            )])],
        );
        let case = run_case(&rules, &mut comparator, files).unwrap();
        assert_eq!(case.comparison, CaseComparisonStatus::Compared);
        assert_eq!(case.observations, 4);
        assert_eq!(case.disagreements, 2);
        assert_eq!(case.disagreement_records.len(), 2);
        let tier1 = case
            .disagreement_records
            .iter()
            .find(|row| row.rule_id == b"quarantine-rule")
            .unwrap();
        assert_eq!(tier1.relation, PairwiseRelation::SelectedOnly);
        assert_eq!(tier1.tier, RuleTier::Quarantine);
        assert_eq!(tier1.file_index, 0);
        assert_eq!(tier1.selected_count, 1);
        assert_eq!(tier1.comparator_count, 0);
        let advisory = case
            .disagreement_records
            .iter()
            .find(|row| row.rule_id == b"advisory-rule")
            .unwrap();
        assert_eq!(advisory.relation, PairwiseRelation::ComparatorOnly);
        assert_eq!(advisory.tier, RuleTier::Advisory);
        assert_eq!(advisory.file_index, 1);

        let mut bars = strict_bars();
        bars.max_tier1_selected_only = 1;
        bars.max_advisory_comparator_only = 1;
        let report = compile_cases(&rules, bars, &[case]).unwrap();
        assert_eq!(report.outcome, DifferentialRunOutcome::BarsMet);
        assert_eq!(bar(&report, BarDimension::Tier1SelectedOnly).actual, 1);
        assert_eq!(bar(&report, BarDimension::AdvisoryComparatorOnly).actual, 1);
        assert_eq!(report.total_disagreements, 2);
    }

    #[test]
    fn count_mismatch_is_not_exact_agreement() {
        let rules = token_ruleset();
        let first = runtime_token(b"tok_", b'A');
        let second = runtime_token(b"tok_", b'J');
        let mut content = Vec::new();
        content.extend_from_slice(&first);
        content.push(b' ');
        content.extend_from_slice(&second);
        let mut comparator = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Matches(vec![(
                0,
                b"runtime-token".to_vec(),
                1,
            )])],
        );
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"two.txt", &content)],
        )
        .unwrap();
        assert_eq!(case.disagreements, 1);
        assert_eq!(
            case.disagreement_records[0].relation,
            PairwiseRelation::CountMismatch
        );
        assert_eq!(case.disagreement_records[0].selected_count, 2);
        assert_eq!(case.disagreement_records[0].comparator_count, 1);
        let report = compile_cases(&rules, strict_bars(), &[case]).unwrap();
        assert_eq!(report.outcome, DifferentialRunOutcome::BarsNotMet);
        assert!(!bar(&report, BarDimension::CountMismatches).passed);
    }

    #[test]
    fn comparator_failure_or_invalid_pairing_is_inconclusive_never_agreement() {
        let rules = token_ruleset();
        let token = runtime_token(b"tok_", b'A');
        let files = vec![leaked_file(b"input.txt", &token)];
        let mut failing = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Failure(ComparatorRunErrorKind::TimedOut)],
        );
        let timeout_case = run_case(&rules, &mut failing, files).unwrap();
        assert_eq!(timeout_case.comparison, CaseComparisonStatus::Inconclusive);
        assert_eq!(timeout_case.comparator_status, ComparatorRunStatus::Unknown);
        assert!(timeout_case.incomparable_causes.comparator_incomplete);
        assert!(!timeout_case.incomparable_causes.comparator_pairing_invalid);
        assert_eq!(timeout_case.observations, 0);
        assert_eq!(timeout_case.agreements, 0);

        let token = runtime_token(b"tok_", b'A');
        let files = vec![leaked_file(b"input.txt", &token)];
        let mut invalid =
            ScriptComparator::new(identity_for(&rules), vec![ComparatorScript::EmptyReport]);
        let mut invalid_case = run_case(&rules, &mut invalid, files).unwrap();
        invalid_case.case_id = b"case-0002".to_vec();
        assert_eq!(invalid_case.comparison, CaseComparisonStatus::Inconclusive);
        assert!(invalid_case.incomparable_causes.comparator_pairing_invalid);
        assert_eq!(invalid_case.observations, 0);

        let mut bars = strict_bars();
        bars.max_incomparable_cases = 2;
        bars.min_comparable_cases = 0;
        let report = compile_cases(&rules, bars, &[timeout_case, invalid_case]).unwrap();
        assert_eq!(report.incomparable_cases, 2);
        assert_eq!(bar(&report, BarDimension::IncomparableCases).actual, 2);
    }

    #[test]
    fn exact_gitleaks_identity_redaction_config_and_coverage_are_enforced_before_scan() {
        let rules = token_ruleset();
        let files = vec![leaked_file(b"input.txt", b"benign")];

        let mut wrong_version = identity_for(&rules);
        wrong_version.version = b"8.30.0".to_vec();
        let mut comparator = ScriptComparator::new(wrong_version, Vec::new());
        let error = run_case(&rules, &mut comparator, files).unwrap_err();
        assert_eq!(
            error.kind(),
            DifferentialErrorKind::ComparatorIdentityMismatch
        );
        assert_eq!(comparator.calls, 0);

        let files = vec![leaked_file(b"input.txt", b"benign")];
        let mut partial = identity_for(&rules);
        partial.redaction = ComparatorRedaction::Partial;
        let mut comparator = ScriptComparator::new(partial, Vec::new());
        let error = run_case(&rules, &mut comparator, files).unwrap_err();
        assert_eq!(
            error.kind(),
            DifferentialErrorKind::ComparatorRedactionNotFull
        );
        assert_eq!(comparator.calls, 0);

        let files = vec![leaked_file(b"input.txt", b"benign")];
        let mut wrong_config = identity_for(&rules);
        wrong_config.ruleset_digest = sha384(b"wrong ruleset");
        let mut comparator = ScriptComparator::new(wrong_config, Vec::new());
        let error = run_case(&rules, &mut comparator, files).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
        assert_eq!(error.field(), "comparator.rulesetDigest");

        let files = vec![leaked_file(b"input.txt", b"benign")];
        let mut missing_rule = identity_for(&rules);
        missing_rule.covered_rules.clear();
        let mut comparator = ScriptComparator::new(missing_rule, Vec::new());
        let error = run_case(&rules, &mut comparator, files).unwrap_err();
        assert_eq!(
            error.kind(),
            DifferentialErrorKind::ComparatorCoverageMismatch
        );
        assert_eq!(comparator.calls, 0);
    }

    #[test]
    fn compile_refuses_unblinded_duplicate_or_wrong_identity_inventories() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        let cases = std::slice::from_ref(&case);
        let inventory = inventory_for(cases);
        let mut unblinded = blinding_for(&inventory);
        unblinded.labels_withheld_until_after_runs = false;
        let error = harness()
            .compile_report(
                &rules,
                &identity_for(&rules),
                unblinded,
                strict_bars(),
                &inventory,
                cases,
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::Incomplete);
        assert_eq!(error.field(), "blinding.labelsWithheld");

        let duplicate = case.clone();
        let cases = [case.clone(), duplicate];
        let inventory = [
            BlindCaseInventoryEntry {
                case_id: &cases[0].case_id,
                input_set_digest: cases[0].input_set_digest,
            },
            BlindCaseInventoryEntry {
                case_id: b"case-0002",
                input_set_digest: cases[0].input_set_digest,
            },
        ];
        let error = harness()
            .compile_report(
                &rules,
                &identity_for(&rules),
                blinding_for(&inventory),
                strict_bars(),
                &inventory,
                &cases,
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
        assert_eq!(error.position(), 1);
        assert_eq!(error.field(), "case.duplicate");

        let mut wrong = case;
        wrong.comparator_identity.config_digest = sha384(b"other configuration");
        let error = compile_cases(&rules, strict_bars(), &[wrong]).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
        assert_eq!(error.field(), "case.comparatorIdentity");
    }

    #[test]
    fn utf16_input_is_paired_as_logical_bytes_and_debug_output_is_redacted() {
        let rules = token_ruleset();
        let token = runtime_token(b"tok_", b'A');
        let mut logical = b"pre ".to_vec();
        logical.extend_from_slice(&token);
        logical.extend_from_slice(b" post");
        let mut utf16 = vec![0xff, 0xfe];
        for byte in &logical {
            utf16.push(*byte);
            utf16.push(0);
        }
        let mut comparator = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Matches(vec![(
                0,
                b"runtime-token".to_vec(),
                1,
            )])],
        );
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"utf16.txt", &utf16)],
        )
        .unwrap();
        assert_eq!(case.comparison, CaseComparisonStatus::Compared);
        assert_eq!(comparator.seen_coverages, vec![Coverage::Utf16Le]);
        assert_eq!(comparator.seen_digests, vec![sha384(&logical)]);

        let identity_debug = format!("{:?}", comparator.identity);
        let debug = format!("{case:?} {identity_debug}");
        let token_text = String::from_utf8(token).unwrap();
        assert!(!debug.contains(&token_text));
        assert!(!debug.contains("tok_["));
        assert!(!debug.contains("Secret"));
    }

    #[test]
    fn production_profile_refuses_simulation_comparator_before_scan() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Production,
        );
        let production_harness =
            DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
        let error = production_harness
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            DifferentialErrorKind::SimulationAdapterInProduction
        );
        assert_eq!(error.position(), 0);
        assert_eq!(error.field(), "comparator.profile");
        assert_eq!(comparator.calls, 0);
    }

    #[test]
    fn compile_refuses_internally_inconsistent_case_totals() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        case.rule_summaries[0].both_clean = 0;
        let error = compile_cases(&rules, strict_bars(), &[case]).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
        assert_eq!(error.field(), "case.ruleSummaryTotals");
        assert_eq!(error.position(), 0);
    }

    #[test]
    fn compile_refuses_disagreement_distribution_mismatch() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        case.agreements = 0;
        case.disagreements = 1;
        case.rule_summaries[0].both_clean = 0;
        case.rule_summaries[0].comparator_only = 1;
        case.rule_summaries[0].comparator_positive = 1;
        case.disagreement_records.push(RuleDisagreement {
            file_index: 0,
            rule_index: 0,
            rule_id: b"runtime-token".to_vec(),
            tier: RuleTier::Quarantine,
            relation: PairwiseRelation::SelectedOnly,
            selected_count: 1,
            comparator_count: 0,
        });
        let error = compile_cases(&rules, strict_bars(), &[case]).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
        assert_eq!(error.field(), "case.disagreementDistribution");
    }

    #[test]
    fn production_profile_refuses_simulation_selected_provider_before_scan() {
        let rules = token_ruleset();
        let mut comparator = ProductionComparator::new(identity_for(&rules), Vec::new());
        let mut provider = SimulationProvider;
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Simulation,
        );
        let production_harness =
            DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
        let error = production_harness
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
            )
            .unwrap_err();
        assert_eq!(
            error.kind(),
            DifferentialErrorKind::SimulationAdapterInProduction
        );
        assert_eq!(error.field(), "selectedProvider.profile");
        assert_eq!(comparator.0.calls, 0);
    }

    #[test]
    fn production_run_compiles_with_all_production_provenance() {
        let rules = token_ruleset();
        let mut comparator = ProductionComparator::new(identity_for(&rules), Vec::new());
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Production,
        );
        let production_harness =
            DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
        let case = production_harness
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"case-0001", vec![leaked_file(b"x.txt", b"benign")]),
            )
            .unwrap();
        let report =
            compile_with_harness(&production_harness, &rules, strict_bars(), &[case]).unwrap();
        assert_eq!(report.outcome, DifferentialRunOutcome::BarsMet);
    }

    #[test]
    fn production_compile_refuses_simulation_case_provenance() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        let production_harness =
            DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production);
        let error =
            compile_with_harness(&production_harness, &rules, strict_bars(), &[case]).unwrap_err();
        assert_eq!(
            error.kind(),
            DifferentialErrorKind::SimulationAdapterInProduction
        );
        assert_eq!(error.field(), "case.provenance");
    }

    #[test]
    fn compile_requires_exact_case_inventory() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        let cases = [case];
        let correct = inventory_for(&cases);

        let missing = [
            correct[0],
            BlindCaseInventoryEntry {
                case_id: b"case-0002",
                input_set_digest: sha384(b"other input"),
            },
        ];
        let error = harness()
            .compile_report(
                &rules,
                &identity_for(&rules),
                blinding_for(&missing),
                strict_bars(),
                &missing,
                &cases,
            )
            .unwrap_err();
        assert_eq!(error.field(), "case.inventoryLength");

        let cases_extra = [cases[0].clone(), cases[0].clone()];
        let error = harness()
            .compile_report(
                &rules,
                &identity_for(&rules),
                blinding_for(&correct),
                strict_bars(),
                &correct,
                &cases_extra,
            )
            .unwrap_err();
        assert_eq!(error.field(), "case.inventoryLength");

        let mut substituted = correct;
        substituted[0].input_set_digest = sha384(b"substituted input");
        let error = harness()
            .compile_report(
                &rules,
                &identity_for(&rules),
                blinding_for(&substituted),
                strict_bars(),
                &substituted,
                &cases,
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
        assert_eq!(error.field(), "case.inputSetDigest");
    }

    #[test]
    fn utf16_logical_budget_ignores_larger_raw_encoding() {
        let rules = token_ruleset();
        let logical = b"12345678";
        let mut utf16 = vec![0xff, 0xfe];
        for byte in logical {
            utf16.push(*byte);
            utf16.push(0);
        }
        assert!(utf16.len() > logical.len());
        let limits = DifferentialLimits::new(1, 1, 1, 16, 16, logical.len()).unwrap();
        let small_harness = DifferentialHarness::new(limits, AdapterProfile::Simulation);
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Simulation,
        );
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let case = small_harness
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"case-0001", vec![leaked_file(b"utf16.txt", &utf16)]),
            )
            .unwrap();
        assert_eq!(case.comparison, CaseComparisonStatus::Compared);
        assert_eq!(comparator.seen_digests, vec![sha384(logical)]);
    }

    #[test]
    fn compile_refuses_same_manifest_from_different_policy_epoch() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        let other_epoch = ruleset_for_scope(
            &[(b"runtime-token", RuleTier::Quarantine, TOKEN_RULE)],
            scope_with_epoch(8),
        );
        assert_eq!(
            rules.version().manifest_digest,
            other_epoch.version().manifest_digest
        );
        assert_ne!(
            rules.version().policy_epoch,
            other_epoch.version().policy_epoch
        );
        let error = compile_cases(&other_epoch, strict_bars(), &[case]).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::ScopeMismatch);
        assert_eq!(error.field(), "case.rulesetVersion");
    }

    #[test]
    fn compile_refuses_shifted_rule_observations() {
        let rules = mixed_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        assert_eq!(case.observations, 2);
        case.rule_summaries[0].observations = 2;
        case.rule_summaries[0].both_clean = 2;
        case.rule_summaries[1].observations = 0;
        case.rule_summaries[1].both_clean = 0;
        let error = compile_cases(&rules, strict_bars(), &[case]).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
        assert_eq!(error.field(), "case.ruleSummaryObservations");
    }

    #[test]
    fn compile_reapplies_limits_to_supplied_case_reports() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"benign")],
        )
        .unwrap();
        let tight = DifferentialHarness::new(
            DifferentialLimits::new(1, 1, 1, 16, 16, 1024).unwrap(),
            AdapterProfile::Simulation,
        );
        let mut oversized = case.clone();
        oversized.file_count = 2;
        let error = compile_with_harness(&tight, &rules, strict_bars(), &[oversized]).unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::BoundExceeded);
        assert_eq!(error.field(), "case.fileCount");

        let mut too_many_rows = case.clone();
        too_many_rows.disagreement_records = vec![
            RuleDisagreement {
                file_index: 0,
                rule_index: 0,
                rule_id: b"runtime-token".to_vec(),
                tier: RuleTier::Quarantine,
                relation: PairwiseRelation::SelectedOnly,
                selected_count: 1,
                comparator_count: 0,
            },
            RuleDisagreement {
                file_index: 0,
                rule_index: 0,
                rule_id: b"runtime-token".to_vec(),
                tier: RuleTier::Quarantine,
                relation: PairwiseRelation::ComparatorOnly,
                selected_count: 0,
                comparator_count: 1,
            },
        ];
        let tight_records = DifferentialHarness::new(
            DifferentialLimits::new(1, 1, 1, 16, 1, 1024).unwrap(),
            AdapterProfile::Simulation,
        );
        let error = compile_with_harness(&tight_records, &rules, strict_bars(), &[too_many_rows])
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::BoundExceeded);
        assert_eq!(error.field(), "case.disagreementRecords");

        let mut excessive_occurrences = case;
        excessive_occurrences.agreements = 0;
        excessive_occurrences.disagreements = 1;
        excessive_occurrences.rule_summaries[0].both_clean = 0;
        excessive_occurrences.rule_summaries[0].comparator_only = 1;
        excessive_occurrences.rule_summaries[0].comparator_positive = 1;
        excessive_occurrences.disagreement_records = vec![RuleDisagreement {
            file_index: 0,
            rule_index: 0,
            rule_id: b"runtime-token".to_vec(),
            tier: RuleTier::Quarantine,
            relation: PairwiseRelation::ComparatorOnly,
            selected_count: 0,
            comparator_count: 17,
        }];
        let error = compile_with_harness(&tight, &rules, strict_bars(), &[excessive_occurrences])
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::RegistryIncomplete);
        assert_eq!(error.field(), "case.disagreementRow");
    }

    #[test]
    fn zero_file_case_is_refused_before_either_scan() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Simulation,
        );
        let error = harness()
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"case-0001", Vec::new()),
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::Incomplete);
        assert_eq!(error.field(), "case.files");
        assert_eq!(comparator.calls, 0);
    }

    #[test]
    fn comparator_coordinates_outside_logical_input_are_invalid() {
        let rules = token_ruleset();
        let finding = ComparatorFinding {
            rule_id: b"runtime-token".to_vec(),
            start_line: 2,
            end_line: 2,
            start_column: 1,
            end_column: 1,
        };
        let mut comparator = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Findings(vec![(0, vec![finding])])],
        );
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", b"one line")],
        )
        .unwrap();
        assert_eq!(case.comparison, CaseComparisonStatus::Inconclusive);
        assert_eq!(case.comparator_status, ComparatorRunStatus::Unknown);
        assert!(case.incomparable_causes.comparator_incomplete);
    }

    #[test]
    fn oversized_path_is_refused_in_preflight_before_scan() {
        let rules = token_ruleset();
        let long_path: &'static [u8] = Box::leak(
            vec![b'a'; pqvcs_server_ops::scan_evidence::MAX_PATH_BYTES + 1].into_boxed_slice(),
        );
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Simulation,
        );
        let error = harness()
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"case-0001", vec![leaked_file(long_path, b"benign")]),
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::AdapterRefused);
        assert_eq!(comparator.calls, 0);
    }

    #[test]
    fn comparator_positions_are_grouped_without_duplicate_coordinate_inflation() {
        let rules = mixed_ruleset();
        let token = runtime_token(b"tok_", b'A');
        let mut content = b"token ".to_vec();
        content.extend_from_slice(&token);
        content.extend_from_slice(b" trailing text");
        let coordinate = ComparatorFinding {
            rule_id: b"quarantine-rule".to_vec(),
            start_line: 1,
            end_line: 1,
            start_column: 7,
            end_column: 8,
        };
        let mut findings = vec![coordinate.clone(), coordinate];
        findings.push(ComparatorFinding {
            rule_id: b"advisory-rule".to_vec(),
            start_line: 1,
            end_line: 1,
            start_column: 1,
            end_column: 2,
        });
        let mut comparator = ScriptComparator::new(
            identity_for(&rules),
            vec![ComparatorScript::Findings(vec![(0, findings)])],
        );
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"x.txt", &content)],
        )
        .unwrap();
        let quarantine = case
            .disagreement_records
            .iter()
            .find(|row| row.rule_id == b"quarantine-rule");
        assert!(quarantine.is_none());
        let advisory = case
            .disagreement_records
            .iter()
            .find(|row| row.rule_id == b"advisory-rule")
            .unwrap();
        assert_eq!(advisory.relation, PairwiseRelation::ComparatorOnly);
        assert_eq!(advisory.comparator_count, 1);
    }

    #[test]
    fn malformed_case_id_and_input_are_exact_refusals() {
        let rules = token_ruleset();
        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Simulation,
        );
        let error = harness()
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(b"bad case id", vec![leaked_file(b"x.txt", b"benign")]),
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::Malformed);
        assert_eq!(error.field(), "case.id");

        let mut comparator = ScriptComparator::new(identity_for(&rules), Vec::new());
        let mut provider = EmbeddedDetectorProvider::default();
        let error = harness()
            .run_case(
                &adapter,
                &mut provider,
                selection(),
                &mut comparator,
                &rules,
                blind_case(
                    b"case-0001",
                    vec![leaked_file(b"x.txt", &[0xff, 0xfe, 0x41])],
                ),
            )
            .unwrap_err();
        assert_eq!(error.kind(), DifferentialErrorKind::Malformed);
        assert_eq!(error.position(), 0);
        assert_eq!(error.field(), "input.utf16OddLength");
    }
}
