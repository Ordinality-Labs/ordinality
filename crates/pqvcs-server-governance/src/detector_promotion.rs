//! Detector-promotion gate for the embedded secret detector (task 7.4).
//!
//! This sans-I/O module evaluates whether one exact calibrated detector subject may
//! move from shadow/advisory operation to enforcement. It does not run the detector,
//! spawn Gitleaks, inspect input bytes, or make a live network/clock observation. The
//! host supplies the closed blind-differential evidence from task 5.10, separated
//! confidence evidence, external attestations and founder approval. Every condition is
//! conjunctive: absent, stale, inconsistent, unknown or out-of-scope evidence fails
//! closed.
//!
//! The canonical subject digest pins engine executable/source digests and version,
//! rule/allowlist manifest IDs and digests, fixture hashes, declared binary/UTF-16
//! coverage, byte/count/timeout policy, threshold profile and policy scope. Any change
//! therefore resets promotion because old evidence no longer binds to the subject.
//! Unknowns and skips are reported separately and are never treated as clean.
//!
//! The benign-land gate uses exact integer arithmetic. For `n` independent benign
//! lands and `x` unnecessary holds, the one-sided 95% Clopper-Pearson upper bound is
//! at most 2% exactly when `20 * sum(k=0..x, C(n,k) * 49^(n-k)) <= 50^n`.
//! The implementation evaluates the same exact binomial inequality for the configured
//! parts-per-million bound without floating-point rounding.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::detector_provider_adapter::ActualUseFact;
use crate::differential_harness::{
    canonical_case_inventory_digest, BarDimension, BarEvaluation, BarKind, BlindCaseInventoryEntry,
    DifferentialRunOutcome, DifferentialRunReport, PairwiseRelation,
};
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::seams::{AdapterKind, AdapterProfile};
use pqvcs_server_identity::hard_authorization::PolicyScope;
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_server_ops::scan_input::MAX_LOGICAL_BYTES;

/// Schema version of a promotion report.
pub const PROMOTION_SCHEMA_VERSION: &str = "m4-detector-promotion/v1";
/// Required schema version of separated confidence evidence.
pub const CONFIDENCE_SCHEMA_VERSION: &str = "m4-detector-confidence/v1";
/// RC-15 minimum dogfood duration in whole weeks.
pub const MIN_DOGFOOD_WEEKS: u64 = 4;
/// RC-15 minimum independent benign lands.
pub const MIN_INDEPENDENT_BENIGN_LANDS: u64 = 600;
/// RC-15 minimum frozen supported synthetic positives.
pub const MIN_ADVERSE_SUPPORTED_POSITIVES: u64 = 300;
/// RC-15 minimum independent hard negatives.
pub const MIN_INDEPENDENT_HARD_NEGATIVES: u64 = 1;
/// Minimum precision, 98% in parts per million.
pub const MIN_PRECISION_PPM: u64 = 980_000;
/// Minimum recall, 99% in parts per million.
pub const MIN_RECALL_PPM: u64 = 990_000;
/// Maximum exact one-sided 95% benign upper bound, 2% in parts per million.
pub const MAX_BENIGN_UPPER_BOUND_PPM: u64 = 20_000;
/// Finite exact-arithmetic sample bound.
pub const MAX_DOGFOOD_SAMPLES: u64 = 10_000;
/// Maximum metric rows for one engine.
pub const MAX_METRIC_ROWS: usize = 1_024;
/// Maximum divergence explanations.
pub const MAX_DIVERGENCE_EXPLANATIONS: usize = 1_024;
/// Maximum printable identifier bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 255;

const COMPARATOR_TOOL: &[u8] = b"gitleaks";
const COMPARATOR_VERSION: &[u8] = b"8.30.1";

/// Stable promotion error kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PromotionErrorKind {
    /// Input is malformed.
    MalformedInput,
    /// A finite bound was exceeded.
    BoundExceeded,
    /// Evidence binds to a different subject, corpus or scope.
    EvidenceScopeMismatch,
    /// Evidence is internally inconsistent.
    InconsistentEvidence,
    /// A logical evidence row is duplicated.
    DuplicateEntry,
    /// Integer overflow or exact-arithmetic failure.
    CountOverflow,
}

impl PromotionErrorKind {
    /// Stable machine-readable code.
    pub fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_PROMOTION_MALFORMED_INPUT",
            Self::BoundExceeded => "ERR_PROMOTION_BOUND_EXCEEDED",
            Self::EvidenceScopeMismatch => "ERR_PROMOTION_EVIDENCE_SCOPE_MISMATCH",
            Self::InconsistentEvidence => "ERR_PROMOTION_INCONSISTENT_EVIDENCE",
            Self::DuplicateEntry => "ERR_PROMOTION_DUPLICATE_ENTRY",
            Self::CountOverflow => "ERR_PROMOTION_COUNT_OVERFLOW",
        }
    }

    /// Canonical broad error class.
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::MalformedInput => ErrorClass::InvalidInput,
            Self::BoundExceeded | Self::CountOverflow => ErrorClass::ResourceExhausted,
            Self::EvidenceScopeMismatch | Self::InconsistentEvidence | Self::DuplicateEntry => {
                ErrorClass::Conflict
            }
        }
    }
}

/// Typed promotion error. Positions are numeric indexes only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PromotionError {
    /// Error kind.
    pub kind: PromotionErrorKind,
    /// Numeric input position, or zero when not applicable.
    pub position: usize,
    /// Stable field path.
    pub field: &'static str,
}

impl PromotionError {
    fn new(kind: PromotionErrorKind, position: usize, field: &'static str) -> Self {
        Self {
            kind,
            position,
            field,
        }
    }
}

impl fmt::Display for PromotionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {}: {}",
            self.kind.code(),
            self.position,
            self.field
        )
    }
}
impl Error for PromotionError {}

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn artifact_digest_present(digest: &[u8; 48]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}
fn put_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}
fn put_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}
fn valid_identifier(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_IDENTIFIER_BYTES
        && bytes.iter().all(|byte| (0x20u8..=0x7eu8).contains(byte))
}
fn checked_add_u64(
    left: u64,
    right: u64,
    position: usize,
    field: &'static str,
) -> Result<u64, PromotionError> {
    left.checked_add(right)
        .ok_or_else(|| PromotionError::new(PromotionErrorKind::CountOverflow, position, field))
}
fn ratio_ppm(numerator: u64, denominator: u64) -> Option<u64> {
    if denominator == 0 {
        return None;
    }
    let scaled = u128::from(numerator).checked_mul(1_000_000u128)?;
    let ratio = scaled.checked_div(u128::from(denominator))?;
    u64::try_from(ratio).ok()
}

/// Exact immutable manifest pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestPin {
    /// Printable manifest identifier.
    pub manifest_id: Vec<u8>,
    /// SHA-384 of the exact canonical manifest bytes.
    pub digest: [u8; 48],
}

/// Exact input coverage, size and timeout policy being calibrated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorInputPolicy {
    /// Binary inputs are declared in coverage.
    pub binary_coverage: bool,
    /// UTF-16LE inputs are declared in coverage.
    pub utf16le_coverage: bool,
    /// UTF-16BE inputs are declared in coverage.
    pub utf16be_coverage: bool,
    /// Scan-window bytes.
    pub window_bytes: u64,
    /// Window-overlap bytes, at most the bounded 4 KiB overlap.
    pub overlap_bytes: u64,
    /// Maximum logical bytes in one file.
    pub max_file_logical_bytes: u64,
    /// Maximum logical bytes across one scan input.
    pub max_total_logical_bytes: u64,
    /// Maximum files in one scan input.
    pub max_scan_files: u64,
    /// Maximum chunks in one logical input.
    pub max_chunks_per_file: u64,
    /// Maximum bytes in one rule.
    pub max_rule_bytes: u64,
    /// Maximum matcher states in one compiled rule.
    pub max_rule_states: u64,
    /// Maximum deterministic matcher work units.
    pub max_work_units: u64,
    /// Maximum redacted output findings.
    pub max_output_findings: u64,
    /// Host timeout for one provider run in milliseconds.
    pub provider_timeout_ms: u64,
}

impl DetectorInputPolicy {
    fn validate(self) -> Result<(), PromotionError> {
        if self.window_bytes == 0
            || self.overlap_bytes >= self.window_bytes
            || self.overlap_bytes > 4_096
            || self.max_file_logical_bytes == 0
            || self.max_total_logical_bytes == 0
            || self.max_file_logical_bytes > self.max_total_logical_bytes
            || self.max_total_logical_bytes > MAX_LOGICAL_BYTES as u64
            || self.max_scan_files == 0
            || self.max_chunks_per_file == 0
            || self.max_rule_bytes == 0
            || self.max_rule_states == 0
            || self.max_work_units == 0
            || self.max_output_findings == 0
            || self.provider_timeout_ms == 0
        {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "subject.inputPolicy",
            ));
        }
        Ok(())
    }
    fn encode(self, out: &mut Vec<u8>) {
        put_bool(out, self.binary_coverage);
        put_bool(out, self.utf16le_coverage);
        put_bool(out, self.utf16be_coverage);
        put_u64(out, self.window_bytes);
        put_u64(out, self.overlap_bytes);
        put_u64(out, self.max_file_logical_bytes);
        put_u64(out, self.max_total_logical_bytes);
        put_u64(out, self.max_scan_files);
        put_u64(out, self.max_chunks_per_file);
        put_u64(out, self.max_rule_bytes);
        put_u64(out, self.max_rule_states);
        put_u64(out, self.max_work_units);
        put_u64(out, self.max_output_findings);
        put_u64(out, self.provider_timeout_ms);
    }
}

/// Exact detector subject. Any change resets the promotion gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorPromotionSubject {
    /// Engine identifier exactly as authorized by signed policy.
    pub engine_id: Vec<u8>,
    /// Exact engine version.
    pub engine_version: Vec<u8>,
    /// SHA-384 of the exact executable artifact.
    pub executable_digest: [u8; 48],
    /// SHA-384 of the exact source package or source manifest.
    pub source_digest: [u8; 48],
    /// Exact signed rule manifest.
    pub rule_manifest: ManifestPin,
    /// Exact allowlist manifest, or `None` when absent.
    pub allowlist_manifest: Option<ManifestPin>,
    /// SHA-384 of the fixture manifest containing exact fixture hashes.
    pub fixture_manifest_digest: [u8; 48],
    /// Exact input policy.
    pub input_policy: DetectorInputPolicy,
    /// Exact threshold-profile identifier.
    pub threshold_profile: Vec<u8>,
    /// Exact signed-policy scope.
    pub policy_scope: PolicyScope,
    /// Zero-based kind-5 detector rule index in the signed policy.
    pub policy_rule_index: usize,
}

impl DetectorPromotionSubject {
    fn validate(&self) -> Result<(), PromotionError> {
        if !valid_identifier(&self.engine_id) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "subject.engineId",
            ));
        }
        if !valid_identifier(&self.engine_version) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "subject.engineVersion",
            ));
        }
        if !valid_identifier(&self.rule_manifest.manifest_id) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "subject.ruleManifest.id",
            ));
        }
        if let Some(allowlist) = &self.allowlist_manifest {
            if !valid_identifier(&allowlist.manifest_id) {
                return Err(PromotionError::new(
                    PromotionErrorKind::MalformedInput,
                    0,
                    "subject.allowlistManifest.id",
                ));
            }
        }
        if !valid_identifier(&self.threshold_profile) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "subject.thresholdProfile",
            ));
        }
        self.input_policy.validate()
    }
    fn encode(&self, out: &mut Vec<u8>) {
        put_len_prefixed(out, &self.engine_id);
        put_len_prefixed(out, &self.engine_version);
        out.extend_from_slice(&self.executable_digest);
        out.extend_from_slice(&self.source_digest);
        put_len_prefixed(out, &self.rule_manifest.manifest_id);
        out.extend_from_slice(&self.rule_manifest.digest);
        put_bool(out, self.allowlist_manifest.is_some());
        if let Some(allowlist) = &self.allowlist_manifest {
            put_len_prefixed(out, &allowlist.manifest_id);
            out.extend_from_slice(&allowlist.digest);
        }
        out.extend_from_slice(&self.fixture_manifest_digest);
        self.input_policy.encode(out);
        put_len_prefixed(out, &self.threshold_profile);
        out.extend_from_slice(&self.policy_scope.domain);
        put_bool(out, self.policy_scope.repo.is_some());
        if let Some(repo) = self.policy_scope.repo {
            out.extend_from_slice(&repo);
        }
        put_u64(out, self.policy_scope.epoch);
        put_u64(out, self.policy_rule_index as u64);
    }
}

/// Canonical digest binding all promotion evidence to the exact subject.
pub fn detector_promotion_subject_digest(
    subject: &DetectorPromotionSubject,
) -> Result<[u8; 48], PromotionError> {
    subject.validate()?;
    let mut preimage = b"m4-detector-promotion-subject/v1\0".to_vec();
    subject.encode(&mut preimage);
    Ok(sha384(&preimage))
}

/// Exact promotion bars. Values may be stricter than, but never weaker than, RC-15.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorPromotionBars {
    /// Minimum dogfood weeks.
    pub min_dogfood_weeks: u64,
    /// Minimum independent benign lands.
    pub min_independent_benign_lands: u64,
    /// Maximum exact benign upper bound in ppm.
    pub max_benign_upper_bound_ppm: u64,
    /// Minimum frozen supported positives.
    pub min_adverse_supported_positives: u64,
    /// Minimum independent hard negatives.
    pub min_independent_hard_negatives: u64,
    /// Minimum selected precision in ppm.
    pub min_precision_ppm: u64,
    /// Minimum selected recall in ppm.
    pub min_recall_ppm: u64,
    /// Minimum observations in every Tier-A cohort.
    pub min_cohort_observations: u64,
}
impl DetectorPromotionBars {
    /// Exact RC-15 floor.
    pub const fn spec_minimum() -> Self {
        Self {
            min_dogfood_weeks: MIN_DOGFOOD_WEEKS,
            min_independent_benign_lands: MIN_INDEPENDENT_BENIGN_LANDS,
            max_benign_upper_bound_ppm: MAX_BENIGN_UPPER_BOUND_PPM,
            min_adverse_supported_positives: MIN_ADVERSE_SUPPORTED_POSITIVES,
            min_independent_hard_negatives: MIN_INDEPENDENT_HARD_NEGATIVES,
            min_precision_ppm: MIN_PRECISION_PPM,
            min_recall_ppm: MIN_RECALL_PPM,
            min_cohort_observations: 1,
        }
    }
    fn validate(self) -> Result<(), PromotionError> {
        let floor = Self::spec_minimum();
        if self.min_dogfood_weeks < floor.min_dogfood_weeks
            || self.min_independent_benign_lands < floor.min_independent_benign_lands
            || self.max_benign_upper_bound_ppm > floor.max_benign_upper_bound_ppm
            || self.min_adverse_supported_positives < floor.min_adverse_supported_positives
            || self.min_independent_hard_negatives < floor.min_independent_hard_negatives
            || self.min_precision_ppm < floor.min_precision_ppm
            || self.min_recall_ppm < floor.min_recall_ppm
            || self.min_precision_ppm > 1_000_000
            || self.min_recall_ppm > 1_000_000
            || self.min_cohort_observations < floor.min_cohort_observations
        {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "bars",
            ));
        }
        Ok(())
    }
}

/// Separated redacted outcome counts. Skips and unknowns are never clean.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutcomeCounts {
    /// True positives.
    pub true_positives: u64,
    /// False positives.
    pub false_positives: u64,
    /// False negatives.
    pub false_negatives: u64,
    /// Inputs skipped by declared coverage or admission.
    pub skips: u64,
    /// Timeout, unsupported or otherwise unknown outcomes.
    pub unknowns: u64,
}
impl OutcomeCounts {
    fn add_assign(&mut self, other: Self, position: usize) -> Result<(), PromotionError> {
        self.true_positives = checked_add_u64(
            self.true_positives,
            other.true_positives,
            position,
            "counts.truePositives",
        )?;
        self.false_positives = checked_add_u64(
            self.false_positives,
            other.false_positives,
            position,
            "counts.falsePositives",
        )?;
        self.false_negatives = checked_add_u64(
            self.false_negatives,
            other.false_negatives,
            position,
            "counts.falseNegatives",
        )?;
        self.skips = checked_add_u64(self.skips, other.skips, position, "counts.skips")?;
        self.unknowns =
            checked_add_u64(self.unknowns, other.unknowns, position, "counts.unknowns")?;
        Ok(())
    }
    fn precision_ppm(self) -> Option<u64> {
        ratio_ppm(
            self.true_positives,
            self.true_positives.checked_add(self.false_positives)?,
        )
    }
    fn recall_ppm(self) -> Option<u64> {
        ratio_ppm(
            self.true_positives,
            self.true_positives.checked_add(self.false_negatives)?,
        )
    }
}

/// Mutually exclusive evidence populations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CalibrationPopulation {
    /// Inert synthetic positive fixtures.
    InertSyntheticPositive,
    /// Independently labelled held-out corpus.
    IndependentHoldout,
    /// Independent hard-negative fixtures.
    IndependentHardNegative,
    /// Live operational dogfood candidates.
    OperationalDogfood,
}

/// One redacted metric row for one family/cohort/population/tier partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFamilyCohortCounts {
    /// Printable rule-family identifier.
    pub family_id: Vec<u8>,
    /// Printable cohort identifier.
    pub cohort_id: Vec<u8>,
    /// Mutually exclusive evidence population.
    pub population: CalibrationPopulation,
    /// Rule tier measured.
    pub tier: RuleTier,
    /// Separated outcome counts.
    pub counts: OutcomeCounts,
}

/// Host-attested provenance facts for the exact calibration corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusProvenance {
    /// Immutable corpus-manifest digest; must equal the differential case manifest.
    pub corpus_manifest_digest: [u8; 48],
    /// Fixture-manifest digest; must equal the subject fixture manifest.
    pub fixture_manifest_digest: [u8; 48],
    /// Sealed truth-label manifest digest; must equal the differential label manifest.
    pub label_manifest_digest: [u8; 48],
    /// Synthetic positive fixtures are inert test material.
    pub inert_synthetic_families: bool,
    /// Held-out labels were independently assigned.
    pub independently_labelled_holdout: bool,
    /// Split-input boundary labels were oracle-verified.
    pub split_boundary_oracle_verified: bool,
    /// Every applicable native test-key canary was detected.
    pub native_test_keys_all_detected: bool,
    /// Generic-entropy rules remain advisory in this profile.
    pub generic_entropy_advisory_only: bool,
}

/// How dependent dogfood retries or clustered lands were handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DependentClusterHandling {
    /// No dependent retries or clustered candidates are present.
    NoDependentClusters,
    /// Dependent candidates were replaced with fresh independent candidates.
    ReplacedWithIndependentCandidates,
    /// The denominator was adjusted by a predeclared cluster-aware method.
    ClusterAwareCounting,
}

/// Benign dogfood evidence for the exact confidence bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenignDogfoodEvidence {
    /// Covered whole dogfood weeks.
    pub dogfood_weeks: u64,
    /// Sampled benign candidates before independence adjustment.
    pub sampled_benign_lands: u64,
    /// Unique benign candidates.
    pub unique_benign_lands: u64,
    /// Independent benign candidates used as the binomial denominator.
    pub independent_benign_lands: u64,
    /// Holds later determined unnecessary.
    pub unnecessary_holds: u64,
    /// Dependent-cluster method.
    pub dependent_cluster_handling: DependentClusterHandling,
    /// Dogfood strata were fixed before collection.
    pub stratified_before_collection: bool,
    /// This is the first predeclared terminal analysis.
    pub first_predeclared_terminal_analysis: bool,
    /// SHA-384 of the redacted dogfood log.
    pub dogfood_log_digest: [u8; 48],
    /// SHA-384 of the predeclared terminal-analysis artifact.
    pub terminal_analysis_digest: [u8; 48],
}

/// Frozen adverse-set evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrozenAdverseEvidence {
    /// SHA-384 of the frozen adverse-set manifest.
    pub adverse_manifest_digest: [u8; 48],
    /// Supported inert synthetic positive fixtures.
    pub supported_positive_cases: u64,
    /// Independent hard-negative fixtures.
    pub independent_hard_negative_cases: u64,
    /// Mandatory positives falsely allowed.
    pub mandatory_false_allows: u64,
    /// Oracle-verified split-input boundary positives missed.
    pub split_boundary_oracle_misses: u64,
    /// Native test-key canaries missed.
    pub native_test_key_misses: u64,
}

/// Operational precision evidence, separate from the benign confidence bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationalPrecisionEvidence {
    /// Operationally confirmed true-positive holds.
    pub true_positive_holds: u64,
    /// Operationally unnecessary holds.
    pub unnecessary_holds: u64,
    /// Operational candidates skipped by declared coverage.
    pub skipped_candidates: u64,
    /// Operational candidates with timeout or unknown outcome.
    pub unknown_candidates: u64,
}

/// Initial calibration or independent post-failure rerun lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalibrationLineage {
    /// Initial evidence with no prior failing evaluation.
    Initial,
    /// Independent rerun after failure.
    Rerun {
        /// SHA-384 of the prior failing evidence.
        prior_evidence_digest: [u8; 48],
        /// SHA-384 of the prior rule manifest.
        prior_rule_manifest_digest: [u8; 48],
        /// SHA-384 of the independent rerun attestation.
        independent_rerun_digest: [u8; 48],
    },
}

/// Separated confidence evidence for one exact subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidenceEvidence {
    /// Must be `m4-detector-confidence/v1`.
    pub schema_version: String,
    /// Canonical subject digest this evidence measures.
    pub subject_digest: [u8; 48],
    /// Corpus provenance.
    pub corpus: CorpusProvenance,
    /// Complete Tier-A cohort roster supplied by the verified corpus profile.
    pub required_tier_a_cohorts: Vec<Vec<u8>>,
    /// Selected embedded-engine rows.
    pub selected_rows: Vec<RuleFamilyCohortCounts>,
    /// Comparator rows, never pooled with selected rows.
    pub comparator_rows: Vec<RuleFamilyCohortCounts>,
    /// Benign dogfood evidence.
    pub dogfood: BenignDogfoodEvidence,
    /// Frozen adverse-set evidence.
    pub adverse: FrozenAdverseEvidence,
    /// Operational precision evidence.
    pub operational: OperationalPrecisionEvidence,
    /// Whether a hard denial was counted as though it improved a detector metric.
    pub hard_denials_counted_in_metrics: ActualUseFact,
    /// Initial or independent-rerun lineage.
    pub lineage: CalibrationLineage,
    /// Host-verified history attestation digest scoped to this subject and corpus.
    pub lineage_attestation_digest: [u8; 48],
}

/// Host-attested external artifact fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalArtifactFact {
    /// SHA-384 of the attestation artifact.
    pub artifact_digest: [u8; 48],
    /// Whether the artifact establishes the fact.
    pub established: bool,
}

/// One explained divergence for a rule/relation pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceExplanation {
    /// Rule identifier from the differential report.
    pub rule_id: Vec<u8>,
    /// Exact divergence relation.
    pub relation: PairwiseRelation,
    /// Number of observations explained by the artifact.
    pub count: u64,
    /// SHA-384 of the redacted explanation artifact.
    pub artifact_digest: [u8; 48],
}

/// Promotion-specific facts supplementing the closed differential report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialPromotionFacts {
    /// Comparator adapter equivalence is independently established.
    pub adapter_equivalence: ExternalArtifactFact,
    /// Truth labels were independently established.
    pub independent_truth_labels: ExternalArtifactFact,
    /// Redacted divergence explanations.
    pub explanations: Vec<DivergenceExplanation>,
    /// Missing native test-key canaries.
    pub missing_native_canaries: u64,
    /// Boundary regressions.
    pub boundary_regressions: u64,
    /// Whether raw match text is present in evidence artifacts.
    pub raw_match_text_present: ActualUseFact,
    /// Whether secret bytes are present in evidence artifacts.
    pub secret_bytes_present: ActualUseFact,
    /// Whether fixture identifiers are derived from real secret values.
    pub fixture_ids_secret_derived: ActualUseFact,
}

/// Founder approval evidence for enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FounderApproval {
    /// Whether the founder approved enforcement.
    pub approved: bool,
    /// Exact canonical subject digest approved.
    pub subject_digest: [u8; 48],
    /// SHA-384 of the signed approval artifact.
    pub artifact_digest: [u8; 48],
}

/// Complete sans-I/O promotion input.
#[derive(Debug)]
pub struct DetectorPromotionInput<'a> {
    /// Exact subject being considered.
    pub subject: &'a DetectorPromotionSubject,
    /// Closed blind-differential report.
    pub differential_report: &'a DifferentialRunReport,
    /// External differential facts.
    pub differential_facts: &'a DifferentialPromotionFacts,
    /// Separated confidence evidence.
    pub confidence: &'a ConfidenceEvidence,
    /// Exact bars used.
    pub bars: DetectorPromotionBars,
    /// Founder approval evidence.
    pub founder_approval: FounderApproval,
}

/// Closed promotion-gate dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PromotionGate {
    /// Differential run met its recorded bars.
    DifferentialBars,
    /// All differential provenance is production-profile.
    ProductionProvenance,
    /// Corpus generation and label sealing are affirmed.
    BlindingProvenance,
    /// Every blind case is fully comparable.
    CompletePairedRuns,
    /// No disagreement detail is truncated.
    CompleteDisagreementRecords,
    /// Every Tier-A divergence is explained.
    Tier1DifferencesExplained,
    /// No native canary is missing.
    NativeCanaries,
    /// No boundary regression exists.
    BoundaryRegressions,
    /// Comparator adapter equivalence is established.
    ComparatorAdapterEquivalence,
    /// Truth labels are independently established.
    IndependentTruthLabels,
    /// Corpus provenance facts are affirmative.
    CorpusProvenance,
    /// Evidence contains no raw match text, secret bytes or secret-derived fixture IDs.
    ArtifactRedaction,
    /// Generic-entropy rules remain advisory.
    GenericEntropyAdvisory,
    /// Dogfood duration meets the bar.
    DogfoodDuration,
    /// Independent benign sample count meets the bar.
    DogfoodSampleCount,
    /// Independent-count and predeclaration methodology is valid.
    DogfoodIndependence,
    /// Observed unnecessary holds are strictly below 1%.
    ObservedUnnecessaryHolds,
    /// Exact one-sided 95% upper bound is at most 2%.
    BenignUpperBound,
    /// Frozen positive count meets the bar.
    AdversePositiveCount,
    /// Independent hard-negative count meets the bar.
    AdverseHardNegatives,
    /// Mandatory positives have no false allows.
    MandatoryFalseAllows,
    /// Boundary positives have no misses.
    SplitBoundaryMisses,
    /// Native test keys have no misses.
    NativeKeyMisses,
    /// Selected precision meets the bar.
    SelectedPrecision,
    /// Selected recall meets the bar.
    SelectedRecall,
    /// Every Tier-A cohort is defined and sufficiently powered.
    CohortPower,
    /// Comparator metrics are separately reported.
    ComparatorMetricsReported,
    /// Operational precision is separately reported.
    OperationalPrecisionReported,
    /// Hard denials are excluded from detector-quality metrics.
    HardDenialsExcluded,
    /// Post-failure evidence is a new-manifest independent rerun.
    FailureRerunLineage,
    /// Founder approval exists for this exact subject.
    FounderApproval,
}

/// One numeric or boolean gate evaluation. Boolean gates use zero/one actual values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateEvaluation {
    /// Gate dimension.
    pub gate: PromotionGate,
    /// Exact measured value.
    pub actual: u64,
    /// Required threshold or target.
    pub bar: u64,
    /// Whether the gate passed.
    pub passed: bool,
}

/// Overall promotion result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PromotionOutcome {
    /// Every conjunctive gate passed.
    Promoted,
    /// At least one gate failed; enforcement remains disabled.
    ShadowAdvisoryOnly,
}

/// Enforcement decision conveyed to the detector-policy layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnforcementDecision {
    /// The exact calibrated subject may enforce.
    MayEnforce,
    /// The detector must remain shadow/advisory.
    ShadowAdvisoryOnly,
}

/// Aggregate counts for one population/tier pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopulationMetrics {
    /// Evidence population.
    pub population: CalibrationPopulation,
    /// Rule tier.
    pub tier: RuleTier,
    /// Pooled separated counts.
    pub counts: OutcomeCounts,
    /// Precision in ppm, or `None` when undefined.
    pub precision_ppm: Option<u64>,
    /// Recall in ppm, or `None` when undefined.
    pub recall_ppm: Option<u64>,
}

/// Aggregate counts for one family or cohort inside one population/tier pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricAggregate {
    /// Family or cohort identifier.
    pub id: Vec<u8>,
    /// Evidence population.
    pub population: CalibrationPopulation,
    /// Rule tier.
    pub tier: RuleTier,
    /// Aggregated separated counts.
    pub counts: OutcomeCounts,
}

/// Separated redacted metrics rollup for one engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineMetricsRollup {
    /// Pooled rows by population and tier.
    pub pooled: Vec<PopulationMetrics>,
    /// Aggregates by rule family.
    pub by_family: Vec<MetricAggregate>,
    /// Aggregates by cohort.
    pub by_cohort: Vec<MetricAggregate>,
}

/// Redacted confidence evidence rollup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfidenceRollup {
    /// Selected embedded-engine metrics.
    pub selected: EngineMetricsRollup,
    /// Comparator metrics, never pooled with selected metrics.
    pub comparator: EngineMetricsRollup,
    /// Benign dogfood counts and provenance, separate from seeded positives.
    pub dogfood: BenignDogfoodEvidence,
    /// Frozen adverse-set counts.
    pub adverse: FrozenAdverseEvidence,
    /// Operational precision in ppm, or `None` when undefined.
    pub operational_precision_ppm: Option<u64>,
    /// Operational counts, including skips and unknowns, reported separately.
    pub operational_counts: OperationalPrecisionEvidence,
}

/// Redacted differential summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferentialPromotionSummary {
    /// Closed paired cases.
    pub paired_cases: u64,
    /// Fully comparable cases.
    pub comparable_cases: u64,
    /// Incomparable cases.
    pub incomparable_cases: u64,
    /// Total divergence observations.
    pub total_disagreements: u64,
    /// Tier-A divergences without sufficient explanation.
    pub unexplained_tier1_differences: u64,
    /// Deliberate redacted Tier-A divergences with sufficient explanation.
    pub explained_tier1_differences: u64,
    /// Deliberate redacted advisory divergences with sufficient explanation.
    pub explained_advisory_differences: u64,
}

/// Complete redacted promotion report. It carries digests, counts and identifiers only.
#[derive(Debug, Clone)]
pub struct DetectorPromotionReport {
    /// Report schema version.
    pub schema_version: String,
    /// Canonical exact-subject digest.
    pub subject_digest: [u8; 48],
    /// Exact bars used.
    pub bars: DetectorPromotionBars,
    /// Differential summary.
    pub differential: DifferentialPromotionSummary,
    /// Confidence rollup.
    pub confidence: ConfidenceRollup,
    /// Every conjunctive gate evaluation.
    pub gate_evaluations: Vec<GateEvaluation>,
    /// Overall result.
    pub outcome: PromotionOutcome,
    /// Enforcement decision.
    pub enforcement: EnforcementDecision,
}
impl DetectorPromotionReport {
    /// Whether this report permits enforcement.
    pub const fn permits_enforcement(&self) -> bool {
        matches!(self.enforcement, EnforcementDecision::MayEnforce)
    }
}

fn scope_matches(subject: &DetectorPromotionSubject, report: &DifferentialRunReport) -> bool {
    report.ruleset_version.engine_id == subject.engine_id
        && report.ruleset_version.engine_digest == subject.executable_digest
        && report.ruleset_version.manifest_digest == subject.rule_manifest.digest
        && report.ruleset_version.policy_epoch == subject.policy_scope.epoch
        && report.ruleset_version.policy_rule_index == subject.policy_rule_index
}

fn validate_subject_binding(
    input: &DetectorPromotionInput<'_>,
    subject_digest: [u8; 48],
) -> Result<(), PromotionError> {
    if input.confidence.subject_digest != subject_digest {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "confidence.subjectDigest",
        ));
    }
    if !scope_matches(input.subject, input.differential_report) {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "differential.rulesetVersion",
        ));
    }
    if input.confidence.corpus.fixture_manifest_digest != input.subject.fixture_manifest_digest {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "confidence.corpus.fixtureManifestDigest",
        ));
    }
    if input.confidence.corpus.corpus_manifest_digest
        != input.differential_report.blinding.case_manifest_digest
    {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "confidence.corpus.corpusManifestDigest",
        ));
    }
    let inventory: Vec<_> = input
        .differential_report
        .cases
        .iter()
        .map(|case| BlindCaseInventoryEntry {
            case_id: &case.case_id,
            input_set_digest: case.input_set_digest,
        })
        .collect();
    if canonical_case_inventory_digest(&inventory)
        != input.differential_report.blinding.case_manifest_digest
    {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "differential.caseManifestDigest",
        ));
    }
    if input.confidence.corpus.label_manifest_digest
        != input.differential_report.blinding.label_manifest_digest
    {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "confidence.corpus.labelManifestDigest",
        ));
    }
    for (index, case) in input.differential_report.cases.iter().enumerate() {
        if case.policy_scope != input.subject.policy_scope {
            return Err(PromotionError::new(
                PromotionErrorKind::EvidenceScopeMismatch,
                index,
                "differential.case.policyScope",
            ));
        }
    }
    Ok(())
}

fn validate_comparator_identity(report: &DifferentialRunReport) -> Result<(), PromotionError> {
    let identity = &report.comparator_identity;
    if identity.tool_id != COMPARATOR_TOOL
        || identity.version != COMPARATOR_VERSION
        || !matches!(
            identity.redaction,
            crate::differential_harness::ComparatorRedaction::Full
        )
    {
        return Err(PromotionError::new(
            PromotionErrorKind::MalformedInput,
            0,
            "differential.comparatorIdentity",
        ));
    }
    if identity.ruleset_digest != report.ruleset_version.manifest_digest {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "differential.comparatorIdentity.rulesetDigest",
        ));
    }
    let covered = report
        .per_rule
        .iter()
        .map(|row| row.rule_id.clone())
        .collect::<Vec<_>>();
    if identity.covered_rules != covered {
        return Err(PromotionError::new(
            PromotionErrorKind::EvidenceScopeMismatch,
            0,
            "differential.comparatorIdentity.coveredRules",
        ));
    }
    Ok(())
}

fn expected_bar_evaluations(
    report: &DifferentialRunReport,
) -> Result<Vec<BarEvaluation>, PromotionError> {
    let minimum = |dimension, bar, actual| BarEvaluation {
        dimension,
        kind: BarKind::Minimum,
        bar,
        actual,
        passed: actual >= bar,
    };
    let maximum = |dimension, bar, actual| BarEvaluation {
        dimension,
        kind: BarKind::Maximum,
        bar,
        actual,
        passed: actual <= bar,
    };
    let tier_total =
        |tier: RuleTier,
         select: fn(&crate::differential_harness::PerRuleDifferentialSummary) -> u64| {
            let mut total = 0u64;
            for row in &report.per_rule {
                if row.tier == tier {
                    total = checked_add_u64(total, select(row), 0, "differential.barActuals")?;
                }
            }
            Ok::<u64, PromotionError>(total)
        };
    let min_comparator_positive = report
        .per_rule
        .iter()
        .map(|row| row.comparator_positive)
        .min()
        .unwrap_or(0);
    let mut count_mismatches = 0u64;
    for row in &report.per_rule {
        count_mismatches = checked_add_u64(
            count_mismatches,
            row.count_mismatches,
            0,
            "differential.barActuals",
        )?;
    }
    let truncated_cases = report
        .cases
        .iter()
        .filter(|case| !case.disagreement_records_complete)
        .count() as u64;
    Ok(vec![
        minimum(
            BarDimension::PairedCases,
            report.bars.min_paired_cases,
            report.paired_cases,
        ),
        minimum(
            BarDimension::ComparableCases,
            report.bars.min_comparable_cases,
            report.comparable_cases,
        ),
        maximum(
            BarDimension::IncomparableCases,
            report.bars.max_incomparable_cases,
            report.incomparable_cases,
        ),
        minimum(
            BarDimension::ComparatorPositiveCoveragePerRule,
            report.bars.min_comparator_positive_observations_per_rule,
            min_comparator_positive,
        ),
        maximum(
            BarDimension::Tier1ComparatorOnly,
            report.bars.max_tier1_comparator_only,
            tier_total(RuleTier::Quarantine, |row| row.comparator_only)?,
        ),
        maximum(
            BarDimension::Tier1SelectedOnly,
            report.bars.max_tier1_selected_only,
            tier_total(RuleTier::Quarantine, |row| row.selected_only)?,
        ),
        maximum(
            BarDimension::AdvisoryComparatorOnly,
            report.bars.max_advisory_comparator_only,
            tier_total(RuleTier::Advisory, |row| row.comparator_only)?,
        ),
        maximum(
            BarDimension::AdvisorySelectedOnly,
            report.bars.max_advisory_selected_only,
            tier_total(RuleTier::Advisory, |row| row.selected_only)?,
        ),
        maximum(
            BarDimension::CountMismatches,
            report.bars.max_count_mismatches,
            count_mismatches,
        ),
        maximum(
            BarDimension::TruncatedDisagreementRecords,
            0,
            truncated_cases,
        ),
    ])
}

fn validate_bar_evaluations(report: &DifferentialRunReport) -> Result<(), PromotionError> {
    let mut dimensions = BTreeSet::new();
    for (index, evaluation) in report.bar_evaluations.iter().enumerate() {
        if !dimensions.insert(evaluation.dimension) {
            return Err(PromotionError::new(
                PromotionErrorKind::DuplicateEntry,
                index,
                "differential.barEvaluations.dimension",
            ));
        }
    }
    let expected = expected_bar_evaluations(report)?;
    if dimensions.len() != expected.len()
        || expected
            .iter()
            .any(|row| !dimensions.contains(&row.dimension))
    {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.barEvaluations",
        ));
    }
    for (index, expected_row) in expected.iter().enumerate() {
        let Some(actual_row) = report
            .bar_evaluations
            .iter()
            .find(|row| row.dimension == expected_row.dimension)
        else {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                index,
                "differential.barEvaluations",
            ));
        };
        if actual_row != expected_row {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                index,
                "differential.barEvaluations.row",
            ));
        }
    }
    let all_passed = report.bar_evaluations.iter().all(|row| row.passed);
    if all_passed != matches!(report.outcome, DifferentialRunOutcome::BarsMet) {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.outcome",
        ));
    }
    Ok(())
}

fn validate_case_consistency(report: &DifferentialRunReport) -> Result<bool, PromotionError> {
    if report.cases.is_empty() || report.per_rule.is_empty() {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.cases",
        ));
    }
    if report.paired_cases != report.cases.len() as u64
        || checked_add_u64(
            report.comparable_cases,
            report.incomparable_cases,
            0,
            "differential.caseCount",
        )? != report.paired_cases
    {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.caseCount",
        ));
    }
    let mut production = true;
    let mut actual_comparable = 0u64;
    let mut total_disagreements = 0u64;
    let mut case_ids = BTreeSet::new();
    for (case_index, case) in report.cases.iter().enumerate() {
        if !case_ids.insert(case.case_id.clone()) {
            return Err(PromotionError::new(
                PromotionErrorKind::DuplicateEntry,
                case_index,
                "differential.case.id",
            ));
        }
        if case.ruleset_version != report.ruleset_version {
            return Err(PromotionError::new(
                PromotionErrorKind::EvidenceScopeMismatch,
                case_index,
                "differential.case.rulesetVersion",
            ));
        }
        if case.comparator_identity != report.comparator_identity {
            return Err(PromotionError::new(
                PromotionErrorKind::EvidenceScopeMismatch,
                case_index,
                "differential.case.comparatorIdentity",
            ));
        }
        let provenance = case.execution_provenance();
        production = production
            && provenance.harness_profile() == AdapterProfile::Production
            && provenance.detector_adapter_profile() == AdapterProfile::Production
            && provenance.selected_provider_kind() == AdapterKind::Production
            && provenance.comparator_kind() == AdapterKind::Production;
        let compared = matches!(
            case.comparison,
            crate::differential_harness::CaseComparisonStatus::Compared
        );
        let expected_compared = !case.incomparable_causes.any()
            && matches!(
                case.selected_status,
                crate::detector_provider_adapter::AdapterRunStatus::Clean
                    | crate::detector_provider_adapter::AdapterRunStatus::Matched
            )
            && matches!(
                case.comparator_status,
                crate::differential_harness::ComparatorRunStatus::Clean
                    | crate::differential_harness::ComparatorRunStatus::Matched
            );
        if compared != expected_compared {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                case_index,
                "differential.case.comparison",
            ));
        }
        if compared {
            actual_comparable = checked_add_u64(
                actual_comparable,
                1,
                case_index,
                "differential.comparableCases",
            )?;
        }
        if case.rule_count != report.per_rule.len() as u64 {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                case_index,
                "differential.case.ruleCount",
            ));
        }
        let expected_observations = if compared {
            case.file_count
                .checked_mul(case.rule_count)
                .ok_or_else(|| {
                    PromotionError::new(
                        PromotionErrorKind::CountOverflow,
                        case_index,
                        "differential.case.observations",
                    )
                })?
        } else {
            0
        };
        if case.observations != expected_observations {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                case_index,
                "differential.case.observations",
            ));
        }
        if checked_add_u64(
            case.agreements,
            case.disagreements,
            case_index,
            "differential.case.agreementTotal",
        )? != case.observations
        {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                case_index,
                "differential.case.agreementTotal",
            ));
        }
        let records_complete = case.disagreements == case.disagreement_records.len() as u64;
        if case.disagreement_records_complete != records_complete {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                case_index,
                "differential.case.disagreementRecordsComplete",
            ));
        }
        let mut recorded_by_rule_relation = BTreeMap::<(usize, PairwiseRelation), u64>::new();
        let mut disagreement_keys = BTreeSet::new();
        for record in &case.disagreement_records {
            let Some(rule) = report.per_rule.get(record.rule_index) else {
                return Err(PromotionError::new(
                    PromotionErrorKind::InconsistentEvidence,
                    case_index,
                    "differential.case.disagreementRecord.ruleIndex",
                ));
            };
            let relation_valid = match record.relation {
                PairwiseRelation::BothClean | PairwiseRelation::BothMatched => false,
                PairwiseRelation::CountMismatch => {
                    record.selected_count > 0
                        && record.comparator_count > 0
                        && record.selected_count != record.comparator_count
                }
                PairwiseRelation::SelectedOnly => {
                    record.selected_count > 0 && record.comparator_count == 0
                }
                PairwiseRelation::ComparatorOnly => {
                    record.selected_count == 0 && record.comparator_count > 0
                }
            };
            if !relation_valid
                || record.rule_id != rule.rule_id
                || record.tier != rule.tier
                || u64::try_from(record.file_index).map_or(true, |index| index >= case.file_count)
                || !disagreement_keys.insert((record.file_index, record.rule_index))
            {
                return Err(PromotionError::new(
                    PromotionErrorKind::InconsistentEvidence,
                    case_index,
                    "differential.case.disagreementRecord",
                ));
            }
            let key = (record.rule_index, record.relation);
            let prior = recorded_by_rule_relation.get(&key).copied().unwrap_or(0);
            recorded_by_rule_relation.insert(
                key,
                checked_add_u64(prior, 1, case_index, "differential.case.disagreementRecord")?,
            );
        }
        for (rule_index, summary) in case.rule_summaries.iter().enumerate() {
            for (relation, count) in [
                (PairwiseRelation::CountMismatch, summary.count_mismatches),
                (PairwiseRelation::SelectedOnly, summary.selected_only),
                (PairwiseRelation::ComparatorOnly, summary.comparator_only),
            ] {
                let recorded = recorded_by_rule_relation
                    .get(&(rule_index, relation))
                    .copied()
                    .unwrap_or(0);
                if (case.disagreement_records_complete && recorded != count)
                    || (!case.disagreement_records_complete && recorded > count)
                {
                    return Err(PromotionError::new(
                        PromotionErrorKind::InconsistentEvidence,
                        case_index,
                        "differential.case.disagreementDistribution",
                    ));
                }
            }
        }
        total_disagreements = checked_add_u64(
            total_disagreements,
            case.disagreements,
            case_index,
            "differential.totalDisagreements",
        )?;
    }
    if total_disagreements != report.total_disagreements {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.totalDisagreements",
        ));
    }
    if actual_comparable != report.comparable_cases {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.comparableCases",
        ));
    }
    let actual_incomparable = report
        .paired_cases
        .checked_sub(actual_comparable)
        .ok_or_else(|| {
            PromotionError::new(
                PromotionErrorKind::CountOverflow,
                0,
                "differential.incomparableCases",
            )
        })?;
    if actual_incomparable != report.incomparable_cases {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "differential.incomparableCases",
        ));
    }
    Ok(production)
}

#[derive(Debug, Clone, Copy, Default)]
struct PerRuleTotals {
    observations: u64,
    both_clean: u64,
    both_matched: u64,
    count_mismatches: u64,
    selected_only: u64,
    comparator_only: u64,
    selected_positive: u64,
    comparator_positive: u64,
}

impl PerRuleTotals {
    fn add(
        &mut self,
        row: &crate::differential_harness::CaseRuleSummary,
        position: usize,
    ) -> Result<(), PromotionError> {
        self.observations = checked_add_u64(
            self.observations,
            row.observations,
            position,
            "differential.perRule.observations",
        )?;
        self.both_clean = checked_add_u64(
            self.both_clean,
            row.both_clean,
            position,
            "differential.perRule.bothClean",
        )?;
        self.both_matched = checked_add_u64(
            self.both_matched,
            row.both_matched,
            position,
            "differential.perRule.bothMatched",
        )?;
        self.count_mismatches = checked_add_u64(
            self.count_mismatches,
            row.count_mismatches,
            position,
            "differential.perRule.countMismatches",
        )?;
        self.selected_only = checked_add_u64(
            self.selected_only,
            row.selected_only,
            position,
            "differential.perRule.selectedOnly",
        )?;
        self.comparator_only = checked_add_u64(
            self.comparator_only,
            row.comparator_only,
            position,
            "differential.perRule.comparatorOnly",
        )?;
        self.selected_positive = checked_add_u64(
            self.selected_positive,
            row.selected_positive,
            position,
            "differential.perRule.selectedPositive",
        )?;
        self.comparator_positive = checked_add_u64(
            self.comparator_positive,
            row.comparator_positive,
            position,
            "differential.perRule.comparatorPositive",
        )?;
        Ok(())
    }
}

fn validate_per_rule_consistency(report: &DifferentialRunReport) -> Result<(), PromotionError> {
    let mut rule_ids = BTreeSet::new();
    for (rule_index, summary) in report.per_rule.iter().enumerate() {
        if !valid_identifier(&summary.rule_id) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                rule_index,
                "differential.perRule.ruleId",
            ));
        }
        if !rule_ids.insert(summary.rule_id.clone()) {
            return Err(PromotionError::new(
                PromotionErrorKind::DuplicateEntry,
                rule_index,
                "differential.perRule.ruleId",
            ));
        }
        let relation_sum = checked_add_u64(
            checked_add_u64(
                checked_add_u64(
                    checked_add_u64(
                        summary.both_clean,
                        summary.both_matched,
                        rule_index,
                        "differential.perRule.observations",
                    )?,
                    summary.count_mismatches,
                    rule_index,
                    "differential.perRule.observations",
                )?,
                summary.selected_only,
                rule_index,
                "differential.perRule.observations",
            )?,
            summary.comparator_only,
            rule_index,
            "differential.perRule.observations",
        )?;
        if relation_sum != summary.observations {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                rule_index,
                "differential.perRule.observations",
            ));
        }
        let selected_positive = checked_add_u64(
            checked_add_u64(
                summary.both_matched,
                summary.count_mismatches,
                rule_index,
                "differential.perRule.selectedPositive",
            )?,
            summary.selected_only,
            rule_index,
            "differential.perRule.selectedPositive",
        )?;
        let comparator_positive = checked_add_u64(
            checked_add_u64(
                summary.both_matched,
                summary.count_mismatches,
                rule_index,
                "differential.perRule.comparatorPositive",
            )?,
            summary.comparator_only,
            rule_index,
            "differential.perRule.comparatorPositive",
        )?;
        if selected_positive != summary.selected_positive
            || comparator_positive != summary.comparator_positive
        {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                rule_index,
                "differential.perRule.positiveCounts",
            ));
        }
    }
    let mut totals = vec![PerRuleTotals::default(); report.per_rule.len()];
    for (case_index, case) in report.cases.iter().enumerate() {
        if case.rule_summaries.len() != report.per_rule.len() {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                case_index,
                "differential.case.ruleSummaries",
            ));
        }
        for (rule_index, case_summary) in case.rule_summaries.iter().enumerate() {
            let Some(aggregate) = report.per_rule.get(rule_index) else {
                return Err(PromotionError::new(
                    PromotionErrorKind::InconsistentEvidence,
                    rule_index,
                    "differential.perRule",
                ));
            };
            if case_summary.rule_id != aggregate.rule_id || case_summary.tier != aggregate.tier {
                return Err(PromotionError::new(
                    PromotionErrorKind::InconsistentEvidence,
                    case_index,
                    "differential.case.ruleSummary",
                ));
            }
            let Some(total) = totals.get_mut(rule_index) else {
                return Err(PromotionError::new(
                    PromotionErrorKind::InconsistentEvidence,
                    rule_index,
                    "differential.perRule",
                ));
            };
            total.add(case_summary, case_index)?;
        }
    }
    for (rule_index, (aggregate, total)) in report.per_rule.iter().zip(totals.iter()).enumerate() {
        if aggregate.observations != total.observations
            || aggregate.both_clean != total.both_clean
            || aggregate.both_matched != total.both_matched
            || aggregate.count_mismatches != total.count_mismatches
            || aggregate.selected_only != total.selected_only
            || aggregate.comparator_only != total.comparator_only
            || aggregate.selected_positive != total.selected_positive
            || aggregate.comparator_positive != total.comparator_positive
        {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                rule_index,
                "differential.perRule.aggregate",
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
struct ExplanationTotals {
    unexplained_tier1: u64,
    explained_tier1: u64,
    explained_advisory: u64,
}

fn validate_explanations(
    report: &DifferentialRunReport,
    facts: &DifferentialPromotionFacts,
) -> Result<ExplanationTotals, PromotionError> {
    if facts.explanations.len() > MAX_DIVERGENCE_EXPLANATIONS {
        return Err(PromotionError::new(
            PromotionErrorKind::BoundExceeded,
            facts.explanations.len(),
            "differential.explanations",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut explained = BTreeMap::new();
    for (index, explanation) in facts.explanations.iter().enumerate() {
        if !valid_identifier(&explanation.rule_id)
            || explanation.count == 0
            || !artifact_digest_present(&explanation.artifact_digest)
            || matches!(
                explanation.relation,
                PairwiseRelation::BothClean | PairwiseRelation::BothMatched
            )
        {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                index,
                "differential.explanations.row",
            ));
        }
        if !seen.insert((explanation.rule_id.clone(), explanation.relation)) {
            return Err(PromotionError::new(
                PromotionErrorKind::DuplicateEntry,
                index,
                "differential.explanations.row",
            ));
        }
        explained.insert(
            (explanation.rule_id.clone(), explanation.relation),
            explanation.count,
        );
    }
    let mut totals = ExplanationTotals::default();
    for (rule_index, summary) in report.per_rule.iter().enumerate() {
        for relation in [
            PairwiseRelation::CountMismatch,
            PairwiseRelation::SelectedOnly,
            PairwiseRelation::ComparatorOnly,
        ] {
            let actual = match relation {
                PairwiseRelation::CountMismatch => summary.count_mismatches,
                PairwiseRelation::SelectedOnly => summary.selected_only,
                PairwiseRelation::ComparatorOnly => summary.comparator_only,
                PairwiseRelation::BothClean | PairwiseRelation::BothMatched => 0,
            };
            let explained_count = explained
                .get(&(summary.rule_id.clone(), relation))
                .copied()
                .unwrap_or(0);
            if explained_count > actual {
                return Err(PromotionError::new(
                    PromotionErrorKind::InconsistentEvidence,
                    rule_index,
                    "differential.explanations.count",
                ));
            }
            let unexplained = actual.checked_sub(explained_count).ok_or_else(|| {
                PromotionError::new(
                    PromotionErrorKind::CountOverflow,
                    rule_index,
                    "differential.unexplainedTier1",
                )
            })?;
            if summary.tier == RuleTier::Quarantine {
                totals.unexplained_tier1 = checked_add_u64(
                    totals.unexplained_tier1,
                    unexplained,
                    rule_index,
                    "differential.unexplainedTier1",
                )?;
                totals.explained_tier1 = checked_add_u64(
                    totals.explained_tier1,
                    explained_count,
                    rule_index,
                    "differential.explainedTier1",
                )?;
            } else {
                totals.explained_advisory = checked_add_u64(
                    totals.explained_advisory,
                    explained_count,
                    rule_index,
                    "differential.explainedAdvisory",
                )?;
            }
        }
    }
    Ok(totals)
}

fn validate_metric_rows(
    rows: &[RuleFamilyCohortCounts],
    field: &'static str,
) -> Result<EngineMetricsRollup, PromotionError> {
    if rows.len() > MAX_METRIC_ROWS {
        return Err(PromotionError::new(
            PromotionErrorKind::BoundExceeded,
            rows.len(),
            field,
        ));
    }
    let mut seen = BTreeSet::new();
    let mut pooled: BTreeMap<(CalibrationPopulation, RuleTier), OutcomeCounts> = BTreeMap::new();
    let mut by_family: BTreeMap<(Vec<u8>, CalibrationPopulation, RuleTier), OutcomeCounts> =
        BTreeMap::new();
    let mut by_cohort: BTreeMap<(Vec<u8>, CalibrationPopulation, RuleTier), OutcomeCounts> =
        BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        if !valid_identifier(&row.family_id) || !valid_identifier(&row.cohort_id) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                index,
                field,
            ));
        }
        if !seen.insert((
            row.family_id.clone(),
            row.cohort_id.clone(),
            row.population,
            row.tier,
        )) {
            return Err(PromotionError::new(
                PromotionErrorKind::DuplicateEntry,
                index,
                field,
            ));
        }
        pooled
            .entry((row.population, row.tier))
            .or_default()
            .add_assign(row.counts, index)?;
        by_family
            .entry((row.family_id.clone(), row.population, row.tier))
            .or_default()
            .add_assign(row.counts, index)?;
        by_cohort
            .entry((row.cohort_id.clone(), row.population, row.tier))
            .or_default()
            .add_assign(row.counts, index)?;
    }
    let pooled_rows = pooled
        .into_iter()
        .map(|((population, tier), counts)| PopulationMetrics {
            population,
            tier,
            counts,
            precision_ppm: counts.precision_ppm(),
            recall_ppm: counts.recall_ppm(),
        })
        .collect();
    let family_rows = by_family
        .into_iter()
        .map(|((id, population, tier), counts)| MetricAggregate {
            id,
            population,
            tier,
            counts,
        })
        .collect();
    let cohort_rows = by_cohort
        .into_iter()
        .map(|((id, population, tier), counts)| MetricAggregate {
            id,
            population,
            tier,
            counts,
        })
        .collect();
    Ok(EngineMetricsRollup {
        pooled: pooled_rows,
        by_family: family_rows,
        by_cohort: cohort_rows,
    })
}

fn target_population(rollup: &EngineMetricsRollup) -> Option<PopulationMetrics> {
    rollup.pooled.iter().copied().find(|row| {
        row.population == CalibrationPopulation::IndependentHoldout
            && row.tier == RuleTier::Quarantine
    })
}

fn validate_confidence_shape(
    confidence: &ConfidenceEvidence,
) -> Result<(EngineMetricsRollup, EngineMetricsRollup), PromotionError> {
    if confidence.schema_version != CONFIDENCE_SCHEMA_VERSION {
        return Err(PromotionError::new(
            PromotionErrorKind::MalformedInput,
            0,
            "confidence.schemaVersion",
        ));
    }
    let mut required_cohorts = BTreeSet::new();
    for (index, cohort) in confidence.required_tier_a_cohorts.iter().enumerate() {
        if !valid_identifier(cohort) {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                index,
                "confidence.requiredTierACohorts",
            ));
        }
        if !required_cohorts.insert(cohort.clone()) {
            return Err(PromotionError::new(
                PromotionErrorKind::DuplicateEntry,
                index,
                "confidence.requiredTierACohorts",
            ));
        }
    }
    if required_cohorts.is_empty() {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "confidence.requiredTierACohorts",
        ));
    }
    let selected = validate_metric_rows(&confidence.selected_rows, "confidence.selectedRows")?;
    let comparator =
        validate_metric_rows(&confidence.comparator_rows, "confidence.comparatorRows")?;
    if confidence.dogfood.independent_benign_lands > confidence.dogfood.unique_benign_lands
        || confidence.dogfood.unique_benign_lands > confidence.dogfood.sampled_benign_lands
        || confidence.dogfood.unnecessary_holds > confidence.dogfood.independent_benign_lands
    {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "confidence.dogfood.counts",
        ));
    }
    if confidence.dogfood.independent_benign_lands > MAX_DOGFOOD_SAMPLES {
        return Err(PromotionError::new(
            PromotionErrorKind::BoundExceeded,
            0,
            "confidence.dogfood.independentBenignLands",
        ));
    }
    if confidence.dogfood.dependent_cluster_handling
        == DependentClusterHandling::NoDependentClusters
        && confidence.dogfood.independent_benign_lands != confidence.dogfood.unique_benign_lands
    {
        return Err(PromotionError::new(
            PromotionErrorKind::InconsistentEvidence,
            0,
            "confidence.dogfood.dependentClusterHandling",
        ));
    }
    if let CalibrationLineage::Rerun {
        prior_evidence_digest,
        prior_rule_manifest_digest,
        independent_rerun_digest,
        ..
    } = confidence.lineage
    {
        if !artifact_digest_present(&prior_evidence_digest)
            || !artifact_digest_present(&independent_rerun_digest)
        {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "confidence.lineage.attestation",
            ));
        }
        if prior_rule_manifest_digest == [0u8; 48] {
            return Err(PromotionError::new(
                PromotionErrorKind::MalformedInput,
                0,
                "confidence.lineage.priorRuleManifestDigest",
            ));
        }
    }
    if !artifact_digest_present(&confidence.lineage_attestation_digest) {
        return Err(PromotionError::new(
            PromotionErrorKind::MalformedInput,
            0,
            "confidence.lineage.attestation",
        ));
    }
    Ok((selected, comparator))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}
impl BigUint {
    fn one() -> Self {
        Self { limbs: vec![1] }
    }
    fn normalize(&mut self) {
        while self.limbs.last().copied() == Some(0) {
            self.limbs.pop();
        }
    }
    fn add_assign(&mut self, other: &Self) -> bool {
        if self.limbs.len() < other.limbs.len() {
            self.limbs.resize(other.limbs.len(), 0);
        }
        let mut carry = 0u128;
        for index in 0..self.limbs.len() {
            let rhs = other.limbs.get(index).copied().unwrap_or(0);
            let sum = u128::from(self.limbs.get(index).copied().unwrap_or(0))
                .checked_add(u128::from(rhs))
                .and_then(|value| value.checked_add(carry));
            let Some(sum) = sum else {
                return false;
            };
            let Some(slot) = self.limbs.get_mut(index) else {
                return false;
            };
            *slot = sum as u32;
            carry = sum >> 32;
        }
        if carry != 0 {
            self.limbs.push(carry as u32);
        }
        true
    }
    fn mul_small(&mut self, factor: u32) -> bool {
        if factor == 0 || self.limbs.is_empty() {
            self.limbs.clear();
            return true;
        }
        let mut carry = 0u128;
        for limb in &mut self.limbs {
            let product = u128::from(*limb)
                .checked_mul(u128::from(factor))
                .and_then(|value| value.checked_add(carry));
            let Some(product) = product else {
                return false;
            };
            *limb = product as u32;
            carry = product >> 32;
        }
        while carry != 0 {
            self.limbs.push(carry as u32);
            carry >>= 32;
        }
        true
    }
    fn div_small_exact(&mut self, divisor: u32) -> bool {
        if divisor == 0 {
            return false;
        }
        let mut remainder = 0u128;
        for limb in self.limbs.iter_mut().rev() {
            let current = (remainder << 32) | u128::from(*limb);
            let Some(quotient) = current.checked_div(u128::from(divisor)) else {
                return false;
            };
            let Some(next_remainder) = current.checked_rem(u128::from(divisor)) else {
                return false;
            };
            remainder = next_remainder;
            *limb = quotient as u32;
        }
        self.normalize();
        remainder == 0
    }
    fn cmp_big(&self, other: &Self) -> std::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for (left, right) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
            if left != right {
                return left.cmp(right);
            }
        }
        std::cmp::Ordering::Equal
    }
}

fn arithmetic_overflow() -> PromotionError {
    PromotionError::new(PromotionErrorKind::CountOverflow, 0, "dogfood.binomial")
}

fn pow_small(base: u32, exponent: u64) -> Result<BigUint, PromotionError> {
    let mut out = BigUint::one();
    for _ in 0..exponent {
        if !out.mul_small(base) {
            return Err(arithmetic_overflow());
        }
    }
    Ok(out)
}

fn powered_tail_sum(
    samples: u64,
    observed: u64,
    upper_bound_ppm: u64,
) -> Result<BigUint, PromotionError> {
    let scale = 1_000_000u64;
    let complement = scale.checked_sub(upper_bound_ppm).ok_or_else(|| {
        PromotionError::new(
            PromotionErrorKind::MalformedInput,
            0,
            "dogfood.upperBoundPpm",
        )
    })?;
    let complement = u32::try_from(complement).map_err(|_| {
        PromotionError::new(
            PromotionErrorKind::CountOverflow,
            0,
            "dogfood.upperBoundPpm",
        )
    })?;
    let numerator_ppm = u32::try_from(upper_bound_ppm).map_err(|_| {
        PromotionError::new(
            PromotionErrorKind::CountOverflow,
            0,
            "dogfood.upperBoundPpm",
        )
    })?;
    let mut term = pow_small(complement, samples)?;
    let mut sum = term.clone();
    for k in 0..observed {
        let factor = samples.checked_sub(k).ok_or_else(|| {
            PromotionError::new(PromotionErrorKind::CountOverflow, 0, "dogfood.binomial")
        })?;
        let factor = u32::try_from(factor).map_err(|_| {
            PromotionError::new(PromotionErrorKind::CountOverflow, 0, "dogfood.binomial")
        })?;
        if !term.mul_small(factor) || !term.mul_small(numerator_ppm) {
            return Err(arithmetic_overflow());
        }
        let divisor = k
            .checked_add(1)
            .and_then(|value| value.checked_mul(u64::from(complement)))
            .ok_or_else(|| {
                PromotionError::new(PromotionErrorKind::CountOverflow, 0, "dogfood.binomial")
            })?;
        let divisor = u32::try_from(divisor).map_err(|_| {
            PromotionError::new(PromotionErrorKind::CountOverflow, 0, "dogfood.binomial")
        })?;
        if !term.div_small_exact(divisor) {
            return Err(PromotionError::new(
                PromotionErrorKind::CountOverflow,
                0,
                "dogfood.binomial",
            ));
        }
        if !sum.add_assign(&term) {
            return Err(arithmetic_overflow());
        }
    }
    Ok(sum)
}

fn exact_upper_bound_within_ppm(
    samples: u64,
    observed: u64,
    upper_bound_ppm: u64,
) -> Result<bool, PromotionError> {
    if samples == 0 || observed >= samples || upper_bound_ppm > 1_000_000 {
        return Err(PromotionError::new(
            PromotionErrorKind::MalformedInput,
            0,
            "dogfood.binomialInput",
        ));
    }
    if samples > MAX_DOGFOOD_SAMPLES {
        return Err(PromotionError::new(
            PromotionErrorKind::BoundExceeded,
            0,
            "dogfood.independentBenignLands",
        ));
    }
    let mut left = powered_tail_sum(samples, observed, upper_bound_ppm)?;
    if !left.mul_small(20) {
        return Err(arithmetic_overflow());
    }
    let right = pow_small(1_000_000, samples)?;
    Ok(left.cmp_big(&right) != std::cmp::Ordering::Greater)
}

fn gate(
    evaluations: &mut Vec<GateEvaluation>,
    gate: PromotionGate,
    actual: u64,
    bar: u64,
    passed: bool,
) {
    evaluations.push(GateEvaluation {
        gate,
        actual,
        bar,
        passed,
    });
}
fn bool_gate(evaluations: &mut Vec<GateEvaluation>, gate: PromotionGate, passed: bool) {
    evaluations.push(GateEvaluation {
        gate,
        actual: u64::from(passed),
        bar: 1,
        passed,
    });
}

/// Evaluates whether the exact embedded-detector subject may be promoted to enforcement.
///
/// Malformed or internally inconsistent evidence is a typed error. Well-formed evidence
/// that fails a substantive bar returns [`PromotionOutcome::ShadowAdvisoryOnly`], with
/// every gate still evaluated and reported.
pub fn evaluate_detector_promotion(
    input: &DetectorPromotionInput<'_>,
) -> Result<DetectorPromotionReport, PromotionError> {
    input.subject.validate()?;
    input.bars.validate()?;
    let subject_digest = detector_promotion_subject_digest(input.subject)?;
    validate_subject_binding(input, subject_digest)?;

    let report = input.differential_report;
    if report.schema_version != crate::differential_harness::HARNESS_SCHEMA_VERSION {
        return Err(PromotionError::new(
            PromotionErrorKind::MalformedInput,
            0,
            "differential.schemaVersion",
        ));
    }
    validate_comparator_identity(report)?;
    let production_provenance = validate_case_consistency(report)?;
    validate_per_rule_consistency(report)?;
    validate_bar_evaluations(report)?;
    let explanation_totals = validate_explanations(report, input.differential_facts)?;

    let (selected_rollup, comparator_rollup) = validate_confidence_shape(input.confidence)?;
    if let CalibrationLineage::Rerun {
        prior_rule_manifest_digest,
        ..
    } = input.confidence.lineage
    {
        if prior_rule_manifest_digest == input.subject.rule_manifest.digest {
            return Err(PromotionError::new(
                PromotionErrorKind::InconsistentEvidence,
                0,
                "confidence.lineage.ruleManifestUnchanged",
            ));
        }
    }

    let target = target_population(&selected_rollup).unwrap_or(PopulationMetrics {
        population: CalibrationPopulation::IndependentHoldout,
        tier: RuleTier::Quarantine,
        counts: OutcomeCounts::default(),
        precision_ppm: None,
        recall_ppm: None,
    });
    let comparator_target = target_population(&comparator_rollup);
    let operational_denominator = input
        .confidence
        .operational
        .true_positive_holds
        .checked_add(input.confidence.operational.unnecessary_holds)
        .ok_or_else(|| {
            PromotionError::new(
                PromotionErrorKind::CountOverflow,
                0,
                "confidence.operational",
            )
        })?;
    let operational_precision = ratio_ppm(
        input.confidence.operational.true_positive_holds,
        operational_denominator,
    );

    let mut evaluations = Vec::new();
    bool_gate(
        &mut evaluations,
        PromotionGate::DifferentialBars,
        matches!(report.outcome, DifferentialRunOutcome::BarsMet),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::ProductionProvenance,
        production_provenance,
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::BlindingProvenance,
        report.blinding.generated_before_run && report.blinding.labels_withheld_until_after_runs,
    );
    gate(
        &mut evaluations,
        PromotionGate::CompletePairedRuns,
        report.incomparable_cases,
        0,
        report.incomparable_cases == 0,
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::CompleteDisagreementRecords,
        report
            .cases
            .iter()
            .all(|case| case.disagreement_records_complete),
    );
    gate(
        &mut evaluations,
        PromotionGate::Tier1DifferencesExplained,
        explanation_totals.unexplained_tier1,
        0,
        explanation_totals.unexplained_tier1 == 0,
    );
    gate(
        &mut evaluations,
        PromotionGate::NativeCanaries,
        input.differential_facts.missing_native_canaries,
        0,
        input.differential_facts.missing_native_canaries == 0,
    );
    gate(
        &mut evaluations,
        PromotionGate::BoundaryRegressions,
        input.differential_facts.boundary_regressions,
        0,
        input.differential_facts.boundary_regressions == 0,
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::ComparatorAdapterEquivalence,
        input.differential_facts.adapter_equivalence.established
            && artifact_digest_present(
                &input.differential_facts.adapter_equivalence.artifact_digest,
            ),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::IndependentTruthLabels,
        input
            .differential_facts
            .independent_truth_labels
            .established
            && artifact_digest_present(
                &input
                    .differential_facts
                    .independent_truth_labels
                    .artifact_digest,
            ),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::CorpusProvenance,
        input.confidence.corpus.inert_synthetic_families
            && input.confidence.corpus.independently_labelled_holdout
            && input.confidence.corpus.split_boundary_oracle_verified
            && input.confidence.corpus.native_test_keys_all_detected,
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::ArtifactRedaction,
        matches!(
            input.differential_facts.raw_match_text_present,
            ActualUseFact::ConfirmedAbsent
        ) && matches!(
            input.differential_facts.secret_bytes_present,
            ActualUseFact::ConfirmedAbsent
        ) && matches!(
            input.differential_facts.fixture_ids_secret_derived,
            ActualUseFact::ConfirmedAbsent
        ),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::GenericEntropyAdvisory,
        input.confidence.corpus.generic_entropy_advisory_only,
    );
    gate(
        &mut evaluations,
        PromotionGate::DogfoodDuration,
        input.confidence.dogfood.dogfood_weeks,
        input.bars.min_dogfood_weeks,
        input.confidence.dogfood.dogfood_weeks >= input.bars.min_dogfood_weeks,
    );
    gate(
        &mut evaluations,
        PromotionGate::DogfoodSampleCount,
        input.confidence.dogfood.independent_benign_lands,
        input.bars.min_independent_benign_lands,
        input.confidence.dogfood.independent_benign_lands
            >= input.bars.min_independent_benign_lands,
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::DogfoodIndependence,
        input.confidence.dogfood.stratified_before_collection
            && input.confidence.dogfood.first_predeclared_terminal_analysis,
    );
    let observed_strictly_below_one_percent =
        u128::from(input.confidence.dogfood.unnecessary_holds) * 100u128
            < u128::from(input.confidence.dogfood.independent_benign_lands);
    bool_gate(
        &mut evaluations,
        PromotionGate::ObservedUnnecessaryHolds,
        observed_strictly_below_one_percent,
    );
    let upper_bound_passes = if input.confidence.dogfood.independent_benign_lands > 0
        && input.confidence.dogfood.unnecessary_holds
            < input.confidence.dogfood.independent_benign_lands
    {
        exact_upper_bound_within_ppm(
            input.confidence.dogfood.independent_benign_lands,
            input.confidence.dogfood.unnecessary_holds,
            input.bars.max_benign_upper_bound_ppm,
        )?
    } else {
        false
    };
    bool_gate(
        &mut evaluations,
        PromotionGate::BenignUpperBound,
        upper_bound_passes,
    );
    gate(
        &mut evaluations,
        PromotionGate::AdversePositiveCount,
        input.confidence.adverse.supported_positive_cases,
        input.bars.min_adverse_supported_positives,
        input.confidence.adverse.supported_positive_cases
            >= input.bars.min_adverse_supported_positives,
    );
    gate(
        &mut evaluations,
        PromotionGate::AdverseHardNegatives,
        input.confidence.adverse.independent_hard_negative_cases,
        input.bars.min_independent_hard_negatives,
        input.confidence.adverse.independent_hard_negative_cases
            >= input.bars.min_independent_hard_negatives,
    );
    gate(
        &mut evaluations,
        PromotionGate::MandatoryFalseAllows,
        input.confidence.adverse.mandatory_false_allows,
        0,
        input.confidence.adverse.mandatory_false_allows == 0,
    );
    gate(
        &mut evaluations,
        PromotionGate::SplitBoundaryMisses,
        input.confidence.adverse.split_boundary_oracle_misses,
        0,
        input.confidence.adverse.split_boundary_oracle_misses == 0,
    );
    gate(
        &mut evaluations,
        PromotionGate::NativeKeyMisses,
        input.confidence.adverse.native_test_key_misses,
        0,
        input.confidence.adverse.native_test_key_misses == 0,
    );
    gate(
        &mut evaluations,
        PromotionGate::SelectedPrecision,
        target.precision_ppm.unwrap_or(0),
        input.bars.min_precision_ppm,
        target
            .precision_ppm
            .is_some_and(|value| value >= input.bars.min_precision_ppm),
    );
    gate(
        &mut evaluations,
        PromotionGate::SelectedRecall,
        target.recall_ppm.unwrap_or(0),
        input.bars.min_recall_ppm,
        target
            .recall_ppm
            .is_some_and(|value| value >= input.bars.min_recall_ppm),
    );
    let mut underpowered_cohorts = 0u64;
    let mut target_cohorts = 0u64;
    let mut observed_cohorts = BTreeSet::new();
    for cohort in &selected_rollup.by_cohort {
        if cohort.population == CalibrationPopulation::IndependentHoldout
            && cohort.tier == RuleTier::Quarantine
        {
            target_cohorts = checked_add_u64(target_cohorts, 1, 0, "confidence.cohortPower")?;
            observed_cohorts.insert(cohort.id.clone());
            let observations = checked_add_u64(
                checked_add_u64(
                    cohort.counts.true_positives,
                    cohort.counts.false_positives,
                    0,
                    "confidence.cohortPower",
                )?,
                cohort.counts.false_negatives,
                0,
                "confidence.cohortPower",
            )?;
            if observations < input.bars.min_cohort_observations
                || cohort.counts.precision_ppm().is_none()
                || cohort.counts.recall_ppm().is_none()
            {
                underpowered_cohorts =
                    checked_add_u64(underpowered_cohorts, 1, 0, "confidence.cohortPower")?;
            }
        }
    }
    if target_cohorts == 0 {
        underpowered_cohorts =
            checked_add_u64(underpowered_cohorts, 1, 0, "confidence.cohortPower")?;
    }
    let missing_cohorts = input
        .confidence
        .required_tier_a_cohorts
        .iter()
        .filter(|cohort| !observed_cohorts.contains(*cohort))
        .count();
    underpowered_cohorts = checked_add_u64(
        underpowered_cohorts,
        u64::try_from(missing_cohorts).map_err(|_| {
            PromotionError::new(
                PromotionErrorKind::CountOverflow,
                0,
                "confidence.cohortPower",
            )
        })?,
        0,
        "confidence.cohortPower",
    )?;
    gate(
        &mut evaluations,
        PromotionGate::CohortPower,
        underpowered_cohorts,
        0,
        underpowered_cohorts == 0,
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::ComparatorMetricsReported,
        comparator_target
            .is_some_and(|row| row.precision_ppm.is_some() && row.recall_ppm.is_some()),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::OperationalPrecisionReported,
        operational_precision.is_some(),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::HardDenialsExcluded,
        matches!(
            input.confidence.hard_denials_counted_in_metrics,
            ActualUseFact::ConfirmedAbsent
        ),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::FailureRerunLineage,
        artifact_digest_present(&input.confidence.lineage_attestation_digest),
    );
    bool_gate(
        &mut evaluations,
        PromotionGate::FounderApproval,
        input.founder_approval.approved
            && input.founder_approval.subject_digest == subject_digest
            && artifact_digest_present(&input.founder_approval.artifact_digest),
    );

    let passed = evaluations.iter().all(|row| row.passed);
    let outcome = if passed {
        PromotionOutcome::Promoted
    } else {
        PromotionOutcome::ShadowAdvisoryOnly
    };
    let enforcement = if passed {
        EnforcementDecision::MayEnforce
    } else {
        EnforcementDecision::ShadowAdvisoryOnly
    };
    Ok(DetectorPromotionReport {
        schema_version: PROMOTION_SCHEMA_VERSION.to_string(),
        subject_digest,
        bars: input.bars,
        differential: DifferentialPromotionSummary {
            paired_cases: report.paired_cases,
            comparable_cases: report.comparable_cases,
            incomparable_cases: report.incomparable_cases,
            total_disagreements: report.total_disagreements,
            unexplained_tier1_differences: explanation_totals.unexplained_tier1,
            explained_tier1_differences: explanation_totals.explained_tier1,
            explained_advisory_differences: explanation_totals.explained_advisory,
        },
        confidence: ConfidenceRollup {
            selected: selected_rollup,
            comparator: comparator_rollup,
            dogfood: input.confidence.dogfood,
            adverse: input.confidence.adverse,
            operational_precision_ppm: operational_precision,
            operational_counts: input.confidence.operational,
        },
        gate_evaluations: evaluations,
        outcome,
        enforcement,
    })
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property 11/AT-C07/AT-C09: detector promotion
    use super::*;
    use crate::detector_provider_adapter::{
        AdapterFileInput, AdapterScanInput, DetectorAdapterLimits, DetectorProviderAdapter,
        EmbeddedDetectorProvider, ProviderSelection,
    };
    use crate::differential_harness::{
        canonical_case_inventory_digest, BlindCaseInput, BlindCaseInventoryEntry,
        BlindingDeclaration, ComparatorCaseReport, ComparatorFileReport, ComparatorFileStatus,
        ComparatorFinding, ComparatorIdentity, ComparatorScanRequest, DifferentialComparator,
        DifferentialHarness, DifferentialLimits, PairedCaseReport, SelectedEngineBars,
    };
    use crate::signed_rule_loader::{
        AuthorizedRuleSet, RuleBytes, RuleResolution, SignedRuleLoader,
    };
    use pqvcs_server_foundation::rec_codec::{put_b, Ctx, HashAlg, TypedId};
    use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
    use pqvcs_server_ops::rule_manifest::{RuleEntry, RuleManifest};
    use pqvcs_wire::policy::{Policy, Rule, Voter};

    const ENGINE: [u8; 48] = [0x51; 48];
    const TOKEN_RULE: &[u8] = br"\btok_[A-Z0-9]{8}\b";

    fn strict_pk(fill: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_b(&mut out, b"ML-DSA-87").unwrap();
        put_b(&mut out, &vec![fill; 2_592]).unwrap();
        out
    }

    fn scope() -> PolicyScope {
        PolicyScope {
            domain: [1; 16],
            repo: Some([2; 16]),
            epoch: 7,
        }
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

    fn token_ruleset() -> AuthorizedRuleSet<'static> {
        let policy_scope = scope();
        let specs = [(
            b"runtime-token".as_slice(),
            RuleTier::Quarantine,
            TOKEN_RULE,
        )];
        let manifest = RuleManifest {
            engine_id: b"embedded-test-0".to_vec(),
            engine_digest: ENGINE,
            overlap_bytes: 64,
            rules: specs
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
            specs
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

    fn runtime_token() -> Vec<u8> {
        let mut token = b"tok_".to_vec();
        for index in 0..8u8 {
            token.push(b'A'.saturating_add(index));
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

    fn blind_case(files: Vec<AdapterFileInput<'static>>) -> BlindCaseInput<'static> {
        BlindCaseInput {
            case_id: b"case-0001",
            scan: scan_input(files),
        }
    }

    struct ExactComparator {
        identity: ComparatorIdentity,
        report_match: bool,
    }

    impl SeamAdapter for ExactComparator {
        const ADAPTER_KIND: AdapterKind = AdapterKind::Production;
    }

    impl DifferentialComparator for ExactComparator {
        fn identity(&self) -> ComparatorIdentity {
            self.identity.clone()
        }

        fn scan_case(
            &mut self,
            request: ComparatorScanRequest<'_, '_>,
        ) -> Result<ComparatorCaseReport, crate::differential_harness::ComparatorRunFailure>
        {
            Ok(ComparatorCaseReport {
                files: request
                    .files
                    .iter()
                    .map(|input| {
                        let findings = if self.report_match {
                            vec![ComparatorFinding {
                                rule_id: b"runtime-token".to_vec(),
                                start_line: 1,
                                end_line: 1,
                                start_column: 1,
                                end_column: 2,
                            }]
                        } else {
                            Vec::new()
                        };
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
            })
        }
    }

    fn identity_for(rules: &AuthorizedRuleSet<'_>) -> ComparatorIdentity {
        ComparatorIdentity::gitleaks_8_30_1(
            sha384(b"test executable measurement"),
            sha384(b"test comparator configuration"),
            rules.version().manifest_digest,
            rules
                .rules()
                .iter()
                .map(|rule| rule.rule_id().to_vec())
                .collect(),
        )
    }

    fn production_harness() -> DifferentialHarness {
        DifferentialHarness::new(DifferentialLimits::default(), AdapterProfile::Production)
    }

    fn run_case(
        rules: &AuthorizedRuleSet<'_>,
        comparator: &mut ExactComparator,
        files: Vec<AdapterFileInput<'static>>,
    ) -> PairedCaseReport {
        let mut provider = EmbeddedDetectorProvider::default();
        let adapter = DetectorProviderAdapter::new(
            DetectorAdapterLimits::interface_default(),
            AdapterProfile::Production,
        );
        production_harness()
            .run_case(
                &adapter,
                &mut provider,
                ProviderSelection {
                    engine_digest: ENGINE,
                    provider_has_signing_capability: false,
                },
                comparator,
                rules,
                blind_case(files),
            )
            .unwrap()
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

    fn compile_cases(
        rules: &AuthorizedRuleSet<'_>,
        bars: SelectedEngineBars,
        cases: &[PairedCaseReport],
    ) -> DifferentialRunReport {
        let inventory: Vec<BlindCaseInventoryEntry<'_>> = cases
            .iter()
            .map(|case| BlindCaseInventoryEntry {
                case_id: &case.case_id,
                input_set_digest: case.input_set_digest,
            })
            .collect();
        let blinding = BlindingDeclaration {
            case_manifest_digest: canonical_case_inventory_digest(&inventory),
            label_manifest_digest: sha384(b"sealed labels"),
            generator_digest: sha384(b"case generator"),
            generated_before_run: true,
            labels_withheld_until_after_runs: true,
        };
        production_harness()
            .compile_report(
                rules,
                &identity_for(rules),
                blinding,
                bars,
                &inventory,
                cases,
            )
            .unwrap()
    }

    fn token_content() -> Vec<u8> {
        let mut content = b"prefix ".to_vec();
        content.extend_from_slice(&runtime_token());
        content.extend_from_slice(b" suffix");
        content
    }

    fn differential_report(
        report_match: bool,
        allow_selected_only: bool,
    ) -> (AuthorizedRuleSet<'static>, DifferentialRunReport) {
        let rules = token_ruleset();
        let mut comparator = ExactComparator {
            identity: identity_for(&rules),
            report_match,
        };
        let case = run_case(
            &rules,
            &mut comparator,
            vec![leaked_file(b"src/generated.txt", &token_content())],
        );
        let mut bars = strict_bars();
        if report_match {
            bars.min_comparator_positive_observations_per_rule = 1;
        }
        if allow_selected_only {
            bars.max_tier1_selected_only = 1;
        }
        let report = compile_cases(&rules, bars, &[case]);
        (rules, report)
    }

    fn subject_for(report: &DifferentialRunReport) -> DetectorPromotionSubject {
        DetectorPromotionSubject {
            engine_id: report.ruleset_version.engine_id.clone(),
            engine_version: b"embedded-test-0".to_vec(),
            executable_digest: report.ruleset_version.engine_digest,
            source_digest: sha384(b"embedded engine source"),
            rule_manifest: ManifestPin {
                manifest_id: b"rule-manifest-test-1".to_vec(),
                digest: report.ruleset_version.manifest_digest,
            },
            allowlist_manifest: Some(ManifestPin {
                manifest_id: b"allowlist-test-1".to_vec(),
                digest: sha384(b"allowlist manifest"),
            }),
            fixture_manifest_digest: sha384(b"fixture manifest"),
            input_policy: DetectorInputPolicy {
                binary_coverage: true,
                utf16le_coverage: true,
                utf16be_coverage: true,
                window_bytes: 64 * 1_024,
                overlap_bytes: 64,
                max_file_logical_bytes: 16 * 1_024 * 1_024,
                max_total_logical_bytes: 16 * 1_024 * 1_024,
                max_scan_files: 1_024,
                max_chunks_per_file: 1_024,
                max_rule_bytes: 4_096,
                max_rule_states: 4_096,
                max_work_units: 1_000_000,
                max_output_findings: 1_024,
                provider_timeout_ms: 30_000,
            },
            threshold_profile: b"threshold-profile-stage2".to_vec(),
            policy_scope: scope(),
            policy_rule_index: 0,
        }
    }

    fn metric_rows(counts: OutcomeCounts) -> Vec<RuleFamilyCohortCounts> {
        vec![
            RuleFamilyCohortCounts {
                family_id: b"runtime-token".to_vec(),
                cohort_id: b"holdout-a".to_vec(),
                population: CalibrationPopulation::IndependentHoldout,
                tier: RuleTier::Quarantine,
                counts,
            },
            RuleFamilyCohortCounts {
                family_id: b"runtime-token".to_vec(),
                cohort_id: b"seeded-positive".to_vec(),
                population: CalibrationPopulation::InertSyntheticPositive,
                tier: RuleTier::Quarantine,
                counts: OutcomeCounts {
                    true_positives: 300,
                    false_positives: 0,
                    false_negatives: 0,
                    skips: 0,
                    unknowns: 0,
                },
            },
        ]
    }

    fn confidence_for(
        subject_digest: [u8; 48],
        subject: &DetectorPromotionSubject,
        report: &DifferentialRunReport,
    ) -> ConfidenceEvidence {
        ConfidenceEvidence {
            schema_version: CONFIDENCE_SCHEMA_VERSION.to_string(),
            subject_digest,
            corpus: CorpusProvenance {
                corpus_manifest_digest: report.blinding.case_manifest_digest,
                fixture_manifest_digest: subject.fixture_manifest_digest,
                label_manifest_digest: report.blinding.label_manifest_digest,
                inert_synthetic_families: true,
                independently_labelled_holdout: true,
                split_boundary_oracle_verified: true,
                native_test_keys_all_detected: true,
                generic_entropy_advisory_only: true,
            },
            required_tier_a_cohorts: vec![b"holdout-a".to_vec()],
            selected_rows: metric_rows(OutcomeCounts {
                true_positives: 200,
                false_positives: 1,
                false_negatives: 0,
                skips: 2,
                unknowns: 1,
            }),
            comparator_rows: metric_rows(OutcomeCounts {
                true_positives: 190,
                false_positives: 4,
                false_negatives: 5,
                skips: 2,
                unknowns: 1,
            }),
            dogfood: BenignDogfoodEvidence {
                dogfood_weeks: 4,
                sampled_benign_lands: 600,
                unique_benign_lands: 600,
                independent_benign_lands: 600,
                unnecessary_holds: 5,
                dependent_cluster_handling: DependentClusterHandling::NoDependentClusters,
                stratified_before_collection: true,
                first_predeclared_terminal_analysis: true,
                dogfood_log_digest: sha384(b"dogfood log"),
                terminal_analysis_digest: sha384(b"terminal analysis"),
            },
            adverse: FrozenAdverseEvidence {
                adverse_manifest_digest: sha384(b"adverse manifest"),
                supported_positive_cases: 300,
                independent_hard_negative_cases: 1,
                mandatory_false_allows: 0,
                split_boundary_oracle_misses: 0,
                native_test_key_misses: 0,
            },
            operational: OperationalPrecisionEvidence {
                true_positive_holds: 10,
                unnecessary_holds: 0,
                skipped_candidates: 2,
                unknown_candidates: 1,
            },
            hard_denials_counted_in_metrics: ActualUseFact::ConfirmedAbsent,
            lineage: CalibrationLineage::Initial,
            lineage_attestation_digest: sha384(b"initial calibration history"),
        }
    }

    fn facts() -> DifferentialPromotionFacts {
        DifferentialPromotionFacts {
            adapter_equivalence: ExternalArtifactFact {
                artifact_digest: sha384(b"adapter equivalence"),
                established: true,
            },
            independent_truth_labels: ExternalArtifactFact {
                artifact_digest: sha384(b"truth labels"),
                established: true,
            },
            explanations: Vec::new(),
            missing_native_canaries: 0,
            boundary_regressions: 0,
            raw_match_text_present: ActualUseFact::ConfirmedAbsent,
            secret_bytes_present: ActualUseFact::ConfirmedAbsent,
            fixture_ids_secret_derived: ActualUseFact::ConfirmedAbsent,
        }
    }

    struct Fixture {
        differential_report: DifferentialRunReport,
        subject: DetectorPromotionSubject,
        confidence: ConfidenceEvidence,
        facts: DifferentialPromotionFacts,
        founder_approval: FounderApproval,
    }

    impl Fixture {
        fn input(&self) -> DetectorPromotionInput<'_> {
            DetectorPromotionInput {
                subject: &self.subject,
                differential_report: &self.differential_report,
                differential_facts: &self.facts,
                confidence: &self.confidence,
                bars: DetectorPromotionBars::spec_minimum(),
                founder_approval: self.founder_approval,
            }
        }
    }

    fn fixture(report_match: bool, allow_selected_only: bool) -> Fixture {
        let (_rules, differential_report) = differential_report(report_match, allow_selected_only);
        let subject = subject_for(&differential_report);
        let subject_digest = detector_promotion_subject_digest(&subject).unwrap();
        let confidence = confidence_for(subject_digest, &subject, &differential_report);
        Fixture {
            differential_report,
            subject,
            confidence,
            facts: facts(),
            founder_approval: FounderApproval {
                approved: true,
                subject_digest,
                artifact_digest: sha384(b"founder approval"),
            },
        }
    }

    fn positive_fixture() -> Fixture {
        fixture(true, false)
    }

    fn gate_row(report: &DetectorPromotionReport, gate: PromotionGate) -> GateEvaluation {
        report
            .gate_evaluations
            .iter()
            .copied()
            .find(|row| row.gate == gate)
            .unwrap()
    }
    #[test]
    fn at_c07_positive_complete_evidence_promotes_exact_subject() {
        let fixture = positive_fixture();
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.schema_version, PROMOTION_SCHEMA_VERSION);
        assert_eq!(report.outcome, PromotionOutcome::Promoted);
        assert_eq!(report.enforcement, EnforcementDecision::MayEnforce);
        assert!(report.permits_enforcement());
        assert_eq!(report.gate_evaluations.len(), 31);
        assert!(report.gate_evaluations.iter().all(|row| row.passed));
        assert_eq!(report.differential.paired_cases, 1);
        assert_eq!(report.differential.unexplained_tier1_differences, 0);
        assert_eq!(report.confidence.operational_precision_ppm, Some(1_000_000));
    }

    #[test]
    fn subject_input_change_resets_evidence_binding_with_exact_error() {
        let mut fixture = positive_fixture();
        fixture.subject.input_policy.window_bytes = 16_384;
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::EvidenceScopeMismatch);
        assert_eq!(error.position, 0);
        assert_eq!(error.field, "confidence.subjectDigest");
    }

    #[test]
    fn subject_digest_changes_for_every_material_identity_input() {
        let fixture = positive_fixture();
        let baseline = detector_promotion_subject_digest(&fixture.subject).unwrap();
        let mut altered = fixture.subject.clone();
        altered.engine_version = b"embedded-test-1".to_vec();
        assert_ne!(
            detector_promotion_subject_digest(&altered).unwrap(),
            baseline
        );

        let mut altered = fixture.subject.clone();
        altered.source_digest = sha384(b"other source");
        assert_ne!(
            detector_promotion_subject_digest(&altered).unwrap(),
            baseline
        );

        let mut altered = fixture.subject.clone();
        altered.threshold_profile = b"other-thresholds".to_vec();
        assert_ne!(
            detector_promotion_subject_digest(&altered).unwrap(),
            baseline
        );
    }

    #[test]
    fn exact_confidence_bound_uses_integer_boundary() {
        assert!(exact_upper_bound_within_ppm(600, 5, MAX_BENIGN_UPPER_BOUND_PPM).unwrap());
        assert!(exact_upper_bound_within_ppm(600, 6, MAX_BENIGN_UPPER_BOUND_PPM).unwrap());
        assert!(!exact_upper_bound_within_ppm(600, 7, MAX_BENIGN_UPPER_BOUND_PPM).unwrap());
        assert!(!exact_upper_bound_within_ppm(600, 5, 10_000).unwrap());
        assert!(!exact_upper_bound_within_ppm(600, 5, 15_000).unwrap());
    }

    #[test]
    fn missing_founder_approval_fails_closed() {
        let mut fixture = positive_fixture();
        fixture.founder_approval.approved = false;
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        assert_eq!(report.enforcement, EnforcementDecision::ShadowAdvisoryOnly);
        assert!(!gate_row(&report, PromotionGate::FounderApproval).passed);
        assert!(!report.permits_enforcement());
    }

    #[test]
    fn founder_approval_without_artifact_fails_closed() {
        let mut fixture = positive_fixture();
        fixture.founder_approval.artifact_digest = [0; 48];
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert!(!gate_row(&report, PromotionGate::FounderApproval).passed);
    }

    #[test]
    fn at_c09_redaction_unknown_is_never_clean() {
        let mut fixture = positive_fixture();
        fixture.facts.secret_bytes_present = ActualUseFact::Unestablished;
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        assert!(!gate_row(&report, PromotionGate::ArtifactRedaction).passed);
    }

    #[test]
    fn unexplained_tier1_divergence_blocks_even_when_harness_bars_pass() {
        let fixture = fixture(false, true);
        assert_eq!(
            fixture.differential_report.outcome,
            DifferentialRunOutcome::BarsMet
        );
        assert_eq!(fixture.differential_report.total_disagreements, 1);
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        let row = gate_row(&report, PromotionGate::Tier1DifferencesExplained);
        assert!(!row.passed);
        assert_eq!(row.actual, 1);
    }

    #[test]
    fn fully_explained_tier1_divergence_can_pass_the_explanation_gate() {
        let mut fixture = fixture(false, true);
        fixture.facts.explanations.push(DivergenceExplanation {
            rule_id: b"runtime-token".to_vec(),
            relation: PairwiseRelation::SelectedOnly,
            count: 1,
            artifact_digest: sha384(b"redacted divergence explanation"),
        });
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert!(gate_row(&report, PromotionGate::Tier1DifferencesExplained).passed);
        assert_eq!(report.differential.unexplained_tier1_differences, 0);
        assert_eq!(report.differential.explained_tier1_differences, 1);
    }

    #[test]
    fn observed_unnecessary_holds_at_one_percent_do_not_pass() {
        let mut fixture = positive_fixture();
        fixture.confidence.dogfood.unnecessary_holds = 6;
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        assert!(!gate_row(&report, PromotionGate::ObservedUnnecessaryHolds).passed);
        assert!(gate_row(&report, PromotionGate::BenignUpperBound).passed);
    }

    #[test]
    fn seeded_positive_and_dogfood_populations_are_not_combined() {
        let fixture = positive_fixture();
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();
        let selected = &report.confidence.selected;

        assert!(selected.pooled.iter().any(|row| {
            row.population == CalibrationPopulation::IndependentHoldout
                && row.counts.true_positives == 200
        }));
        assert!(selected.pooled.iter().any(|row| {
            row.population == CalibrationPopulation::InertSyntheticPositive
                && row.counts.true_positives == 300
        }));
        assert!(selected.by_cohort.iter().any(|row| row.id == b"holdout-a"
            && row.counts.skips == 2
            && row.counts.unknowns == 1));
    }

    #[test]
    fn zero_denominator_tier_a_cohort_is_underpowered() {
        let mut fixture = positive_fixture();
        fixture.confidence.selected_rows[0].counts = OutcomeCounts::default();
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        assert!(!gate_row(&report, PromotionGate::CohortPower).passed);
        assert!(!gate_row(&report, PromotionGate::SelectedPrecision).passed);
        assert!(!gate_row(&report, PromotionGate::SelectedRecall).passed);
    }

    #[test]
    fn missing_required_tier_a_cohort_blocks_promotion() {
        let mut fixture = positive_fixture();
        fixture
            .confidence
            .required_tier_a_cohorts
            .push(b"holdout-b".to_vec());
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        assert!(!gate_row(&report, PromotionGate::CohortPower).passed);
    }

    #[test]
    fn duplicate_metric_row_mutant_fails_with_exact_position() {
        let mut fixture = positive_fixture();
        let duplicate = fixture.confidence.selected_rows[0].clone();
        fixture.confidence.selected_rows.push(duplicate);
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::DuplicateEntry);
        assert_eq!(error.position, 2);
        assert_eq!(error.field, "confidence.selectedRows");
    }

    #[test]
    fn post_failure_rerun_with_unchanged_rule_manifest_is_rejected() {
        let mut fixture = positive_fixture();
        fixture.confidence.lineage = CalibrationLineage::Rerun {
            prior_evidence_digest: sha384(b"failed evidence"),
            prior_rule_manifest_digest: fixture.subject.rule_manifest.digest,
            independent_rerun_digest: sha384(b"independent rerun"),
        };
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
        assert_eq!(error.position, 0);
        assert_eq!(error.field, "confidence.lineage.ruleManifestUnchanged");
    }

    #[test]
    fn hard_denial_unestablished_fails_closed() {
        let mut fixture = positive_fixture();
        fixture.confidence.hard_denials_counted_in_metrics = ActualUseFact::Unestablished;
        let input = fixture.input();
        let report = evaluate_detector_promotion(&input).unwrap();

        assert_eq!(report.outcome, PromotionOutcome::ShadowAdvisoryOnly);
        assert!(!gate_row(&report, PromotionGate::HardDenialsExcluded).passed);
    }

    #[test]
    fn tampered_differential_bar_row_mutant_fails_with_exact_position() {
        let mut fixture = positive_fixture();
        let row = fixture
            .differential_report
            .bar_evaluations
            .iter_mut()
            .find(|row| row.dimension == BarDimension::Tier1SelectedOnly)
            .unwrap();
        row.actual = 1;
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
        assert_eq!(error.position, 5);
        assert_eq!(error.field, "differential.barEvaluations.row");
    }

    #[test]
    fn tampered_per_rule_aggregate_mutant_fails_with_exact_position() {
        let mut fixture = positive_fixture();
        fixture.differential_report.per_rule[0].both_matched = 0;
        fixture.differential_report.per_rule[0].both_clean = 1;
        fixture.differential_report.per_rule[0].selected_positive = 0;
        fixture.differential_report.per_rule[0].comparator_positive = 0;
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
        assert_eq!(error.position, 0);
        assert_eq!(error.field, "differential.perRule.aggregate");
    }

    #[test]
    fn case_inventory_mutant_cannot_reuse_the_declared_corpus_digest() {
        let mut fixture = positive_fixture();
        fixture.differential_report.cases[0].input_set_digest = sha384(b"different input set");
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::EvidenceScopeMismatch);
        assert_eq!(error.field, "differential.caseManifestDigest");
    }

    #[test]
    fn disagreement_detail_must_match_case_rule_summary() {
        let mut fixture = fixture(false, true);
        let record = &mut fixture.differential_report.cases[0].disagreement_records[0];
        record.relation = PairwiseRelation::ComparatorOnly;
        record.selected_count = 0;
        record.comparator_count = 1;
        let input = fixture.input();
        let error = evaluate_detector_promotion(&input).unwrap_err();

        assert_eq!(error.kind, PromotionErrorKind::InconsistentEvidence);
        assert_eq!(error.field, "differential.case.disagreementDistribution");
    }
}
