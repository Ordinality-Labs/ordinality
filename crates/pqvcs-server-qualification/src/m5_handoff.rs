//! M5 performance/timing handoff evidence checker (M4 task 8.2).
//!
//! This sans-I/O checker validates exact facts recorded by measurement and
//! review adapters. It does not execute benchmarks, open workspaces, pack
//! storage, or claim that a performance target has passed. DF-07 evidence is
//! accepted only as matched clean-idle original/rerun pairs on one host
//! fingerprint, with exact medians, tails, input/environment/executable pins,
//! and preserved original artifacts. Historical M1 output, estimates,
//! simulator rows, missing rows, or reruns that reuse the original output are
//! evidence failures rather than implicit substitutes.
//!
//! The checker also closes the M5 handoff scope: time to first saved change
//! and hot-main qualification are measured explicitly, the Experiment 1
//! algorithm/writer/change-size matrix is complete, branches, workspaces and
//! storage packing have separately owned review evidence, and storage packing
//! is never accepted as garbage collection.

use std::collections::BTreeSet;
use std::fmt;

use crate::evidence_gate::{FreezeTree, HostPlatform};
use crate::m4_experiment2::{
    evaluate_pass_bar, PassBarMeasurement, PassBarOutcome, NH13_SPAN_NAMES,
};
use crate::storage_performance::{MeasurementScope, PerformanceResultLabel};

/// Stable schema identifier for an M5 handoff packet.
pub const M5_HANDOFF_PACKET_SCHEMA: &str = "m5-handoff-packet/v1";
/// Stable schema identifier for one DF-07 timing run embedded in the packet.
pub const DF07_TIMING_RUN_SCHEMA: &str = "m4-df07-timing-run/v1";
/// Additional exact span measuring user intent to the first durable visible saved change.
pub const TIME_TO_FIRST_SAVED_CHANGE_SPAN: &str = "time_to_first_saved_change";
/// Additional exact span measuring the complete hot-main land used by the pass bar.
pub const HOT_MAIN_END_TO_END_SPAN: &str = "hot_main_end_to_end_land";
/// Exact Experiment 1 writer-count sweep.
pub const EXPERIMENT1_WRITERS: [u32; 4] = [1, 16, 128, 1024];
/// Exact Experiment 1 change-size sweep in bytes.
pub const EXPERIMENT1_CHANGE_SIZES: [u32; 4] = [500, 2048, 10_240, 51_200];
/// Exact actions in each Experiment 1 configuration.
pub const EXPERIMENT1_ACTIONS_PER_CONFIG: u32 = 1000;
/// Exact entries per Experiment 1 checkpoint batch.
pub const EXPERIMENT1_BATCH_SIZE: u32 = 100;
/// Maximum accepted DF-07 pair rows in one packet.
pub const MAX_DF07_PAIRS: usize = 64;
/// Maximum accepted Experiment 1 rows in one packet.
pub const MAX_EXPERIMENT1_ROWS: usize = 256;
/// Maximum accepted distributions in one timing run.
pub const MAX_TIMING_DISTRIBUTIONS: usize = 64;
/// Exact writers required for hot-main qualification evidence.
pub const REQUIRED_HOT_MAIN_WRITERS: u32 = 1000;
/// One million nanoseconds per millisecond.
pub const NS_PER_MS: u64 = 1_000_000;

fn valid_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn nonempty(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte != 0)
}

fn valid_object_id(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn require_sha256(text: &str, field: &'static str) -> Result<(), M5HandoffError> {
    if valid_sha256(text) {
        Ok(())
    } else {
        Err(M5HandoffError::InvalidConfiguration(field))
    }
}

/// Workload lane required in the DF-07 matched timing matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TimingWorkload {
    /// First user-visible saved change in a fresh/clean measurement lane.
    TimeToFirstSavedChange,
    /// Hot-main serialization lane with exactly 1,000 concurrent writers.
    HotMain1000Writers,
}

impl TimingWorkload {
    /// Stable machine-readable workload label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TimeToFirstSavedChange => "time-to-first-saved-change",
            Self::HotMain1000Writers => "hot-main-1000-writers",
        }
    }

    /// Required workload lanes in deterministic order.
    pub const fn all() -> [Self; 2] {
        [Self::TimeToFirstSavedChange, Self::HotMain1000Writers]
    }
}

/// Signature algorithm lane in the Experiment 1 matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Experiment1Algorithm {
    /// Composite Default_Profile signature.
    Composite,
    /// ML-DSA-87 Strict_Profile signature.
    MlDsa87,
    /// Raw ECDSA P-384 primitive. It is never a log profile.
    EcdsaP384,
}

impl Experiment1Algorithm {
    /// Stable machine-readable algorithm label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Composite => "composite",
            Self::MlDsa87 => "ml-dsa-87",
            Self::EcdsaP384 => "ecdsa-p384",
        }
    }

    /// All algorithms in required report order.
    pub const fn all() -> [Self; 3] {
        [Self::Composite, Self::MlDsa87, Self::EcdsaP384]
    }

    const fn log_profile(self) -> bool {
        !matches!(self, Self::EcdsaP384)
    }
}

/// Immutable artifact pins common to one original or rerun measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactPins<'a> {
    /// SHA-256 of the exact physical/logical host fingerprint manifest.
    pub host_fingerprint_sha256: &'a str,
    /// SHA-256 of the exact OS/filesystem/cache environment manifest.
    pub environment_sha256: &'a str,
    /// SHA-256 of the canonical measurement input manifest.
    pub input_sha256: &'a str,
    /// SHA-256 of the exact executable or executable set.
    pub executable_sha256: &'a str,
    /// SHA-256 of the exact locked dependency set.
    pub dependency_sha256: &'a str,
    /// SHA-256 of the exact command/trace archive.
    pub command_trace_sha256: &'a str,
    /// SHA-256 of the complete original measurement output artifact.
    pub output_artifact_sha256: &'a str,
}

impl ArtifactPins<'_> {
    fn validate(&self) -> Result<(), M5HandoffError> {
        for (field, value) in [
            ("pins.hostFingerprint", self.host_fingerprint_sha256),
            ("pins.environment", self.environment_sha256),
            ("pins.input", self.input_sha256),
            ("pins.executable", self.executable_sha256),
            ("pins.dependencies", self.dependency_sha256),
            ("pins.commandTrace", self.command_trace_sha256),
            ("pins.outputArtifact", self.output_artifact_sha256),
        ] {
            require_sha256(value, field)?;
        }
        Ok(())
    }

    fn matched_execution_inputs(&self, other: &Self) -> bool {
        self.host_fingerprint_sha256 == other.host_fingerprint_sha256
            && self.input_sha256 == other.input_sha256
            && self.executable_sha256 == other.executable_sha256
            && self.dependency_sha256 == other.dependency_sha256
    }
}

/// One latency/cost distribution with exact right-censor accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimingDistribution<'a> {
    /// Exact span name. NH-13 names must not be renamed or merged.
    pub span: &'a str,
    /// Number of completed samples.
    pub sample_count: u64,
    /// Number of right-censored samples retained in the denominator.
    pub censored_count: u64,
    /// Exact denominator: completed plus censored samples.
    pub denominator: u64,
    /// Minimum completed latency/cost in nanoseconds.
    pub min_ns: u64,
    /// Median completed latency/cost in nanoseconds.
    pub median_ns: u64,
    /// 95th percentile completed latency/cost in nanoseconds.
    pub p95_ns: u64,
    /// 99th percentile completed latency/cost in nanoseconds.
    pub p99_ns: u64,
    /// Maximum completed latency/cost in nanoseconds.
    pub max_ns: u64,
    /// SHA-256 of the exact sample artifact used to derive these statistics.
    pub samples_artifact_sha256: &'a str,
}

impl TimingDistribution<'_> {
    fn validate(&self) -> Result<(), M5HandoffError> {
        if self.span.is_empty() {
            return Err(M5HandoffError::InvalidMeasurement("distribution.span"));
        }
        if self.sample_count == 0 {
            return Err(M5HandoffError::InvalidMeasurement(
                "distribution.sampleCount",
            ));
        }
        let accounted = self.sample_count.checked_add(self.censored_count).ok_or(
            M5HandoffError::InvalidMeasurement("distribution.denominator"),
        )?;
        if self.denominator == 0 || accounted != self.denominator {
            return Err(M5HandoffError::InvalidMeasurement(
                "distribution.denominator",
            ));
        }
        if self.min_ns == 0
            || self.median_ns < self.min_ns
            || self.p95_ns < self.median_ns
            || self.p99_ns < self.p95_ns
            || self.max_ns < self.p99_ns
        {
            return Err(M5HandoffError::InvalidMeasurement("distribution.ordering"));
        }
        require_sha256(self.samples_artifact_sha256, "distribution.samplesArtifact")?;
        Ok(())
    }
}

/// One original or rerun timing measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimingRun<'a> {
    /// Embedded run schema. Must be `DF07_TIMING_RUN_SCHEMA`.
    pub schema_version: &'a str,
    /// Host platform lane.
    pub platform: HostPlatform,
    /// Workload lane.
    pub workload: TimingWorkload,
    /// Required measured-result label. DF-07 accepts only `[MEASURED - CLEAN]`.
    pub measurement_label: PerformanceResultLabel,
    /// Exact pipeline scope. Must be complete.
    pub measurement_scope: MeasurementScope,
    /// Immutable input/environment/executable/output pins.
    pub pins: ArtifactPins<'a>,
    /// Whether the host adapter verified an idle clean measurement host before the run.
    pub clean_idle_verified: bool,
    /// Exact NH-13 and workload-specific span distributions.
    pub spans: Vec<TimingDistribution<'a>>,
    /// Whether overlapping spans are separately accounted in the source artifact.
    pub overlapping_span_accounting: bool,
    /// Whether right-censored samples are separately reported in every denominator.
    pub censored_tail_accounting: bool,
}

/// One matched original/rerun pair for one platform/workload lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedTimingPair<'a> {
    /// Original measurement row.
    pub original: TimingRun<'a>,
    /// Matched clean-idle rerun row.
    pub rerun: TimingRun<'a>,
    /// SHA-256 reference inside the rerun evidence to the original output artifact.
    pub rerun_original_artifact_sha256: &'a str,
    /// SHA-256 of the exact median/tail comparison artifact.
    pub comparison_artifact_sha256: &'a str,
    /// Host fact that original artifacts were preserved rather than reconstructed.
    pub original_artifacts_preserved: bool,
    /// Host fact that the rerun was independently executed rather than copied.
    pub independent_rerun_verified: bool,
}

/// Log-profile metrics required for composite and ML-DSA Experiment 1 rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Experiment1LogMetrics {
    /// Median serialized append time in nanoseconds.
    pub append_time_median_ns: u64,
    /// P99 serialized append time in nanoseconds.
    pub append_time_p99_ns: u64,
    /// Median stored bytes per action.
    pub bytes_per_action_median: u64,
    /// Maximum stored bytes per action.
    pub bytes_per_action_max: u64,
    /// Median checkpoint signing time in nanoseconds.
    pub checkpoint_sign_time_median_ns: u64,
    /// P99 checkpoint signing time in nanoseconds.
    pub checkpoint_sign_time_p99_ns: u64,
    /// Full-log verification time in nanoseconds.
    pub full_log_verify_time_ns: u64,
    /// Whether the finished log verification report passed.
    pub log_verification_passed: bool,
}

impl Experiment1LogMetrics {
    fn validate(&self) -> Result<(), M5HandoffError> {
        if self.append_time_median_ns == 0
            || self.append_time_p99_ns < self.append_time_median_ns
            || self.bytes_per_action_median == 0
            || self.bytes_per_action_max < self.bytes_per_action_median
            || self.checkpoint_sign_time_median_ns == 0
            || self.checkpoint_sign_time_p99_ns < self.checkpoint_sign_time_median_ns
            || self.full_log_verify_time_ns == 0
            || !self.log_verification_passed
        {
            return Err(M5HandoffError::InvalidMeasurement("experiment1.logMetrics"));
        }
        Ok(())
    }
}

/// One original or rerun Experiment 1 measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Experiment1Measurement<'a> {
    /// Immutable input/environment/executable/output pins.
    pub pins: ArtifactPins<'a>,
    /// Median signing time in nanoseconds.
    pub sign_time_median_ns: u64,
    /// P99 signing time in nanoseconds.
    pub sign_time_p99_ns: u64,
    /// Median verification time in nanoseconds.
    pub verify_time_median_ns: u64,
    /// P99 verification time in nanoseconds.
    pub verify_time_p99_ns: u64,
    /// Throughput in milli-actions per second, avoiding floating-point evidence.
    pub throughput_milli_actions_per_second: u64,
    /// Log metrics for real log profiles; absent for the raw ECDSA primitive.
    pub log_metrics: Option<Experiment1LogMetrics>,
}

impl Experiment1Measurement<'_> {
    fn validate(&self, algorithm: Experiment1Algorithm) -> Result<(), M5HandoffError> {
        self.pins.validate()?;
        if self.sign_time_median_ns == 0
            || self.sign_time_p99_ns < self.sign_time_median_ns
            || self.verify_time_median_ns == 0
            || self.verify_time_p99_ns < self.verify_time_median_ns
            || self.throughput_milli_actions_per_second == 0
        {
            return Err(M5HandoffError::InvalidMeasurement("experiment1.metrics"));
        }
        match (algorithm.log_profile(), self.log_metrics) {
            (true, Some(metrics)) => metrics.validate(),
            (false, None) => Ok(()),
            (true, None) => Err(M5HandoffError::Experiment1RowMismatch("missingLogMetrics")),
            (false, Some(_)) => Err(M5HandoffError::Experiment1RowMismatch(
                "rawPrimitiveLogMetrics",
            )),
        }
    }
}

/// One matched original/rerun Experiment 1 matrix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Experiment1Row<'a> {
    /// Signature algorithm lane.
    pub algorithm: Experiment1Algorithm,
    /// Concurrent writer count.
    pub writers: u32,
    /// Change size in bytes.
    pub change_size_bytes: u32,
    /// Total actions in this configuration.
    pub actions: u32,
    /// Entries per checkpoint batch.
    pub batch_size: u32,
    /// Original measurement.
    pub original: Experiment1Measurement<'a>,
    /// Matched clean-idle rerun.
    pub rerun: Experiment1Measurement<'a>,
    /// SHA-256 reference inside rerun evidence to the original output artifact.
    pub rerun_original_artifact_sha256: &'a str,
    /// SHA-256 of the exact median/tail comparison artifact.
    pub comparison_artifact_sha256: &'a str,
    /// Host fact that original artifacts were preserved rather than reconstructed.
    pub original_artifacts_preserved: bool,
    /// Host fact that the rerun was independently executed rather than copied.
    pub independent_rerun_verified: bool,
}

/// Explicit outcome of a handoff review topic. All outcomes are evidence;
/// omission or unclear scope is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReviewDisposition {
    /// Reviewed evidence is ready for M5 consumption.
    AcceptedForM5,
    /// Work is explicitly deferred to M5 with evidence coordinates.
    DeferredToM5,
    /// Work is explicitly rejected for M5 with evidence coordinates.
    RejectedForM5,
}

impl ReviewDisposition {
    /// Stable machine-readable disposition label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedForM5 => "accepted-for-m5",
            Self::DeferredToM5 => "deferred-to-m5",
            Self::RejectedForM5 => "rejected-for-m5",
        }
    }
}

/// Positive and intended-mutant review evidence for one handoff topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopicReview<'a> {
    /// Explicit review outcome.
    pub disposition: ReviewDisposition,
    /// Accountable owner identity for the review decision.
    pub owner: &'a str,
    /// SHA-256 of the complete review artifact.
    pub review_artifact_sha256: &'a str,
    /// SHA-256 of the positive evidence artifact.
    pub positive_artifact_sha256: &'a str,
    /// SHA-256 of the intended-mutant evidence artifact.
    pub intended_mutant_artifact_sha256: &'a str,
    /// Exact error/position produced by the intended mutant.
    pub mutant_error_position: &'a str,
    /// Host fact that the intended mutant left durable state unchanged.
    pub unchanged_state_verified: bool,
}

impl TopicReview<'_> {
    fn validate(&self, topic: &'static str) -> Result<(), M5HandoffError> {
        if !nonempty(self.owner) {
            return Err(M5HandoffError::InvalidReviewEvidence("review.owner"));
        }
        require_sha256(self.review_artifact_sha256, "review.artifact")?;
        require_sha256(self.positive_artifact_sha256, "review.positiveArtifact")?;
        require_sha256(
            self.intended_mutant_artifact_sha256,
            "review.intendedMutantArtifact",
        )?;
        if !nonempty(self.mutant_error_position) {
            return Err(M5HandoffError::InvalidReviewEvidence(
                "review.mutantErrorPosition",
            ));
        }
        if !self.unchanged_state_verified {
            return Err(M5HandoffError::InvalidReviewEvidence(topic));
        }
        Ok(())
    }
}

/// Storage-packing review with an explicit no-garbage-collection boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoragePackingReview<'a> {
    /// Ordinary topic evidence.
    pub review: TopicReview<'a>,
    /// The review explicitly states that garbage collection is outside this handoff.
    pub garbage_collection_explicitly_excluded: bool,
    /// The reviewed packing design does not reclaim unreachable objects as a GC substitute.
    pub object_reclamation_verified_absent: bool,
    /// The reviewed packing design does not rewrite or collect history as a GC substitute.
    pub history_rewrite_verified_absent: bool,
}

/// Complete M5 handoff review evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandoffReviews<'a> {
    /// SHA-256 of the G-19 performance-ledger review artifact that coordinates
    /// the branch, workspace and storage-packing rows.
    pub performance_ledger_artifact_sha256: &'a str,
    /// Branch semantics/scaling review.
    pub branches: TopicReview<'a>,
    /// Workspace semantics/scaling review.
    pub workspaces: TopicReview<'a>,
    /// Storage-packing review, explicitly not garbage collection.
    pub storage_packing: StoragePackingReview<'a>,
}

/// Hot-main qualification inputs and artifact bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotMainEvidence<'a> {
    /// Exact writer population. Must be 1,000.
    pub writers: u32,
    /// Maximum simultaneously in-flight writers observed.
    pub max_in_flight: u32,
    /// Requirement-15.5 pass-bar measurements.
    pub pass_bar: PassBarMeasurement,
    /// SHA-256 of the DF-02 hot-main matrix report artifact.
    pub df02_matrix_report_sha256: &'a str,
    /// SHA-256 of the DF-07 evidence manifest artifact; must match the packet manifest.
    pub df07_evidence_manifest_sha256: &'a str,
}

/// Immutable M5 handoff packet under evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M5HandoffPacket<'a> {
    /// Packet schema. Must be `M5_HANDOFF_PACKET_SCHEMA`.
    pub schema_version: &'a str,
    /// Exact source freeze the evidence evaluates.
    pub freeze: FreezeTree<'a>,
    /// SHA-256 of the immutable evidence-manifest artifact.
    pub evidence_manifest_sha256: &'a str,
    /// DF-07 matched-host original/rerun timing pairs.
    pub df07_pairs: Vec<MatchedTimingPair<'a>>,
    /// Experiment 1 matched original/rerun matrix rows.
    pub experiment1_rows: Vec<Experiment1Row<'a>>,
    /// Hot-main qualification evidence.
    pub hot_main: HotMainEvidence<'a>,
    /// Branch/workspace/storage-packing review evidence.
    pub reviews: HandoffReviews<'a>,
}

/// Stable machine-readable violation kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum M5HandoffError {
    /// Configuration or scalar input is malformed/missing.
    InvalidConfiguration(&'static str),
    /// Packet or embedded schema version differs from the exact schema.
    WrongSchemaVersion,
    /// Packet evidence is for a different exact commit/tree.
    WrongFreezeTree,
    /// A required DF-07 matrix row is absent.
    MissingDf07Row(&'static str),
    /// A required DF-07 matrix row is ambiguous because it appears more than once.
    DuplicateDf07Row(&'static str),
    /// Original/rerun timing evidence is not matched or not independent.
    TimingPairMismatch(&'static str),
    /// A mandatory NH-13 or workload-specific measurement span is absent.
    MissingMeasurementSpan(&'static str),
    /// One measurement span name appears more than once.
    DuplicateMeasurementSpan,
    /// Measurement counts, ordering, labels or scope are invalid.
    InvalidMeasurement(&'static str),
    /// A required Experiment 1 row is absent.
    MissingExperiment1Row {
        /// Algorithm lane.
        algorithm: Experiment1Algorithm,
        /// Writer count.
        writers: u32,
        /// Change size in bytes.
        change_size_bytes: u32,
    },
    /// An Experiment 1 row appears more than once.
    DuplicateExperiment1Row {
        /// Algorithm lane.
        algorithm: Experiment1Algorithm,
        /// Writer count.
        writers: u32,
        /// Change size in bytes.
        change_size_bytes: u32,
    },
    /// Experiment 1 original/rerun or matrix scalar facts do not match.
    Experiment1RowMismatch(&'static str),
    /// Review evidence is malformed, missing, or lacks mutant/unchanged-state proof.
    InvalidReviewEvidence(&'static str),
    /// Storage packing evidence attempts to substitute garbage collection.
    GarbageCollectionSubstitution,
    /// Hot-main qualification evidence is not bound to the exact measured rows.
    HotMainBindingMismatch(&'static str),
    /// An input count bound was exceeded.
    BoundExceeded(&'static str),
}

impl M5HandoffError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfiguration(_) => "ERR_M5_HANDOFF_INVALID_CONFIGURATION",
            Self::WrongSchemaVersion => "ERR_M5_HANDOFF_WRONG_SCHEMA",
            Self::WrongFreezeTree => "ERR_M5_HANDOFF_WRONG_FREEZE",
            Self::MissingDf07Row(_) => "ERR_M5_HANDOFF_MISSING_DF07_ROW",
            Self::DuplicateDf07Row(_) => "ERR_M5_HANDOFF_DUPLICATE_DF07_ROW",
            Self::TimingPairMismatch(_) => "ERR_M5_HANDOFF_TIMING_PAIR_MISMATCH",
            Self::MissingMeasurementSpan(_) => "ERR_M5_HANDOFF_MISSING_MEASUREMENT_SPAN",
            Self::DuplicateMeasurementSpan => "ERR_M5_HANDOFF_DUPLICATE_MEASUREMENT_SPAN",
            Self::InvalidMeasurement(_) => "ERR_M5_HANDOFF_INVALID_MEASUREMENT",
            Self::MissingExperiment1Row { .. } => "ERR_M5_HANDOFF_MISSING_EXPERIMENT1_ROW",
            Self::DuplicateExperiment1Row { .. } => "ERR_M5_HANDOFF_DUPLICATE_EXPERIMENT1_ROW",
            Self::Experiment1RowMismatch(_) => "ERR_M5_HANDOFF_EXPERIMENT1_ROW_MISMATCH",
            Self::InvalidReviewEvidence(_) => "ERR_M5_HANDOFF_INVALID_REVIEW_EVIDENCE",
            Self::GarbageCollectionSubstitution => "ERR_M5_HANDOFF_GC_SUBSTITUTION",
            Self::HotMainBindingMismatch(_) => "ERR_M5_HANDOFF_HOT_MAIN_BINDING",
            Self::BoundExceeded(_) => "ERR_M5_HANDOFF_BOUND_EXCEEDED",
        }
    }
}

impl fmt::Display for M5HandoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(field)
            | Self::MissingDf07Row(field)
            | Self::DuplicateDf07Row(field)
            | Self::TimingPairMismatch(field)
            | Self::MissingMeasurementSpan(field)
            | Self::InvalidMeasurement(field)
            | Self::Experiment1RowMismatch(field)
            | Self::InvalidReviewEvidence(field)
            | Self::HotMainBindingMismatch(field)
            | Self::BoundExceeded(field) => write!(f, "{} in {field}", self.code()),
            Self::MissingExperiment1Row {
                algorithm,
                writers,
                change_size_bytes,
            }
            | Self::DuplicateExperiment1Row {
                algorithm,
                writers,
                change_size_bytes,
            } => write!(
                f,
                "{} in experiment1[{} writers={} change_size_bytes={}]",
                self.code(),
                algorithm.as_str(),
                writers,
                change_size_bytes
            ),
            Self::WrongSchemaVersion => write!(f, "{} in schemaVersion", self.code()),
            Self::WrongFreezeTree => write!(f, "{} in freeze", self.code()),
            Self::DuplicateMeasurementSpan => {
                write!(f, "{} in distribution.span", self.code())
            }
            Self::GarbageCollectionSubstitution => {
                write!(f, "{} in reviews.storagePacking", self.code())
            }
        }
    }
}

impl std::error::Error for M5HandoffError {}

fn df07_position(platform: HostPlatform, workload: TimingWorkload) -> &'static str {
    match (platform, workload) {
        (HostPlatform::Linux, TimingWorkload::TimeToFirstSavedChange) => {
            "linux/time-to-first-saved-change"
        }
        (HostPlatform::Linux, TimingWorkload::HotMain1000Writers) => "linux/hot-main-1000-writers",
        (HostPlatform::Windows, TimingWorkload::TimeToFirstSavedChange) => {
            "windows/time-to-first-saved-change"
        }
        (HostPlatform::Windows, TimingWorkload::HotMain1000Writers) => {
            "windows/hot-main-1000-writers"
        }
    }
}

fn validate_timing_spans(
    workload: TimingWorkload,
    spans: &[TimingDistribution<'_>],
) -> Result<(), M5HandoffError> {
    if spans.len() > MAX_TIMING_DISTRIBUTIONS {
        return Err(M5HandoffError::BoundExceeded("timing.spans"));
    }
    let mut names = BTreeSet::new();
    for span in spans {
        span.validate()?;
        if !names.insert(span.span) {
            return Err(M5HandoffError::DuplicateMeasurementSpan);
        }
    }
    for required in NH13_SPAN_NAMES {
        if !names.contains(required) {
            return Err(M5HandoffError::MissingMeasurementSpan(required));
        }
    }
    let workload_span = match workload {
        TimingWorkload::TimeToFirstSavedChange => TIME_TO_FIRST_SAVED_CHANGE_SPAN,
        TimingWorkload::HotMain1000Writers => HOT_MAIN_END_TO_END_SPAN,
    };
    if !names.contains(workload_span) {
        return Err(M5HandoffError::MissingMeasurementSpan(workload_span));
    }
    Ok(())
}

fn validate_timing_run(run: &TimingRun<'_>) -> Result<(), M5HandoffError> {
    if run.schema_version != DF07_TIMING_RUN_SCHEMA {
        return Err(M5HandoffError::WrongSchemaVersion);
    }
    if run.measurement_label != PerformanceResultLabel::MeasuredClean
        || run.measurement_scope != MeasurementScope::COMPLETE
        || !run.clean_idle_verified
    {
        return Err(M5HandoffError::InvalidMeasurement("timing.cleanIdleScope"));
    }
    run.pins.validate()?;
    validate_timing_spans(run.workload, &run.spans)?;
    if !run.overlapping_span_accounting || !run.censored_tail_accounting {
        return Err(M5HandoffError::InvalidMeasurement("timing.spanAccounting"));
    }
    Ok(())
}

fn validate_timing_pair(pair: &MatchedTimingPair<'_>) -> Result<(), M5HandoffError> {
    validate_timing_run(&pair.original)?;
    validate_timing_run(&pair.rerun)?;
    if pair.original.platform != pair.rerun.platform
        || pair.original.workload != pair.rerun.workload
    {
        return Err(M5HandoffError::TimingPairMismatch("lane"));
    }
    if !pair
        .original
        .pins
        .matched_execution_inputs(&pair.rerun.pins)
    {
        return Err(M5HandoffError::TimingPairMismatch("hostOrInputs"));
    }
    if pair.original.pins.output_artifact_sha256 == pair.rerun.pins.output_artifact_sha256 {
        return Err(M5HandoffError::TimingPairMismatch("rerunCopiedOriginal"));
    }
    require_sha256(
        pair.rerun_original_artifact_sha256,
        "df07.rerunOriginalArtifact",
    )?;
    if pair.rerun_original_artifact_sha256 != pair.original.pins.output_artifact_sha256 {
        return Err(M5HandoffError::TimingPairMismatch("originalReference"));
    }
    require_sha256(pair.comparison_artifact_sha256, "df07.comparisonArtifact")?;
    if !pair.original_artifacts_preserved || !pair.independent_rerun_verified {
        return Err(M5HandoffError::TimingPairMismatch("preservation"));
    }
    let original_names: BTreeSet<_> = pair.original.spans.iter().map(|span| span.span).collect();
    let rerun_names: BTreeSet<_> = pair.rerun.spans.iter().map(|span| span.span).collect();
    if original_names != rerun_names {
        return Err(M5HandoffError::TimingPairMismatch("spanNames"));
    }
    Ok(())
}

fn validate_experiment1_row(row: &Experiment1Row<'_>) -> Result<(), M5HandoffError> {
    if !EXPERIMENT1_WRITERS.contains(&row.writers)
        || !EXPERIMENT1_CHANGE_SIZES.contains(&row.change_size_bytes)
        || row.actions != EXPERIMENT1_ACTIONS_PER_CONFIG
        || row.batch_size != EXPERIMENT1_BATCH_SIZE
    {
        return Err(M5HandoffError::Experiment1RowMismatch("matrixScalar"));
    }
    row.original.validate(row.algorithm)?;
    row.rerun.validate(row.algorithm)?;
    if !row.original.pins.matched_execution_inputs(&row.rerun.pins) {
        return Err(M5HandoffError::Experiment1RowMismatch("hostOrInputs"));
    }
    if row.original.pins.output_artifact_sha256 == row.rerun.pins.output_artifact_sha256 {
        return Err(M5HandoffError::Experiment1RowMismatch(
            "rerunCopiedOriginal",
        ));
    }
    require_sha256(
        row.rerun_original_artifact_sha256,
        "experiment1.rerunOriginalArtifact",
    )?;
    if row.rerun_original_artifact_sha256 != row.original.pins.output_artifact_sha256 {
        return Err(M5HandoffError::Experiment1RowMismatch("originalReference"));
    }
    require_sha256(
        row.comparison_artifact_sha256,
        "experiment1.comparisonArtifact",
    )?;
    if !row.original_artifacts_preserved || !row.independent_rerun_verified {
        return Err(M5HandoffError::Experiment1RowMismatch("preservation"));
    }
    Ok(())
}

fn validate_reviews(reviews: &HandoffReviews<'_>) -> Result<(), M5HandoffError> {
    require_sha256(
        reviews.performance_ledger_artifact_sha256,
        "reviews.performanceLedgerArtifact",
    )?;
    reviews.branches.validate("branches")?;
    reviews.workspaces.validate("workspaces")?;
    reviews.storage_packing.review.validate("storagePacking")?;
    if !reviews
        .storage_packing
        .garbage_collection_explicitly_excluded
        || !reviews.storage_packing.object_reclamation_verified_absent
        || !reviews.storage_packing.history_rewrite_verified_absent
    {
        return Err(M5HandoffError::GarbageCollectionSubstitution);
    }
    Ok(())
}

fn validate_hot_main(hot_main: &HotMainEvidence<'_>) -> Result<(), M5HandoffError> {
    if hot_main.writers != REQUIRED_HOT_MAIN_WRITERS || hot_main.max_in_flight < hot_main.writers {
        return Err(M5HandoffError::HotMainBindingMismatch("writers"));
    }
    require_sha256(
        hot_main.df02_matrix_report_sha256,
        "hotMain.df02MatrixReport",
    )?;
    require_sha256(
        hot_main.df07_evidence_manifest_sha256,
        "hotMain.df07EvidenceManifest",
    )?;
    Ok(())
}

fn distribution_median_ms<'a>(
    pair: &MatchedTimingPair<'a>,
    rerun: bool,
) -> Result<u64, M5HandoffError> {
    let run = if rerun { &pair.rerun } else { &pair.original };
    let span = run
        .spans
        .iter()
        .find(|span| span.span == HOT_MAIN_END_TO_END_SPAN)
        .ok_or(M5HandoffError::MissingMeasurementSpan(
            HOT_MAIN_END_TO_END_SPAN,
        ))?;
    span.median_ns
        .checked_div(NS_PER_MS)
        .ok_or(M5HandoffError::InvalidMeasurement("hotMain.medianUnits"))
}

fn validate_hot_main_row_binding(packet: &M5HandoffPacket<'_>) -> Result<(), M5HandoffError> {
    let pair = packet
        .df07_pairs
        .iter()
        .find(|pair| {
            pair.original.platform == HostPlatform::Linux
                && pair.original.workload == TimingWorkload::HotMain1000Writers
        })
        .ok_or(M5HandoffError::MissingDf07Row(
            "linux/hot-main-1000-writers",
        ))?;
    let original_ms = distribution_median_ms(pair, false)?;
    let rerun_ms = distribution_median_ms(pair, true)?;
    let conservative_ms = original_ms.max(rerun_ms);
    if packet.hot_main.pass_bar.median_land_ms_1000_writers != conservative_ms {
        return Err(M5HandoffError::HotMainBindingMismatch(
            "medianLandStatistic",
        ));
    }
    Ok(())
}

fn validate_df07_matrix(pairs: &[MatchedTimingPair<'_>]) -> Result<usize, M5HandoffError> {
    if pairs.len() > MAX_DF07_PAIRS {
        return Err(M5HandoffError::BoundExceeded("df07Pairs"));
    }
    for pair in pairs {
        validate_timing_pair(pair)?;
    }
    let mut accepted = 0usize;
    for workload in TimingWorkload::all() {
        let platform = HostPlatform::Linux;
        let matching = pairs
            .iter()
            .filter(|pair| pair.original.platform == platform && pair.original.workload == workload)
            .count();
        if matching == 0 {
            return Err(M5HandoffError::MissingDf07Row(df07_position(
                platform, workload,
            )));
        }
        if matching > 1 {
            return Err(M5HandoffError::DuplicateDf07Row(df07_position(
                platform, workload,
            )));
        }
        accepted = accepted.saturating_add(1);
    }
    Ok(accepted)
}

fn validate_experiment1_matrix(rows: &[Experiment1Row<'_>]) -> Result<usize, M5HandoffError> {
    if rows.len() > MAX_EXPERIMENT1_ROWS {
        return Err(M5HandoffError::BoundExceeded("experiment1Rows"));
    }
    for row in rows {
        validate_experiment1_row(row)?;
    }
    let mut accepted = 0usize;
    for algorithm in Experiment1Algorithm::all() {
        for writers in EXPERIMENT1_WRITERS {
            for change_size_bytes in EXPERIMENT1_CHANGE_SIZES {
                let matching = rows
                    .iter()
                    .filter(|row| {
                        row.algorithm == algorithm
                            && row.writers == writers
                            && row.change_size_bytes == change_size_bytes
                    })
                    .count();
                if matching == 0 {
                    return Err(M5HandoffError::MissingExperiment1Row {
                        algorithm,
                        writers,
                        change_size_bytes,
                    });
                }
                if matching > 1 {
                    return Err(M5HandoffError::DuplicateExperiment1Row {
                        algorithm,
                        writers,
                        change_size_bytes,
                    });
                }
                accepted = accepted.saturating_add(1);
            }
        }
    }
    Ok(accepted)
}

/// Derived hot-main qualification state. This is an exact evidence outcome,
/// not production authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HotMainQualification {
    /// Every requirement-15.5 target passed on exact measured evidence.
    Qualified,
    /// At least one exact target failed; the failure is evidence, not a missing row.
    NotQualified,
}

/// Successful M5 handoff evidence report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M5HandoffReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// Number of required DF-07 matrix rows closed.
    pub df07_rows: usize,
    /// Number of required Experiment 1 matrix rows closed.
    pub experiment1_rows: usize,
    /// Exact requirement-15.5 pass/fail outcome.
    pub pass_bar: PassBarOutcome,
    /// Derived hot-main qualification state.
    pub hot_main_qualification: HotMainQualification,
    /// Number of review topics closed.
    pub review_topics: usize,
}

/// Build/evidence capability input derived from one validated M5 handoff packet.
///
/// This value is producer-build provenance and performance evidence. It is not
/// a permit, does not authorize any individual change, and must not be embedded
/// in every proof-carrying change. The exact freeze and evidence-manifest pins
/// are copied so downstream proof producers can bind `header.producerBuildId`
/// to the immutable handoff evidence without retaining borrowed packet bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct M5BuildEvidenceInput {
    /// Successful sans-I/O handoff evaluation report.
    pub report: M5HandoffReport,
    /// Exact freeze commit object ID validated against externally supplied IDs.
    pub freeze_commit: String,
    /// Exact freeze tree object ID validated against externally supplied IDs.
    pub freeze_tree: String,
    /// SHA-256 of the immutable evidence manifest validated by the handoff packet.
    pub evidence_manifest_sha256: String,
}

impl M5BuildEvidenceInput {
    /// Stable producer-build identifier suitable for `header.producerBuildId`.
    ///
    /// The identifier names the validated handoff evidence manifest. It is
    /// provenance for the producing build/evidence lane only; it is neither a
    /// performance-success claim by itself nor per-change authorization.
    pub fn producer_build_id(&self) -> String {
        format!(
            "m5-handoff-evidence/sha256/{}",
            self.evidence_manifest_sha256
        )
    }

    /// Exact requirement-15.5 qualification outcome carried as performance evidence.
    pub fn performance_qualification(&self) -> HotMainQualification {
        self.report.hot_main_qualification
    }

    /// Build/evidence capability input never authorizes a change. Authorization
    /// remains the per-change policy, warrant, action, integration, durability,
    /// and publication evidence evaluated by the PCC verifier.
    pub fn authorizes_per_change(&self) -> bool {
        false
    }
}

/// Evaluates the immutable M5 handoff packet and returns the exact build/
/// evidence capability input derived from that successful evaluation.
///
/// A returned value can qualify or fail to qualify hot-main performance; both
/// outcomes are evidence. Neither outcome grants per-change authorization.
pub fn evaluate_m5_handoff_capability(
    expected_freeze: FreezeTree<'_>,
    packet: &M5HandoffPacket<'_>,
) -> Result<M5BuildEvidenceInput, M5HandoffError> {
    let report = evaluate_m5_handoff(expected_freeze, packet)?;
    Ok(M5BuildEvidenceInput {
        report,
        freeze_commit: packet.freeze.commit.to_owned(),
        freeze_tree: packet.freeze.tree.to_owned(),
        evidence_manifest_sha256: packet.evidence_manifest_sha256.to_owned(),
    })
}

/// Validates one immutable M5 handoff packet against exact externally supplied
/// freeze object IDs. Windows timing rows are validated when supplied, but the
/// DF-07 closure owned by this task is the exact Linux matrix; missing Linux
/// rows are refusals and never implied by Windows or historical rows.
pub fn evaluate_m5_handoff(
    expected_freeze: FreezeTree<'_>,
    packet: &M5HandoffPacket<'_>,
) -> Result<M5HandoffReport, M5HandoffError> {
    if packet.schema_version != M5_HANDOFF_PACKET_SCHEMA {
        return Err(M5HandoffError::WrongSchemaVersion);
    }
    if !valid_object_id(packet.freeze.commit) || !valid_object_id(packet.freeze.tree) {
        return Err(M5HandoffError::InvalidConfiguration("freeze"));
    }
    if packet.freeze != expected_freeze {
        return Err(M5HandoffError::WrongFreezeTree);
    }
    require_sha256(packet.evidence_manifest_sha256, "packet.evidenceManifest")?;
    validate_hot_main(&packet.hot_main)?;
    if packet.hot_main.df07_evidence_manifest_sha256 != packet.evidence_manifest_sha256 {
        return Err(M5HandoffError::HotMainBindingMismatch("evidenceManifest"));
    }
    validate_reviews(&packet.reviews)?;
    let df07_rows = validate_df07_matrix(&packet.df07_pairs)?;
    let experiment1_rows = validate_experiment1_matrix(&packet.experiment1_rows)?;
    validate_hot_main_row_binding(packet)?;
    let pass_bar = evaluate_pass_bar(packet.hot_main.pass_bar);
    let hot_main_qualification = if pass_bar.all_passed {
        HotMainQualification::Qualified
    } else {
        HotMainQualification::NotQualified
    };
    Ok(M5HandoffReport {
        schema: M5_HANDOFF_PACKET_SCHEMA,
        df07_rows,
        experiment1_rows,
        pass_bar,
        hot_main_qualification,
        review_topics: 3,
    })
}
