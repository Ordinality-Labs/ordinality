//! Evidence and operations checkpoint composition (M4 task 6.100).
//!
//! This checkpoint is a closed, sans-I/O comparator over the evidence outputs of
//! tasks 6.4 through 6.6 and 6.11 through 6.14. It does not execute Python,
//! spawn operating-system processes, read the unresolved-items register from a
//! repository, or infer provenance from mutable references. A host adapter must
//! supply the signed capability-DAG input, independently resolved artifact facts,
//! operations dry-run observations, Linux/Windows real-process history-matrix
//! summaries, history-horizon summaries, and the unresolved-items register.
//!
//! The composition is fail closed in both directions. The task-6.11 verifier is
//! re-evaluated exactly, every direct checkpoint task must carry positive,
//! intended-mutant and off-profile evidence in the target profile, and the typed
//! artifacts accepted by this checkpoint must be the same immutable artifacts
//! resolved into that DAG. Missing producers, missing lanes, substituted Windows
//! evidence, hollow dry runs, mutable evidence coordinates, or unresolved-items
//! entries without owner/gate/hash/founder/invalidation data are precise
//! incompleteness positions rather than implicit success.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use pqvcs_server_identity::encoding::push_len_prefixed_saturating;
use pqvcs_server_ops::checkpoint_validation::{push_sha, valid_bounded_text, valid_sha256};
use pqvcs_server_ops::history_horizon::HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION;
use pqvcs_server_ops::profile_promotion::{
    evaluate_profile_promotion, CapabilityProducer, EvidenceKind, ProductionEnablement,
    ProfilePromotionError, ProfilePromotionInput, PromotionIssue,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    REQUIRED_CRYPTO_PROVIDER, REQUIRED_CRYPTO_PROVIDER_VERSION, REQUIRED_CRYPTO_SYS_VERSION,
    REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES,
};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;

/// Schema/version identifier for the complete checkpoint input.
pub const EVIDENCE_OPERATIONS_CHECKPOINT_SCHEMA_VERSION: &str =
    "m4-evidence-operations-checkpoint/v1";
/// Stable machine-readable error code for incomplete checkpoint evidence.
pub(crate) const ERR_EVIDENCE_OPERATIONS_CHECKPOINT_INCOMPLETE: &str =
    "ERR_EVIDENCE_OPERATIONS_CHECKPOINT_INCOMPLETE";
/// Schema/version identifier for Python/independent-reader evidence.
pub const INDEPENDENT_READER_EVIDENCE_SCHEMA_VERSION: &str =
    "m4-independent-reader-checkpoint-evidence/v1";
/// Schema/version identifier for operations dry-run evidence.
pub const OPERATIONS_CHECKPOINT_EVIDENCE_SCHEMA_VERSION: &str =
    "m4-operations-checkpoint-evidence/v1";
/// Schema/version identifier for real-process history-matrix evidence.
pub const HISTORY_MATRIX_CHECKPOINT_SCHEMA_VERSION: &str =
    "m4-history-matrix-checkpoint-evidence/v1";
/// Schema/version identifier for history-horizon checkpoint evidence.
pub const HISTORY_HORIZON_CHECKPOINT_SCHEMA_VERSION: &str =
    "m4-history-horizon-checkpoint-evidence/v1";
/// Schema/version identifier for the unresolved-items register.
pub const UNRESOLVED_ITEMS_REGISTER_SCHEMA_VERSION: &str = "m4-unresolved-items-register/v1";
/// Exact target profile whose closure this checkpoint composes.
pub const REQUIRED_TARGET_PROFILE: &str = "production";
/// Canonical direct task closure named by task 6.100.
pub const REQUIRED_CHECKPOINT_TASKS: [&str; 7] =
    ["6.4", "6.5", "6.6", "6.11", "6.12", "6.13", "6.14"];
/// Canonical number of real-process matrix cases.
pub const REQUIRED_MATRIX_CASES: u64 = 9;
/// Canonical legal matrix rows.
pub const REQUIRED_MATRIX_LEGAL_ROWS: u64 = 7;
/// Canonical contradiction matrix rows.
pub const REQUIRED_MATRIX_CONTRADICTION_ROWS: u64 = 1;
/// Canonical inconclusive matrix rows.
pub const REQUIRED_MATRIX_INCONCLUSIVE_ROWS: u64 = 1;
/// Canonical number of history-horizon qualification cases.
pub const REQUIRED_HORIZON_CASES: u64 = 8;
/// Maximum bounded text field length accepted in checkpoint evidence.
pub(crate) const MAX_CHECKPOINT_TEXT_LEN: usize = 256;
/// Maximum number of unresolved-items rows accepted in one register.
pub(crate) const MAX_UNRESOLVED_ITEMS: usize = 4096;
/// Canonical unresolved evidence rows that remain open at this checkpoint.
pub const REQUIRED_UNRESOLVED_ITEM_IDS: [&str; 4] = [
    "EV-FORMAL-RERUN",
    "EV-FD15-CORPUS",
    "EV-WINDOWS-STORAGE-MATRIX",
    "EV-M3-FREEZE-RERUN",
];

fn valid_error_code(value: &str) -> bool {
    value.starts_with("ERR_")
        && value.len() > 4
        && value.len() <= MAX_CHECKPOINT_TEXT_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn require_sha256(errors: &mut Vec<String>, field: &str, value: &str) {
    push_sha(errors, field, value);
}

fn require_text(errors: &mut Vec<String>, field: &str, value: &str) {
    if !valid_bounded_text(value, MAX_CHECKPOINT_TEXT_LEN) {
        errors.push(format!("{field}: missing, overlong or NUL-containing text"));
    }
}

fn require_flag(errors: &mut Vec<String>, field: &str, value: bool, requirement: &str) {
    if !value {
        errors.push(format!("{field}: {requirement}"));
    }
}

/// Facts for the task-6.4 Python reader lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonReaderCheckpointFacts<'a> {
    /// Immutable artifact digest resolved independently into the capability DAG.
    pub artifact_sha256: &'a str,
    /// Number of positive record-type decode cases.
    pub positive_decode_cases: u64,
    /// Number of negative cases with exact checker positions.
    pub negative_position_cases: u64,
    /// Number of record types covered by the independent reader.
    pub covered_record_types: u64,
    /// Positive cases re-encoded byte for byte.
    pub byte_for_byte_reencode: bool,
    /// No production parser or generated production table was reused.
    pub production_parser_reuse_absent: bool,
}

/// Facts for the task-6.5 Python trust-verifier lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonTrustCheckpointFacts<'a> {
    /// Immutable artifact digest resolved independently into the capability DAG.
    pub artifact_sha256: &'a str,
    /// Machine-readable primitive provider name.
    pub primitive_provider: &'a str,
    /// Machine-readable primitive provider version.
    pub primitive_provider_version: &'a str,
    /// Machine-readable primitive provider sys-crate version.
    pub primitive_sys_version: &'a str,
    /// Immutable digest of the provider boundary used by the run.
    pub provider_boundary_sha256: &'a str,
    /// Number of positive verification reports accepted.
    pub verified_positive_reports: u64,
    /// Number of invalid-signature mutants rejected.
    pub invalid_signature_mutants: u64,
    /// Missing agreement-verification input was not treated as verified.
    pub missing_agreement_unverified: bool,
    /// Byte equality was not accepted as a signature verification.
    pub byte_equality_rejected: bool,
    /// Refusal paths left durable state unchanged.
    pub refusal_mutation_free: bool,
}

/// Facts for the task-6.6 Python replay lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonReplayCheckpointFacts<'a> {
    /// Immutable artifact digest resolved independently into the capability DAG.
    pub artifact_sha256: &'a str,
    /// Positive prefix replay cases.
    pub positive_prefix_cases: u64,
    /// Negative replay cases with exact checker positions.
    pub negative_position_cases: u64,
    /// Identity-role replay cases.
    pub identity_role_cases: u64,
    /// Merge replay cases.
    pub merge_cases: u64,
    /// Redaction replay cases.
    pub redaction_cases: u64,
}

/// Facts for independent conformance-corpus and generator independence evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentCorpusCheckpointFacts<'a> {
    /// Path of the independent generator script.
    pub generator_script: &'a str,
    /// Immutable digest of generator input manifest.
    pub input_manifest_sha256: &'a str,
    /// Immutable digest of generated output corpus.
    pub output_corpus_sha256: &'a str,
    /// Immutable digest of mutation manifest.
    pub mutation_manifest_sha256: &'a str,
    /// Immutable digest of the exact generator command transcript.
    pub exact_command_sha256: &'a str,
    /// Immutable digest of key-reference manifest.
    pub key_references_sha256: &'a str,
    /// Positive corpus cases.
    pub positive_cases: u64,
    /// Intended-negative corpus cases.
    pub negative_cases: u64,
    /// Number of canonical vector families represented.
    pub vector_families: usize,
    /// Selected native-A header corpus is present.
    pub selected_header: &'a str,
    /// Registry and conformance manifest validation completed.
    pub registry_manifest_validated: bool,
    /// Generator independence was independently checked rather than asserted.
    pub generator_independence_verified: bool,
    /// Mutation-manifest rows were complete rather than spot checked.
    pub mutation_manifest_complete: bool,
    /// Corpus byte lengths were recorded completely.
    pub byte_lengths_complete: bool,
    /// Expected exact error positions were recorded completely.
    pub error_positions_complete: bool,
    /// Independent positive/negative polarity check passed.
    pub independent_polarity_check: bool,
    /// Local equivalence classes were completely represented.
    pub local_equivalence_classes_complete: bool,
    /// Release-closure equivalence evidence was completely represented.
    pub release_closure_equivalence_complete: bool,
}

/// Python/independent-reader evidence bundle for tasks 6.4 through 6.6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentReaderCheckpointEvidence<'a> {
    /// Exact lane schema version.
    pub schema_version: &'a str,
    /// Immutable digest of the standalone-format specification fixture.
    pub standalone_format_sha256: &'a str,
    /// Immutable digest of the approved registry inventory used by the lanes.
    pub registry_sha256: &'a str,
    /// Immutable digest of the independent vector manifest used by the lanes.
    pub vector_manifest_sha256: &'a str,
    /// Python reader lane facts.
    pub reader: PythonReaderCheckpointFacts<'a>,
    /// Python trust-verifier lane facts.
    pub trust: PythonTrustCheckpointFacts<'a>,
    /// Python replay lane facts.
    pub replay: PythonReplayCheckpointFacts<'a>,
    /// Independent corpus facts.
    pub corpus: IndependentCorpusCheckpointFacts<'a>,
}

/// Positive dry-run facts for one operations lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationsLaneCheckpointFacts {
    /// Preflight performed no durable mutation.
    pub preflight_read_only: bool,
    /// Dry run ran against an isolated scratch lane.
    pub dry_run_isolated: bool,
    /// Durable live mutations observed during the dry run.
    pub dry_run_live_mutations: u64,
    /// Scratch mutations observed during the dry run.
    pub dry_run_scratch_mutations: u64,
    /// Execution happened only after a certain floor was established.
    pub execute_after_certain_floor: bool,
    /// The floor bound the exact pinned HWM used by the operation.
    pub exact_floor_binding: bool,
    /// The dry-run plan digest exactly matched preflight.
    pub plan_digest_match: bool,
    /// The live output exactly matched the independently reread dry-run output.
    pub output_matches_dry_run: bool,
}

/// Finite retry evidence for injected quorum unreachability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationsRetryCheckpointFacts<'a> {
    /// Configured maximum attempts.
    pub max_attempts: u64,
    /// Observed attempts.
    pub observed_attempts: u64,
    /// Observed backoff delays in order.
    pub observed_delays_ms: Vec<u64>,
    /// Exact terminal error code.
    pub terminal_error_code: &'a str,
    /// Live and scratch mutation count after exhaustion.
    pub mutations_after_exhaustion: u64,
}

/// Operations dry-run evidence for task 6.12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationsCheckpointEvidence<'a> {
    /// Exact lane schema version.
    pub schema_version: &'a str,
    /// Immutable artifact digest resolved independently into the capability DAG.
    pub artifact_sha256: &'a str,
    /// Positive restore lane facts.
    pub restore: OperationsLaneCheckpointFacts,
    /// Positive export lane facts.
    pub export: OperationsLaneCheckpointFacts,
    /// Finite retry evidence.
    pub retry: OperationsRetryCheckpointFacts<'a>,
    /// Exact uncertain-floor refusal code.
    pub uncertain_floor_error_code: &'a str,
    /// Uncertain-floor refusal performed zero durable writes.
    pub uncertain_floor_zero_writes: bool,
    /// Exact dry-run/preflight mismatch refusal code.
    pub dry_run_mismatch_error_code: &'a str,
    /// Dry-run mismatch blocked live execution.
    pub mismatch_blocked_execute: bool,
    /// Dry-run mismatch performed zero live writes.
    pub mismatch_zero_live_writes: bool,
}

/// One host lane of real-process history-matrix evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixLaneCheckpointEvidence<'a> {
    /// Immutable artifact digest for this host lane.
    pub artifact_sha256: &'a str,
    /// Immutable digest of the validated matrix report.
    pub report_sha256: &'a str,
    /// Immutable digest of the exact platform-neutral Linux fixture.
    pub fixture_sha256: &'a str,
    /// Total matrix cases represented.
    pub cases: u64,
    /// Legal matrix rows.
    pub legal_rows: u64,
    /// Minimal-contradiction rows.
    pub contradiction_rows: u64,
    /// Inconclusive rows.
    pub inconclusive_rows: u64,
    /// Rows used the exact Linux fixture manifest.
    pub exact_linux_fixture: bool,
    /// Canonical bytes were independently checked rather than trusted by process exit.
    pub independent_checker: bool,
    /// Rows crossed real operating-system process boundaries.
    pub real_process: bool,
    /// Rows used a real filesystem adapter.
    pub real_filesystem: bool,
    /// The bounded witness row and bounded unknowns were represented.
    pub bounded_witness_present: bool,
    /// Run seed and implementation versions were archived exactly.
    pub seed_versions_archived: bool,
}

/// Linux/Windows real-process history-matrix evidence for task 6.14.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryMatrixCheckpointEvidence<'a> {
    /// Exact lane schema version.
    pub schema_version: &'a str,
    /// Linux fixture/parity lane.
    pub linux: MatrixLaneCheckpointEvidence<'a>,
    /// Windows real-process lane.
    pub windows: MatrixLaneCheckpointEvidence<'a>,
    /// Linux evidence is explicitly parity/fixture evidence rather than a substitute for Windows.
    pub linux_fixture_parity_only: bool,
    /// Whether dm-flakey or another Linux-only fault lane was substituted for Windows.
    pub dm_flakey_substituted: bool,
}

/// History-horizon evidence for task 6.13.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryHorizonCheckpointEvidence<'a> {
    /// Exact checkpoint lane schema version.
    pub schema_version: &'a str,
    /// Immutable artifact digest resolved independently into the capability DAG.
    pub artifact_sha256: &'a str,
    /// Exact task-6.13 execution schema observed by the runner.
    pub execution_schema_version: &'a str,
    /// Number of canonical horizon cases represented.
    pub cases: u64,
    /// Operator alarm preceded inhibition and the irreversible cap.
    pub alarm_before_cap: bool,
    /// Reserve settlement consumed exact headroom and released the reservation.
    pub reserve_settlement_exact: bool,
    /// Exact 65,537th journal occurrence refusal code.
    pub journal_refusal_code: &'a str,
    /// Cold export reread the exact complete capsule digest.
    pub cold_export_digest_match: bool,
    /// Monitor overflow refusal was mutation-free.
    pub monitor_overflow_mutation_free: bool,
    /// Intended mutants were detected with exact positions.
    pub intended_mutants_detected: bool,
    /// Refusal state was unchanged.
    pub refusal_state_unchanged: bool,
}

/// Coordinate provenance kind for one unresolved-register evidence reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceCoordinateKind {
    /// Immutable content-addressed object hash.
    ImmutableObject,
    /// Repository commit and path pinned to an immutable revision.
    RepositoryCommitPath,
    /// Reproducible generated replacement for unavailable original text.
    GeneratedReplacement,
    /// Extracted immutable line range.
    ExtractedLineRange,
    /// Original evidence is unavailable; replacement provenance is explicit.
    UnavailableOriginal,
    /// Live mutable reference, never sufficient by itself for closure evidence.
    LiveMutableReference,
}

impl EvidenceCoordinateKind {
    /// Stable machine-readable coordinate-kind identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ImmutableObject => "immutable-object",
            Self::RepositoryCommitPath => "repository-commit-path",
            Self::GeneratedReplacement => "generated-replacement",
            Self::ExtractedLineRange => "extracted-line-range",
            Self::UnavailableOriginal => "unavailable-original",
            Self::LiveMutableReference => "live-mutable-reference",
        }
    }
}

/// One unresolved-items register row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedItemCheckpointRow<'a> {
    /// Stable unresolved-item identifier.
    pub id: &'a str,
    /// Named accountable owner.
    pub owner: &'a str,
    /// Named gate that may close the item.
    pub gate: &'a str,
    /// Immutable hash of the evidence/decision currently supporting the row.
    pub evidence_sha256: &'a str,
    /// Explicit founder dependency or the machine-readable value `none`.
    pub founder_dependency: &'a str,
    /// Named evidence or decision required for closure; narrative consensus is not sufficient.
    pub closing_evidence: &'a str,
    /// Explicit invalidation rule.
    pub invalidation_rule: &'a str,
    /// Coordinate provenance kind.
    pub coordinate_kind: EvidenceCoordinateKind,
    /// Generated/unavailable evidence has reproducible replacement provenance.
    pub replacement_reproducible: bool,
    /// The row carries an explicit status rather than inheriting one by omission.
    pub explicit_status: bool,
}

/// Hash-pinned unresolved-items register evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedItemsCheckpointRegister<'a> {
    /// Exact register schema version.
    pub schema_version: &'a str,
    /// Immutable digest of the canonical register bytes.
    pub register_sha256: &'a str,
    /// Immutable digest of the independent review evidence.
    pub review_artifact_sha256: &'a str,
    /// Independent review was performed against the pinned register.
    pub independently_reviewed: bool,
    /// Register rows. Task 6.100 has known unresolved external-evidence items, so an
    /// empty register is incomplete rather than trivially clean.
    pub items: &'a [UnresolvedItemCheckpointRow<'a>],
}

/// Complete input to the evidence and operations checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceOperationsCheckpointInput<'a> {
    /// Exact checkpoint input schema version.
    pub schema_version: &'a str,
    /// Signed capability-DAG promotion input re-evaluated by this checkpoint.
    pub capability_dag: ProfilePromotionInput<'a>,
    /// Python/independent-reader evidence.
    pub independent_reader: IndependentReaderCheckpointEvidence<'a>,
    /// Operations dry-run evidence.
    pub operations: OperationsCheckpointEvidence<'a>,
    /// Linux/Windows real-process history-matrix evidence.
    pub history_matrix: HistoryMatrixCheckpointEvidence<'a>,
    /// History-horizon evidence.
    pub history_horizon: HistoryHorizonCheckpointEvidence<'a>,
    /// Hash-pinned unresolved-items register.
    pub unresolved_items: UnresolvedItemsCheckpointRegister<'a>,
}

/// Complete deterministic incompleteness report for checkpoint refusal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceOperationsCheckpointIncomplete {
    /// Top-level checkpoint schema did not match exactly.
    pub wrong_schema_version: bool,
    /// Signed capability-DAG/promotion failures.
    pub capability_failures: Vec<String>,
    /// Producer lanes missing from the canonical graph.
    pub missing_producers: Vec<String>,
    /// Direct checkpoint tasks missing positive, mutant or off-profile evidence.
    pub missing_direct_task_evidence: Vec<String>,
    /// Python/independent-reader evidence failures.
    pub invalid_independent_reader: Vec<String>,
    /// Operations evidence failures.
    pub invalid_operations: Vec<String>,
    /// Linux/Windows history-matrix evidence failures.
    pub invalid_history_matrix: Vec<String>,
    /// History-horizon evidence failures.
    pub invalid_history_horizon: Vec<String>,
    /// Unresolved-items register failures.
    pub invalid_unresolved_items: Vec<String>,
    /// DAG artifact and typed-lane artifact binding failures.
    pub cross_binding_failures: Vec<String>,
}

impl EvidenceOperationsCheckpointIncomplete {
    fn any(&self) -> bool {
        self != &Self::default()
    }

    fn total_issues(&self) -> usize {
        self.capability_failures
            .len()
            .saturating_add(self.missing_producers.len())
            .saturating_add(self.missing_direct_task_evidence.len())
            .saturating_add(self.invalid_independent_reader.len())
            .saturating_add(self.invalid_operations.len())
            .saturating_add(self.invalid_history_matrix.len())
            .saturating_add(self.invalid_history_horizon.len())
            .saturating_add(self.invalid_unresolved_items.len())
            .saturating_add(self.cross_binding_failures.len())
            .saturating_add(usize::from(self.wrong_schema_version))
    }

    fn normalize(&mut self) {
        for values in [
            &mut self.capability_failures,
            &mut self.missing_producers,
            &mut self.missing_direct_task_evidence,
            &mut self.invalid_independent_reader,
            &mut self.invalid_operations,
            &mut self.invalid_history_matrix,
            &mut self.invalid_history_horizon,
            &mut self.invalid_unresolved_items,
            &mut self.cross_binding_failures,
        ] {
            values.sort();
            values.dedup();
        }
    }
}

/// Error returned when evidence/operations checkpoint evidence is incomplete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceOperationsCheckpointError {
    /// One or more exact closure, provenance, platform or evidence checks failed.
    Incomplete(Box<EvidenceOperationsCheckpointIncomplete>),
}

impl EvidenceOperationsCheckpointError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        ERR_EVIDENCE_OPERATIONS_CHECKPOINT_INCOMPLETE
    }
}

impl fmt::Display for EvidenceOperationsCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(report) => write!(
                f,
                "{ERR_EVIDENCE_OPERATIONS_CHECKPOINT_INCOMPLETE}: {} issue(s)",
                report.total_issues()
            ),
        }
    }
}

impl Error for EvidenceOperationsCheckpointError {}

/// Successful checkpoint report. It is an evidence-composition result only and
/// does not authorize production startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceOperationsCheckpointReport {
    /// Number of transitive DAG tasks verified by task 6.11 promotion.
    pub verified_tasks: usize,
    /// Number of independently resolved DAG evidence artifacts.
    pub dag_evidence_artifacts: usize,
    /// Number of consumed canonical predecessor edges.
    pub consumed_edges: usize,
    /// Number of independent-reader record types represented.
    pub independent_record_types: u64,
    /// Number of canonical vector families represented.
    pub vector_families: usize,
    /// Number of positive operations lanes represented.
    pub operations_lanes: u64,
    /// Number of real-process matrix cases per host lane.
    pub matrix_cases_per_lane: u64,
    /// Number of history-horizon cases represented.
    pub history_horizon_cases: u64,
    /// Number of unresolved-items rows represented.
    pub unresolved_items: usize,
}

fn positive_resolution_exists(
    input: &ProfilePromotionInput<'_>,
    task: &str,
    artifact_sha256: &str,
) -> bool {
    input.evidence_resolutions.iter().any(|resolution| {
        resolution.task == task
            && resolution.profile == REQUIRED_TARGET_PROFILE
            && resolution.kind == EvidenceKind::Positive
            && resolution.artifact_sha256 == artifact_sha256
    })
}

fn cross_bind_task_artifact(
    input: &ProfilePromotionInput<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
    task: &str,
    artifact_sha256: &str,
) {
    if !positive_resolution_exists(input, task, artifact_sha256) {
        incomplete.cross_binding_failures.push(format!(
            "task={task} positive artifact={artifact_sha256} is not independently resolved in the capability DAG"
        ));
    }
}

fn append_promotion_issues(
    label: &str,
    issues: &[PromotionIssue],
    capability_failures: &mut Vec<String>,
) {
    for issue in issues {
        capability_failures.push(format!(
            "capability.{label}.{}[{}]: {}",
            issue.field, issue.position, issue.detail
        ));
    }
}

fn validate_capability_dag(
    input: &EvidenceOperationsCheckpointInput<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
) -> (usize, usize, usize) {
    if input.capability_dag.target.profile != REQUIRED_TARGET_PROFILE {
        incomplete.capability_failures.push(format!(
            "target.profile={} differs from required {REQUIRED_TARGET_PROFILE}",
            input.capability_dag.target.profile
        ));
    }
    if input.capability_dag.target.root_tasks != REQUIRED_CHECKPOINT_TASKS {
        incomplete.capability_failures.push(
            "target.root-tasks must be exactly 6.4,6.5,6.6,6.11,6.12,6.13,6.14 in canonical order"
                .to_owned(),
        );
    }

    let producer_ids: BTreeSet<&str> = input
        .capability_dag
        .task_pins
        .iter()
        .map(|pin| pin.producer.id())
        .collect();
    for producer in CapabilityProducer::all() {
        if !producer_ids.contains(producer.id()) {
            incomplete.missing_producers.push(format!(
                "producer lane {} has no canonical task pin",
                producer.id()
            ));
        }
    }

    for task in REQUIRED_CHECKPOINT_TASKS {
        for kind in [
            EvidenceKind::Positive,
            EvidenceKind::IntendedMutant,
            EvidenceKind::OffProfileRefusal,
        ] {
            let present = input
                .capability_dag
                .evidence_resolutions
                .iter()
                .any(|resolution| {
                    resolution.task == task
                        && resolution.profile == REQUIRED_TARGET_PROFILE
                        && resolution.kind == kind
                });
            if !present {
                incomplete.missing_direct_task_evidence.push(format!(
                    "task={task} profile={REQUIRED_TARGET_PROFILE} kind={} is absent",
                    kind.id()
                ));
            }
        }
    }

    match evaluate_profile_promotion(&input.capability_dag) {
        Ok(permit) => {
            if permit.production_enablement() != ProductionEnablement::NotGrantedByTaskCompletion {
                incomplete.capability_failures.push(
                    "task completion or DAG qualification must not enable production".to_owned(),
                );
            }
            (
                permit.verified_tasks(),
                permit.evidence_artifacts(),
                permit.consumed_edges(),
            )
        }
        Err(ProfilePromotionError::Incomplete(report)) => {
            if report.wrong_schema_version {
                incomplete
                    .capability_failures
                    .push("capability.schema-version mismatch".to_owned());
            }
            for (label, issues) in [
                ("signature", &report.signature_failures),
                ("task-graph", &report.invalid_task_graph),
                ("dag-shape", &report.dag_shape_failures),
                ("task-hash", &report.task_hash_mismatches),
                ("missing-predecessor", &report.missing_predecessors),
                ("wrong-profile", &report.wrong_profile_predecessors),
                ("insufficient-outcome", &report.insufficient_task_outcomes),
                ("missing-positive", &report.missing_positive_exits),
                ("missing-mutant", &report.missing_mutant_exits),
                ("missing-off-profile", &report.missing_off_profile_refusals),
                ("missing-evidence", &report.missing_evidence),
                ("evidence-hash", &report.evidence_hash_mismatches),
                ("invalid-evidence", &report.invalid_evidence),
                ("unexpected-evidence", &report.unexpected_evidence),
                ("missing-consumption", &report.missing_consumption_edges),
                (
                    "unexpected-consumption",
                    &report.unexpected_consumption_edges,
                ),
                ("producer-gap", &report.producer_gaps),
            ] {
                append_promotion_issues(label, issues, &mut incomplete.capability_failures);
            }
            if incomplete.capability_failures.is_empty() {
                incomplete
                    .capability_failures
                    .push(ERR_EVIDENCE_OPERATIONS_CHECKPOINT_INCOMPLETE.to_owned());
            }
            (0, 0, 0)
        }
    }
}

fn validate_independent_reader(
    input: &EvidenceOperationsCheckpointInput<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
) -> (u64, usize) {
    let evidence = &input.independent_reader;
    let errors = &mut incomplete.invalid_independent_reader;
    if evidence.schema_version != INDEPENDENT_READER_EVIDENCE_SCHEMA_VERSION {
        errors.push("schema-version mismatch".to_owned());
    }
    for (field, value) in [
        ("standalone-format", evidence.standalone_format_sha256),
        ("registry", evidence.registry_sha256),
        ("vector-manifest", evidence.vector_manifest_sha256),
        ("reader-artifact", evidence.reader.artifact_sha256),
        ("trust-artifact", evidence.trust.artifact_sha256),
        ("replay-artifact", evidence.replay.artifact_sha256),
        ("provider-boundary", evidence.trust.provider_boundary_sha256),
        ("input-manifest", evidence.corpus.input_manifest_sha256),
        ("output-corpus", evidence.corpus.output_corpus_sha256),
        (
            "mutation-manifest",
            evidence.corpus.mutation_manifest_sha256,
        ),
    ] {
        require_sha256(errors, field, value);
    }

    let record_types = m4_decoder_corpus()
        .map(|corpus| corpus.targets().count() as u64)
        .unwrap_or(0);
    if evidence.reader.covered_record_types != record_types || record_types == 0 {
        errors.push(format!(
            "reader covered-record-types={} differs from canonical corpus count={record_types}",
            evidence.reader.covered_record_types
        ));
    }
    if evidence.reader.positive_decode_cases == 0 || evidence.reader.negative_position_cases == 0 {
        errors.push("reader positive and negative exact-position cases must be nonzero".to_owned());
    }
    require_flag(
        errors,
        "reader.byte-for-byte-reencode",
        evidence.reader.byte_for_byte_reencode,
        "independent decodes must re-encode byte for byte",
    );
    require_flag(
        errors,
        "reader.production-parser-reuse-absent",
        evidence.reader.production_parser_reuse_absent,
        "production parser reuse invalidates independent-reader evidence",
    );

    require_text(
        errors,
        "trust.primitive-provider",
        evidence.trust.primitive_provider,
    );
    require_text(
        errors,
        "trust.primitive-provider-version",
        evidence.trust.primitive_provider_version,
    );
    require_text(
        errors,
        "trust.primitive-sys-version",
        evidence.trust.primitive_sys_version,
    );
    if evidence.trust.primitive_provider != REQUIRED_CRYPTO_PROVIDER
        || evidence.trust.primitive_provider_version != REQUIRED_CRYPTO_PROVIDER_VERSION
        || evidence.trust.primitive_sys_version != REQUIRED_CRYPTO_SYS_VERSION
    {
        errors.push(format!(
            "trust primitive agreement {}/{}/{} differs from approved {REQUIRED_CRYPTO_PROVIDER}/{REQUIRED_CRYPTO_PROVIDER_VERSION}/{REQUIRED_CRYPTO_SYS_VERSION}",
            evidence.trust.primitive_provider,
            evidence.trust.primitive_provider_version,
            evidence.trust.primitive_sys_version
        ));
    }
    if evidence.trust.verified_positive_reports == 0
        || evidence.trust.invalid_signature_mutants == 0
    {
        errors
            .push("trust positive and invalid-signature mutant counts must be nonzero".to_owned());
    }
    require_flag(
        errors,
        "trust.missing-agreement-unverified",
        evidence.trust.missing_agreement_unverified,
        "missing agreement-verification input must remain unverified",
    );
    require_flag(
        errors,
        "trust.byte-equality-rejected",
        evidence.trust.byte_equality_rejected,
        "byte equality must not substitute for signature verification",
    );
    require_flag(
        errors,
        "trust.refusal-mutation-free",
        evidence.trust.refusal_mutation_free,
        "trust refusals must leave durable state unchanged",
    );

    if evidence.replay.positive_prefix_cases == 0
        || evidence.replay.negative_position_cases == 0
        || evidence.replay.identity_role_cases == 0
        || evidence.replay.merge_cases == 0
        || evidence.replay.redaction_cases == 0
    {
        errors.push(
            "replay positive, negative, identity-role, merge and redaction case counts must be nonzero"
                .to_owned(),
        );
    }

    if evidence.corpus.generator_script != REQUIRED_GENERATOR_SCRIPT {
        errors.push(format!(
            "generator-script={} differs from canonical {REQUIRED_GENERATOR_SCRIPT}",
            evidence.corpus.generator_script
        ));
    }
    if evidence.corpus.positive_cases == 0 || evidence.corpus.negative_cases == 0 {
        errors.push("corpus positive and negative case counts must be nonzero".to_owned());
    }
    if evidence.corpus.vector_families != REQUIRED_VECTOR_FAMILIES.len() {
        errors.push(format!(
            "vector-families={} differs from canonical count={}",
            evidence.corpus.vector_families,
            REQUIRED_VECTOR_FAMILIES.len()
        ));
    }
    if evidence.corpus.selected_header != "native-a" {
        errors.push(format!(
            "selected-header={} differs from canonical native-a",
            evidence.corpus.selected_header
        ));
    }
    require_flag(
        errors,
        "corpus.registry-manifest-validated",
        evidence.corpus.registry_manifest_validated,
        "registry and conformance manifest validation is required",
    );
    require_flag(
        errors,
        "corpus.generator-independence-verified",
        evidence.corpus.generator_independence_verified,
        "generator independence must be verified",
    );
    require_flag(
        errors,
        "corpus.mutation-manifest-complete",
        evidence.corpus.mutation_manifest_complete,
        "mutation manifest rows must be complete",
    );
    for (field, value, requirement) in [
        (
            "corpus.byte-lengths-complete",
            evidence.corpus.byte_lengths_complete,
            "corpus byte lengths must be complete",
        ),
        (
            "corpus.error-positions-complete",
            evidence.corpus.error_positions_complete,
            "corpus exact error positions must be complete",
        ),
        (
            "corpus.independent-polarity-check",
            evidence.corpus.independent_polarity_check,
            "independent positive/negative polarity must be checked",
        ),
        (
            "corpus.local-equivalence-classes-complete",
            evidence.corpus.local_equivalence_classes_complete,
            "local equivalence classes must be complete",
        ),
        (
            "corpus.release-closure-equivalence-complete",
            evidence.corpus.release_closure_equivalence_complete,
            "release-closure equivalence evidence must be complete",
        ),
    ] {
        require_flag(errors, field, value, requirement);
    }

    cross_bind_task_artifact(
        &input.capability_dag,
        incomplete,
        "6.4",
        evidence.reader.artifact_sha256,
    );
    cross_bind_task_artifact(
        &input.capability_dag,
        incomplete,
        "6.5",
        evidence.trust.artifact_sha256,
    );
    cross_bind_task_artifact(
        &input.capability_dag,
        incomplete,
        "6.6",
        evidence.replay.artifact_sha256,
    );
    (
        evidence.reader.covered_record_types,
        evidence.corpus.vector_families,
    )
}

fn validate_lane(errors: &mut Vec<String>, lane_name: &str, lane: &OperationsLaneCheckpointFacts) {
    require_flag(
        errors,
        &format!("{lane_name}.preflight-read-only"),
        lane.preflight_read_only,
        "preflight must not mutate durable state",
    );
    require_flag(
        errors,
        &format!("{lane_name}.dry-run-isolated"),
        lane.dry_run_isolated,
        "dry run must use isolated scratch storage",
    );
    if lane.dry_run_live_mutations != 0 {
        errors.push(format!(
            "{lane_name}.dry-run-live-mutations={} must be zero",
            lane.dry_run_live_mutations
        ));
    }
    if lane.dry_run_scratch_mutations == 0 {
        errors.push(format!(
            "{lane_name}.dry-run-scratch-mutations must be nonzero"
        ));
    }
    require_flag(
        errors,
        &format!("{lane_name}.execute-after-certain-floor"),
        lane.execute_after_certain_floor,
        "execution must wait for a certain floor",
    );
    require_flag(
        errors,
        &format!("{lane_name}.exact-floor-binding"),
        lane.exact_floor_binding,
        "floor must bind the exact pinned HWM",
    );
    require_flag(
        errors,
        &format!("{lane_name}.plan-digest-match"),
        lane.plan_digest_match,
        "dry-run plan must match preflight exactly",
    );
    require_flag(
        errors,
        &format!("{lane_name}.output-matches-dry-run"),
        lane.output_matches_dry_run,
        "live output must match independently reread dry-run output",
    );
}

fn validate_operations(
    input: &EvidenceOperationsCheckpointInput<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
) -> u64 {
    let evidence = &input.operations;
    let errors = &mut incomplete.invalid_operations;
    if evidence.schema_version != OPERATIONS_CHECKPOINT_EVIDENCE_SCHEMA_VERSION {
        errors.push("schema-version mismatch".to_owned());
    }
    require_sha256(errors, "artifact", evidence.artifact_sha256);
    validate_lane(errors, "restore", &evidence.restore);
    validate_lane(errors, "export", &evidence.export);
    if evidence.retry.max_attempts < 2
        || evidence.retry.observed_attempts != evidence.retry.max_attempts
        || evidence.retry.observed_delays_ms.len() as u64
            != evidence.retry.max_attempts.saturating_sub(1)
    {
        errors.push(
            "retry attempts/delays must exhaust the configured finite policy exactly".to_owned(),
        );
    }
    if evidence.retry.terminal_error_code != "ERR_OPERATIONS_QUORUM_UNREACHABLE" {
        errors.push(format!(
            "retry terminal-error={} differs from ERR_OPERATIONS_QUORUM_UNREACHABLE",
            evidence.retry.terminal_error_code
        ));
    }
    if evidence.retry.mutations_after_exhaustion != 0 {
        errors.push("retry exhaustion must leave zero live/scratch mutations".to_owned());
    }
    if !valid_error_code(evidence.uncertain_floor_error_code)
        || !evidence
            .uncertain_floor_error_code
            .starts_with("ERR_FLOOR_")
    {
        errors.push(format!(
            "uncertain-floor error={} is not an exact ERR_FLOOR_* refusal",
            evidence.uncertain_floor_error_code
        ));
    }
    require_flag(
        errors,
        "uncertain-floor.zero-writes",
        evidence.uncertain_floor_zero_writes,
        "uncertain floor must fail closed with zero writes",
    );
    if evidence.dry_run_mismatch_error_code != "ERR_OPERATIONS_DRY_RUN_MISMATCH" {
        errors.push(format!(
            "dry-run mismatch error={} differs from ERR_OPERATIONS_DRY_RUN_MISMATCH",
            evidence.dry_run_mismatch_error_code
        ));
    }
    require_flag(
        errors,
        "mismatch.blocked-execute",
        evidence.mismatch_blocked_execute,
        "dry-run mismatch must block live execution",
    );
    require_flag(
        errors,
        "mismatch.zero-live-writes",
        evidence.mismatch_zero_live_writes,
        "dry-run mismatch must perform zero live writes",
    );
    cross_bind_task_artifact(
        &input.capability_dag,
        incomplete,
        "6.12",
        evidence.artifact_sha256,
    );
    2
}

fn validate_matrix_lane(
    errors: &mut Vec<String>,
    lane_name: &str,
    lane: &MatrixLaneCheckpointEvidence<'_>,
) {
    require_sha256(
        errors,
        &format!("{lane_name}.artifact"),
        lane.artifact_sha256,
    );
    require_sha256(errors, &format!("{lane_name}.report"), lane.report_sha256);
    require_sha256(errors, &format!("{lane_name}.fixture"), lane.fixture_sha256);
    if lane.cases != REQUIRED_MATRIX_CASES
        || lane.legal_rows != REQUIRED_MATRIX_LEGAL_ROWS
        || lane.contradiction_rows != REQUIRED_MATRIX_CONTRADICTION_ROWS
        || lane.inconclusive_rows != REQUIRED_MATRIX_INCONCLUSIVE_ROWS
    {
        errors.push(format!(
            "{lane_name}: cases/legal/contradiction/inconclusive must be exactly {REQUIRED_MATRIX_CASES}/{REQUIRED_MATRIX_LEGAL_ROWS}/{REQUIRED_MATRIX_CONTRADICTION_ROWS}/{REQUIRED_MATRIX_INCONCLUSIVE_ROWS}"
        ));
    }
    require_flag(
        errors,
        &format!("{lane_name}.exact-linux-fixture"),
        lane.exact_linux_fixture,
        "rows must use the exact Linux fixture manifest",
    );
    require_flag(
        errors,
        &format!("{lane_name}.independent-checker"),
        lane.independent_checker,
        "canonical bytes must be independently checked",
    );
    require_flag(
        errors,
        &format!("{lane_name}.real-process"),
        lane.real_process,
        "real operating-system process evidence is required",
    );
    require_flag(
        errors,
        &format!("{lane_name}.real-filesystem"),
        lane.real_filesystem,
        "real filesystem evidence is required",
    );
    require_flag(
        errors,
        &format!("{lane_name}.bounded-witness-present"),
        lane.bounded_witness_present,
        "the bounded witness case must be represented",
    );
    require_flag(
        errors,
        &format!("{lane_name}.seed-versions-archived"),
        lane.seed_versions_archived,
        "run seed and implementation versions must be archived",
    );
}

fn validate_history_matrix(
    input: &EvidenceOperationsCheckpointInput<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
) -> u64 {
    let evidence = &input.history_matrix;
    let errors = &mut incomplete.invalid_history_matrix;
    if evidence.schema_version != HISTORY_MATRIX_CHECKPOINT_SCHEMA_VERSION {
        errors.push("schema-version mismatch".to_owned());
    }
    validate_matrix_lane(errors, "linux", &evidence.linux);
    validate_matrix_lane(errors, "windows", &evidence.windows);
    if evidence.linux.fixture_sha256 != evidence.windows.fixture_sha256 {
        errors.push("linux and Windows rows must share the exact fixture digest".to_owned());
    }
    if evidence.linux.artifact_sha256 == evidence.windows.artifact_sha256
        || evidence.linux.report_sha256 == evidence.windows.report_sha256
    {
        errors.push(
            "linux and Windows lanes must be distinct immutable executions, not copied artifacts"
                .to_owned(),
        );
    }
    require_flag(
        errors,
        "linux-fixture-parity-only",
        evidence.linux_fixture_parity_only,
        "Linux evidence must be labeled fixture parity rather than Windows substitution",
    );
    if evidence.dm_flakey_substituted {
        errors.push("dm-flakey/Linux fault evidence must not substitute for Windows".to_owned());
    }
    cross_bind_task_artifact(
        &input.capability_dag,
        incomplete,
        "6.14",
        evidence.windows.artifact_sha256,
    );
    evidence.windows.cases
}

fn validate_history_horizon(
    input: &EvidenceOperationsCheckpointInput<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
) -> u64 {
    let evidence = &input.history_horizon;
    let errors = &mut incomplete.invalid_history_horizon;
    if evidence.schema_version != HISTORY_HORIZON_CHECKPOINT_SCHEMA_VERSION {
        errors.push("schema-version mismatch".to_owned());
    }
    require_sha256(errors, "artifact", evidence.artifact_sha256);
    if evidence.execution_schema_version != HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION {
        errors.push(format!(
            "execution-schema={} differs from {HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION}",
            evidence.execution_schema_version
        ));
    }
    if evidence.cases != REQUIRED_HORIZON_CASES {
        errors.push(format!(
            "cases={} differs from required {REQUIRED_HORIZON_CASES}",
            evidence.cases
        ));
    }
    if evidence.journal_refusal_code != "ERR_HISTORY_HORIZON_REACHED" {
        errors.push(format!(
            "journal refusal={} differs from ERR_HISTORY_HORIZON_REACHED",
            evidence.journal_refusal_code
        ));
    }
    for (field, value, requirement) in [
        (
            "alarm-before-cap",
            evidence.alarm_before_cap,
            "alarm must precede inhibition and cap",
        ),
        (
            "reserve-settlement-exact",
            evidence.reserve_settlement_exact,
            "reserve settlement must be exact",
        ),
        (
            "cold-export-digest-match",
            evidence.cold_export_digest_match,
            "cold export must reread the exact digest",
        ),
        (
            "monitor-overflow-mutation-free",
            evidence.monitor_overflow_mutation_free,
            "monitor overflow must be mutation-free",
        ),
        (
            "intended-mutants-detected",
            evidence.intended_mutants_detected,
            "intended mutants must be detected exactly",
        ),
        (
            "refusal-state-unchanged",
            evidence.refusal_state_unchanged,
            "refusal state must be unchanged",
        ),
    ] {
        require_flag(errors, field, value, requirement);
    }
    cross_bind_task_artifact(
        &input.capability_dag,
        incomplete,
        "6.13",
        evidence.artifact_sha256,
    );
    evidence.cases
}

/// Canonical SHA-256 hex digest of the unresolved-items rows accepted by this checkpoint.
///
/// The encoding is deliberately small and deterministic: every field is length-prefixed,
/// coordinate kinds use their stable machine-readable identifiers, and booleans use one
/// canonical byte. A host that changes any owner, gate, evidence coordinate, founder
/// dependency or invalidation rule therefore invalidates the pinned register hash.
pub fn canonical_unresolved_items_sha256(items: &[UnresolvedItemCheckpointRow<'_>]) -> String {
    let mut out = Vec::new();
    push_len_prefixed_saturating(&mut out, b"m4-unresolved-items-register-rows/v1");
    push_len_prefixed_saturating(
        &mut out,
        &u32::try_from(items.len()).unwrap_or(u32::MAX).to_be_bytes(),
    );
    for item in items {
        for value in [
            item.id,
            item.owner,
            item.gate,
            item.evidence_sha256,
            item.founder_dependency,
            item.closing_evidence,
            item.invalidation_rule,
            item.coordinate_kind.id(),
        ] {
            push_len_prefixed_saturating(&mut out, value.as_bytes());
        }
        out.push(u8::from(item.replacement_reproducible));
        out.push(u8::from(item.explicit_status));
    }
    let digest = digest::digest(&digest::SHA256, &out);
    let mut hex = String::with_capacity(digest.as_ref().len().saturating_mul(2));
    for byte in digest.as_ref() {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn validate_unresolved_items(
    evidence: &UnresolvedItemsCheckpointRegister<'_>,
    incomplete: &mut EvidenceOperationsCheckpointIncomplete,
) -> usize {
    let errors = &mut incomplete.invalid_unresolved_items;
    if evidence.schema_version != UNRESOLVED_ITEMS_REGISTER_SCHEMA_VERSION {
        errors.push("schema-version mismatch".to_owned());
    }
    require_sha256(errors, "register", evidence.register_sha256);
    if valid_sha256(evidence.register_sha256)
        && evidence.register_sha256 != canonical_unresolved_items_sha256(evidence.items)
    {
        errors.push("register hash does not match canonical row closure".to_owned());
    }
    require_sha256(errors, "review-artifact", evidence.review_artifact_sha256);
    require_flag(
        errors,
        "independently-reviewed",
        evidence.independently_reviewed,
        "the pinned register must be independently reviewed",
    );
    if evidence.items.is_empty() {
        errors
            .push("register is empty although task 6.100 has unresolved evidence items".to_owned());
    }
    if evidence.items.len() > MAX_UNRESOLVED_ITEMS {
        errors.push(format!(
            "item-count={} exceeds bound {MAX_UNRESOLVED_ITEMS}",
            evidence.items.len()
        ));
    }
    for required in REQUIRED_UNRESOLVED_ITEM_IDS {
        if !evidence.items.iter().any(|item| item.id == required) {
            errors.push(format!(
                "required unresolved item {required} is missing from the register"
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for (position, item) in evidence.items.iter().enumerate() {
        if !seen.insert(item.id) {
            errors.push(format!("items[{position}].id={} is duplicated", item.id));
        }
        require_text(errors, &format!("items[{position}].id"), item.id);
        require_text(errors, &format!("items[{position}].owner"), item.owner);
        require_text(errors, &format!("items[{position}].gate"), item.gate);
        require_sha256(
            errors,
            &format!("items[{position}].evidence"),
            item.evidence_sha256,
        );
        require_text(
            errors,
            &format!("items[{position}].founder-dependency"),
            item.founder_dependency,
        );
        require_text(
            errors,
            &format!("items[{position}].closing-evidence"),
            item.closing_evidence,
        );
        require_text(
            errors,
            &format!("items[{position}].invalidation-rule"),
            item.invalidation_rule,
        );
        if item.coordinate_kind == EvidenceCoordinateKind::LiveMutableReference {
            errors.push(format!(
                "items[{position}].coordinate-kind={} is mutable and cannot carry immutable evidence",
                item.coordinate_kind.id()
            ));
        }
        if matches!(
            item.coordinate_kind,
            EvidenceCoordinateKind::GeneratedReplacement
                | EvidenceCoordinateKind::UnavailableOriginal
        ) && !item.replacement_reproducible
        {
            errors.push(format!(
                "items[{position}].coordinate-kind={} lacks reproducible replacement provenance",
                item.coordinate_kind.id()
            ));
        }
        require_flag(
            errors,
            &format!("items[{position}].explicit-status"),
            item.explicit_status,
            "each row must carry explicit status",
        );
    }
    evidence.items.len()
}

/// Evaluate the complete evidence and operations checkpoint.
///
/// A successful result means only that the closed evidence composition is
/// complete and internally bound to the same immutable artifacts. It does not
/// execute host effects and does not authorize production.
pub fn evaluate_evidence_operations_checkpoint(
    input: &EvidenceOperationsCheckpointInput<'_>,
) -> Result<EvidenceOperationsCheckpointReport, EvidenceOperationsCheckpointError> {
    let mut incomplete = EvidenceOperationsCheckpointIncomplete {
        wrong_schema_version: input.schema_version != EVIDENCE_OPERATIONS_CHECKPOINT_SCHEMA_VERSION,
        ..EvidenceOperationsCheckpointIncomplete::default()
    };
    let (verified_tasks, dag_evidence_artifacts, consumed_edges) =
        validate_capability_dag(input, &mut incomplete);
    let (independent_record_types, vector_families) =
        validate_independent_reader(input, &mut incomplete);
    let operations_lanes = validate_operations(input, &mut incomplete);
    let matrix_cases_per_lane = validate_history_matrix(input, &mut incomplete);
    let history_horizon_cases = validate_history_horizon(input, &mut incomplete);
    let unresolved_items = validate_unresolved_items(&input.unresolved_items, &mut incomplete);
    incomplete.normalize();
    if incomplete.any() {
        return Err(EvidenceOperationsCheckpointError::Incomplete(Box::new(
            incomplete,
        )));
    }
    Ok(EvidenceOperationsCheckpointReport {
        verified_tasks,
        dag_evidence_artifacts,
        consumed_edges,
        independent_record_types,
        vector_families,
        operations_lanes,
        matrix_cases_per_lane,
        history_horizon_cases,
        unresolved_items,
    })
}
