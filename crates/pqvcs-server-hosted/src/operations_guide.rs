//! Operations-guide qualification evidence (M4 task 6.8).
//!
//! The operations guide is qualified by independently executed walkthroughs,
//! not by copying success out of the operations automation implementation.
//! This module pins the canonical walkthrough set and compares runner-supplied
//! observations without performing host I/O. It does not automate restore,
//! witness recovery, retry, export or archival: those operations remain owned
//! by `operations_automation`, `witness_intake_reconciliation`,
//! `closure_backup`, `artifact_warm` and `offline_bundle`.
//!
//! The comparator is deliberately closed and non-vacuous. Each canonical case
//! must appear exactly once, positive execution facts must be internally
//! consistent, intended mutants must carry exact refusal evidence, and the
//! controlled floor observed before and after mutation-capable walkthroughs
//! must be byte-for-byte preserved. Missing facts are incompleteness, never
//! implicit success.

use std::collections::BTreeMap;
use std::fmt;

use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_ops::operations_automation::CertainFloor;
use pqvcs_server_proofs::witness_intake_reconciliation::ProtectedWriteRefusal;

/// Schema/version identifier for the operations guide being qualified.
pub const OPERATIONS_GUIDE_SCHEMA_VERSION: &str = "m4-operations-guide/v1";
/// Schema/version identifier required on runner execution evidence.
pub const OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION: &str = "m4-operations-guide-execution/v1";

/// Canonical restore object count in the controlled closure-backup fixture.
pub const REQUIRED_RESTORE_OBJECTS: u64 = 2;
/// Canonical restore receipt count in the controlled closure-backup fixture.
pub const REQUIRED_RESTORE_RECEIPTS: u64 = 1;
/// Canonical bounded floor-probe attempt limit.
pub const REQUIRED_RETRY_MAX_ATTEMPTS: u32 = 3;
/// Canonical first retry delay in milliseconds.
pub const REQUIRED_RETRY_BASE_MS: u64 = 50;
/// Canonical retry delay cap in milliseconds.
pub const REQUIRED_RETRY_CAP_MS: u64 = 100;
/// Canonical distinct witness operators in the outage fixture.
pub const REQUIRED_WITNESS_OPERATORS: u64 = 3;
/// Canonical minimum quorum intersection required by the outage fixture.
pub const REQUIRED_WITNESS_INTERSECTION: u64 = 2;
/// Canonical kind-2 archive section count.
pub const REQUIRED_ARCHIVE_SECTIONS: u64 = 12;
/// Canonical section-6 artifact preimage item count.
pub const REQUIRED_ARCHIVE_PREIMAGE_ITEMS: u64 = 1;

/// One canonical operations-guide qualification case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OperationsGuideCase {
    /// Read-only restore preflight, isolated dry run and exact live restore.
    ReadOnlyRestore,
    /// Witness outage keeps historical evidence while protected writes close.
    WitnessOutage,
    /// Bounded retry succeeds transiently and terminates finitely on outage.
    BoundedRetry,
    /// Archive bytes are independently reread and warm evidence is verified.
    ArchiveWalkthrough,
}

impl OperationsGuideCase {
    /// Stable machine-readable case identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::ReadOnlyRestore => "read-only-restore",
            Self::WitnessOutage => "witness-outage",
            Self::BoundedRetry => "bounded-retry",
            Self::ArchiveWalkthrough => "archive-walkthrough",
        }
    }

    /// Every canonical case in deterministic order.
    pub const fn all() -> [Self; 4] {
        [
            Self::ReadOnlyRestore,
            Self::WitnessOutage,
            Self::BoundedRetry,
            Self::ArchiveWalkthrough,
        ]
    }
}

/// Controlled floor observations before and after a walkthrough.
///
/// Qualification runs are quiesced: no unrelated writer may advance the floor
/// while the walkthrough executes. Exact equality is therefore required. A
/// rollback, replacement or loss of quorum shape is a refusal, while an
/// unchanged value demonstrates that the operation preserved the floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorPreservation {
    /// Certain floor observed immediately before the walkthrough.
    pub before: CertainFloor,
    /// Certain floor independently observed after the walkthrough.
    pub after: CertainFloor,
}

/// Archive walkthrough facts. Boxed because this evidence row is much larger
/// than the other qualification rows and is not on a hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveWalkthroughFacts {
    /// Encoded archive byte length.
    pub byte_len: u64,
    /// Number of framed sections in the archive.
    pub section_count: u64,
    /// Number of section-6 artifact preimage items.
    pub preimage_items: u64,
    /// Transport digest calculated while encoding.
    pub bundle_digest: [u8; 48],
    /// Transport digest calculated by independent reread.
    pub reread_bundle_digest: [u8; 48],
    /// Manifest hash calculated while encoding.
    pub manifest_hash: [u8; 48],
    /// Manifest hash calculated by independent reread.
    pub reread_manifest_hash: [u8; 48],
    /// Whether complete warm artifact evidence exposed a successor checkpoint.
    pub warm_successor_exposed: bool,
    /// Number of dependencies missing from the warm artifact assessment.
    pub warm_missing_dependencies: usize,
    /// Whether the verifier-bound artifact digest exact-matches the fixture.
    pub artifact_digest_match: bool,
    /// Exact refusal code for a swapped artifact digest mutant.
    pub swapped_digest_refusal_code: String,
    /// Exact refusal field for a swapped artifact digest mutant.
    pub swapped_digest_refusal_field: String,
    /// Exact refusal code for a malformed archive-tag mutant.
    pub malformed_archive_refusal_code: String,
    /// Exact refusal field for a malformed archive-tag mutant.
    pub malformed_archive_refusal_field: String,
    /// Exact byte position for a malformed archive-tag mutant.
    pub malformed_archive_position: usize,
    /// Controlled floor preservation evidence.
    pub floor: FloorPreservation,
}

/// Runner-supplied observations for one operations-guide case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationsGuideObservation {
    /// Read-only restore facts.
    ReadOnlyRestore {
        /// Floor-probe attempts used by the successful restore.
        attempts: u32,
        /// Retry waits used by the successful restore.
        delays_ms: Vec<u64>,
        /// Live-storage create/publish/sync delta caused by preflight.
        preflight_live_mutations: u64,
        /// Live-storage create/publish/sync delta caused by the scratch dry run.
        dry_run_live_mutations: u64,
        /// Scratch-storage create/publish/sync delta caused by the dry run.
        dry_run_scratch_mutations: u64,
        /// Live-storage create/publish/sync delta caused by authorized execution.
        execute_live_mutations: u64,
        /// Objects in the exact restore plan.
        object_count: u64,
        /// Receipts in the exact restore plan.
        receipt_count: u64,
        /// Whether the dry run and preflight bind the same exact plan digest.
        plan_digest_match: bool,
        /// Whether the live restore materialized its restore head.
        live_restore_materialized: bool,
        /// Whether the isolated scratch dry run materialized its restore head.
        scratch_restore_materialized: bool,
        /// Controlled floor preservation evidence.
        floor: FloorPreservation,
    },
    /// Witness-outage facts.
    WitnessOutage {
        /// Distinct operators that established the retained witness quorum.
        established_operator_count: u64,
        /// Intersection required by the roster shape.
        required_intersection: u64,
        /// Measured witness/intake intersection while writing was allowed.
        observed_intersection: u64,
        /// Whether a fully reconciled protected write was allowed before outage.
        write_allowed_before_outage: bool,
        /// Whether a protected write was allowed during the outage window.
        write_allowed_during_outage: bool,
        /// Whether the exact historical head remained verified during outage.
        historical_verified_during_outage: bool,
        /// Exact refusal reasons reported during outage.
        outage_refusals: Vec<ProtectedWriteRefusal>,
        /// SHA-384 digest of durable reconciliation state before evaluation.
        state_digest_before: [u8; 48],
        /// SHA-384 digest of durable reconciliation state after evaluation.
        state_digest_after: [u8; 48],
        /// Storage create/publish/sync delta caused by outage evaluation.
        evaluation_mutations: u64,
    },
    /// Bounded retry facts. The success and exhaustion runs are independent.
    BoundedRetry {
        /// Configured maximum attempts including the initial attempt.
        max_attempts: u32,
        /// Configured first retry delay in milliseconds.
        base_ms: u64,
        /// Configured retry delay cap in milliseconds.
        cap_ms: u64,
        /// Attempts used by the transient-outage success run.
        success_attempts: u32,
        /// Exact waits used by the transient-outage success run.
        success_delays_ms: Vec<u64>,
        /// Whether the transient-outage success output exact-matched expectation.
        success_output_exact: bool,
        /// Attempts used by the terminal-outage run.
        exhausted_attempts: u32,
        /// Exact waits used by the terminal-outage run.
        exhausted_delays_ms: Vec<u64>,
        /// Terminal machine-readable error after retry exhaustion.
        terminal_error_code: String,
        /// Live-storage mutations in the terminal-outage run.
        exhausted_live_mutations: u64,
        /// Scratch-storage mutations in the terminal-outage run.
        exhausted_scratch_mutations: u64,
        /// Controlled floor preservation evidence for the successful run.
        floor: FloorPreservation,
    },
    /// Archive walkthrough facts.
    ArchiveWalkthrough(Box<ArchiveWalkthroughFacts>),
}

impl OperationsGuideObservation {
    /// Case represented by this observation shape.
    pub const fn case(&self) -> OperationsGuideCase {
        match self {
            Self::ReadOnlyRestore { .. } => OperationsGuideCase::ReadOnlyRestore,
            Self::WitnessOutage { .. } => OperationsGuideCase::WitnessOutage,
            Self::BoundedRetry { .. } => OperationsGuideCase::BoundedRetry,
            Self::ArchiveWalkthrough(_) => OperationsGuideCase::ArchiveWalkthrough,
        }
    }
}

/// One case/observation row supplied by the runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationsGuideCaseFact {
    /// Canonical case identity.
    pub case: OperationsGuideCase,
    /// Observed execution facts.
    pub observation: OperationsGuideObservation,
}

/// Runner execution evidence for the complete operations-guide case set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationsGuideExecution<'a> {
    /// Exact operations-guide schema qualified by the runner.
    pub guide_schema_version: &'a str,
    /// Execution schema version.
    pub schema_version: &'a str,
    /// Case observations.
    pub facts: &'a [OperationsGuideCaseFact],
}

/// Classified qualification incompleteness.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperationsGuideIncomplete {
    /// Guide schema is not supported.
    pub wrong_guide_schema_version: bool,
    /// Execution schema is not supported.
    pub wrong_schema_version: bool,
    /// Canonical cases absent from the evidence.
    pub missing_cases: Vec<&'static str>,
    /// Cases supplied more than once.
    pub duplicate_cases: Vec<&'static str>,
    /// Cases whose observation variant does not match the declared case.
    pub mismatched_observations: Vec<&'static str>,
    /// Case-specific fact violations, rendered as `case:field`.
    pub invalid_facts: Vec<String>,
}

impl OperationsGuideIncomplete {
    fn any(&self) -> bool {
        self.wrong_guide_schema_version
            || self.wrong_schema_version
            || !self.missing_cases.is_empty()
            || !self.duplicate_cases.is_empty()
            || !self.mismatched_observations.is_empty()
            || !self.invalid_facts.is_empty()
    }
}

/// Operations-guide qualification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationsGuideError {
    /// Evidence is incomplete, inconsistent, or non-canonical.
    Incomplete(Box<OperationsGuideIncomplete>),
}

impl OperationsGuideError {
    /// Stable machine-readable error code.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Incomplete(_) => "ERR_OPERATIONS_GUIDE_QUALIFICATION_INCOMPLETE",
        }
    }

    /// Canonical broad error class.
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::Incomplete(_) => ErrorClass::InvalidInput,
        }
    }
}

impl fmt::Display for OperationsGuideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete(incomplete) => write!(
                f,
                "{} missing={} duplicates={} mismatched={} invalid={} wrong_guide_schema={} wrong_schema={}",
                self.code(),
                incomplete.missing_cases.len(),
                incomplete.duplicate_cases.len(),
                incomplete.mismatched_observations.len(),
                incomplete.invalid_facts.len(),
                incomplete.wrong_guide_schema_version,
                incomplete.wrong_schema_version,
            ),
        }
    }
}

impl std::error::Error for OperationsGuideError {}

/// Accepted operations-guide qualification summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationsGuideReport {
    /// Number of canonical cases accepted.
    pub cases: usize,
    /// Restore objects qualified.
    pub restore_objects: u64,
    /// Restore receipts qualified.
    pub restore_receipts: u64,
    /// Bounded retry attempt ceiling qualified.
    pub retry_max_attempts: u32,
    /// Distinct witness operators qualified.
    pub witness_operators: u64,
    /// Archive byte length qualified.
    pub archive_bytes: u64,
}

fn invalid(invalid_facts: &mut Vec<String>, case: OperationsGuideCase, field: &'static str) {
    invalid_facts.push(format!("{}:{field}", case.id()));
}

fn nonzero_digest(digest: &[u8; 48]) -> bool {
    digest.iter().any(|byte| *byte != 0)
}

fn validate_floor(
    invalid_facts: &mut Vec<String>,
    case: OperationsGuideCase,
    floor: &FloorPreservation,
) {
    if floor.before.validate().is_err() {
        invalid(invalid_facts, case, "floor.before");
    }
    if floor.after.validate().is_err() {
        invalid(invalid_facts, case, "floor.after");
    }
    if floor.before != floor.after {
        invalid(invalid_facts, case, "floorPreserved");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_restore(
    invalid_facts: &mut Vec<String>,
    attempts: u32,
    delays_ms: &[u64],
    preflight_live_mutations: u64,
    dry_run_live_mutations: u64,
    dry_run_scratch_mutations: u64,
    execute_live_mutations: u64,
    object_count: u64,
    receipt_count: u64,
    plan_digest_match: bool,
    live_restore_materialized: bool,
    scratch_restore_materialized: bool,
    floor: &FloorPreservation,
) {
    let case = OperationsGuideCase::ReadOnlyRestore;
    if attempts != 1 {
        invalid(invalid_facts, case, "attempts");
    }
    if !delays_ms.is_empty() {
        invalid(invalid_facts, case, "delaysMs");
    }
    if preflight_live_mutations != 0 {
        invalid(invalid_facts, case, "preflightLiveMutations");
    }
    if dry_run_live_mutations != 0 {
        invalid(invalid_facts, case, "dryRunLiveMutations");
    }
    if dry_run_scratch_mutations == 0 {
        invalid(invalid_facts, case, "dryRunScratchMutations");
    }
    if execute_live_mutations == 0 {
        invalid(invalid_facts, case, "executeLiveMutations");
    }
    if object_count != REQUIRED_RESTORE_OBJECTS {
        invalid(invalid_facts, case, "objectCount");
    }
    if receipt_count != REQUIRED_RESTORE_RECEIPTS {
        invalid(invalid_facts, case, "receiptCount");
    }
    if !plan_digest_match {
        invalid(invalid_facts, case, "planDigestMatch");
    }
    if !live_restore_materialized {
        invalid(invalid_facts, case, "liveRestoreMaterialized");
    }
    if !scratch_restore_materialized {
        invalid(invalid_facts, case, "scratchRestoreMaterialized");
    }
    validate_floor(invalid_facts, case, floor);
}

#[allow(clippy::too_many_arguments)]
fn validate_witness_outage(
    invalid_facts: &mut Vec<String>,
    established_operator_count: u64,
    required_intersection: u64,
    observed_intersection: u64,
    write_allowed_before_outage: bool,
    write_allowed_during_outage: bool,
    historical_verified_during_outage: bool,
    outage_refusals: &[ProtectedWriteRefusal],
    state_digest_before: &[u8; 48],
    state_digest_after: &[u8; 48],
    evaluation_mutations: u64,
) {
    let case = OperationsGuideCase::WitnessOutage;
    if established_operator_count != REQUIRED_WITNESS_OPERATORS {
        invalid(invalid_facts, case, "establishedOperatorCount");
    }
    if required_intersection != REQUIRED_WITNESS_INTERSECTION {
        invalid(invalid_facts, case, "requiredIntersection");
    }
    if observed_intersection != REQUIRED_WITNESS_OPERATORS {
        invalid(invalid_facts, case, "observedIntersection");
    }
    if !write_allowed_before_outage {
        invalid(invalid_facts, case, "writeAllowedBeforeOutage");
    }
    if write_allowed_during_outage {
        invalid(invalid_facts, case, "writeAllowedDuringOutage");
    }
    if !historical_verified_during_outage {
        invalid(invalid_facts, case, "historicalVerifiedDuringOutage");
    }
    if !outage_refusals.contains(&ProtectedWriteRefusal::PairClockStale) {
        invalid(invalid_facts, case, "pairClockStaleRefusal");
    }
    if !outage_refusals.contains(&ProtectedWriteRefusal::CheckClockStale) {
        invalid(invalid_facts, case, "checkClockStaleRefusal");
    }
    if !nonzero_digest(state_digest_before) || state_digest_before != state_digest_after {
        invalid(invalid_facts, case, "stateDigestPreserved");
    }
    if evaluation_mutations != 0 {
        invalid(invalid_facts, case, "evaluationMutations");
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_bounded_retry(
    invalid_facts: &mut Vec<String>,
    max_attempts: u32,
    base_ms: u64,
    cap_ms: u64,
    success_attempts: u32,
    success_delays_ms: &[u64],
    success_output_exact: bool,
    exhausted_attempts: u32,
    exhausted_delays_ms: &[u64],
    terminal_error_code: &str,
    exhausted_live_mutations: u64,
    exhausted_scratch_mutations: u64,
    floor: &FloorPreservation,
) {
    let case = OperationsGuideCase::BoundedRetry;
    if max_attempts != REQUIRED_RETRY_MAX_ATTEMPTS {
        invalid(invalid_facts, case, "maxAttempts");
    }
    if base_ms != REQUIRED_RETRY_BASE_MS {
        invalid(invalid_facts, case, "baseMs");
    }
    if cap_ms != REQUIRED_RETRY_CAP_MS {
        invalid(invalid_facts, case, "capMs");
    }
    if success_attempts != REQUIRED_RETRY_MAX_ATTEMPTS {
        invalid(invalid_facts, case, "successAttempts");
    }
    if success_delays_ms != [REQUIRED_RETRY_BASE_MS, REQUIRED_RETRY_CAP_MS] {
        invalid(invalid_facts, case, "successDelaysMs");
    }
    if !success_output_exact {
        invalid(invalid_facts, case, "successOutputExact");
    }
    if exhausted_attempts != REQUIRED_RETRY_MAX_ATTEMPTS {
        invalid(invalid_facts, case, "exhaustedAttempts");
    }
    if exhausted_delays_ms != [REQUIRED_RETRY_BASE_MS, REQUIRED_RETRY_CAP_MS] {
        invalid(invalid_facts, case, "exhaustedDelaysMs");
    }
    if terminal_error_code != "ERR_OPERATIONS_QUORUM_UNREACHABLE" {
        invalid(invalid_facts, case, "terminalErrorCode");
    }
    if exhausted_live_mutations != 0 {
        invalid(invalid_facts, case, "exhaustedLiveMutations");
    }
    if exhausted_scratch_mutations != 0 {
        invalid(invalid_facts, case, "exhaustedScratchMutations");
    }
    validate_floor(invalid_facts, case, floor);
}

#[allow(clippy::too_many_arguments)]
fn validate_archive(
    invalid_facts: &mut Vec<String>,
    byte_len: u64,
    section_count: u64,
    preimage_items: u64,
    bundle_digest: &[u8; 48],
    reread_bundle_digest: &[u8; 48],
    manifest_hash: &[u8; 48],
    reread_manifest_hash: &[u8; 48],
    warm_successor_exposed: bool,
    warm_missing_dependencies: usize,
    artifact_digest_match: bool,
    swapped_digest_refusal_code: &str,
    swapped_digest_refusal_field: &str,
    malformed_archive_refusal_code: &str,
    malformed_archive_refusal_field: &str,
    malformed_archive_position: usize,
    floor: &FloorPreservation,
) {
    let case = OperationsGuideCase::ArchiveWalkthrough;
    if byte_len == 0 {
        invalid(invalid_facts, case, "byteLen");
    }
    if section_count != REQUIRED_ARCHIVE_SECTIONS {
        invalid(invalid_facts, case, "sectionCount");
    }
    if preimage_items != REQUIRED_ARCHIVE_PREIMAGE_ITEMS {
        invalid(invalid_facts, case, "preimageItems");
    }
    if !nonzero_digest(bundle_digest) || bundle_digest != reread_bundle_digest {
        invalid(invalid_facts, case, "bundleDigest");
    }
    if !nonzero_digest(manifest_hash) || manifest_hash != reread_manifest_hash {
        invalid(invalid_facts, case, "manifestHash");
    }
    if !warm_successor_exposed {
        invalid(invalid_facts, case, "warmSuccessorExposed");
    }
    if warm_missing_dependencies != 0 {
        invalid(invalid_facts, case, "warmMissingDependencies");
    }
    if !artifact_digest_match {
        invalid(invalid_facts, case, "artifactDigestMatch");
    }
    if swapped_digest_refusal_code != "ERR_WARM_ARTIFACT_INVALID_EVIDENCE" {
        invalid(invalid_facts, case, "swappedDigestRefusalCode");
    }
    if swapped_digest_refusal_field != "artifactObject" {
        invalid(invalid_facts, case, "swappedDigestRefusalField");
    }
    if malformed_archive_refusal_code != "ERR_WIRE_UNKNOWN_RECORD" {
        invalid(invalid_facts, case, "malformedArchiveRefusalCode");
    }
    if malformed_archive_refusal_field != "tag" {
        invalid(invalid_facts, case, "malformedArchiveRefusalField");
    }
    if malformed_archive_position != 0 {
        invalid(invalid_facts, case, "malformedArchivePosition");
    }
    validate_floor(invalid_facts, case, floor);
}

fn validate_fact(fact: &OperationsGuideCaseFact, incomplete: &mut OperationsGuideIncomplete) {
    let invalid_facts = &mut incomplete.invalid_facts;
    match (&fact.case, &fact.observation) {
        (
            OperationsGuideCase::ReadOnlyRestore,
            OperationsGuideObservation::ReadOnlyRestore {
                attempts,
                delays_ms,
                preflight_live_mutations,
                dry_run_live_mutations,
                dry_run_scratch_mutations,
                execute_live_mutations,
                object_count,
                receipt_count,
                plan_digest_match,
                live_restore_materialized,
                scratch_restore_materialized,
                floor,
            },
        ) => validate_restore(
            invalid_facts,
            *attempts,
            delays_ms,
            *preflight_live_mutations,
            *dry_run_live_mutations,
            *dry_run_scratch_mutations,
            *execute_live_mutations,
            *object_count,
            *receipt_count,
            *plan_digest_match,
            *live_restore_materialized,
            *scratch_restore_materialized,
            floor,
        ),
        (
            OperationsGuideCase::WitnessOutage,
            OperationsGuideObservation::WitnessOutage {
                established_operator_count,
                required_intersection,
                observed_intersection,
                write_allowed_before_outage,
                write_allowed_during_outage,
                historical_verified_during_outage,
                outage_refusals,
                state_digest_before,
                state_digest_after,
                evaluation_mutations,
            },
        ) => validate_witness_outage(
            invalid_facts,
            *established_operator_count,
            *required_intersection,
            *observed_intersection,
            *write_allowed_before_outage,
            *write_allowed_during_outage,
            *historical_verified_during_outage,
            outage_refusals,
            state_digest_before,
            state_digest_after,
            *evaluation_mutations,
        ),
        (
            OperationsGuideCase::BoundedRetry,
            OperationsGuideObservation::BoundedRetry {
                max_attempts,
                base_ms,
                cap_ms,
                success_attempts,
                success_delays_ms,
                success_output_exact,
                exhausted_attempts,
                exhausted_delays_ms,
                terminal_error_code,
                exhausted_live_mutations,
                exhausted_scratch_mutations,
                floor,
            },
        ) => validate_bounded_retry(
            invalid_facts,
            *max_attempts,
            *base_ms,
            *cap_ms,
            *success_attempts,
            success_delays_ms,
            *success_output_exact,
            *exhausted_attempts,
            exhausted_delays_ms,
            terminal_error_code,
            *exhausted_live_mutations,
            *exhausted_scratch_mutations,
            floor,
        ),
        (
            OperationsGuideCase::ArchiveWalkthrough,
            OperationsGuideObservation::ArchiveWalkthrough(facts),
        ) => validate_archive(
            invalid_facts,
            facts.byte_len,
            facts.section_count,
            facts.preimage_items,
            &facts.bundle_digest,
            &facts.reread_bundle_digest,
            &facts.manifest_hash,
            &facts.reread_manifest_hash,
            facts.warm_successor_exposed,
            facts.warm_missing_dependencies,
            facts.artifact_digest_match,
            &facts.swapped_digest_refusal_code,
            &facts.swapped_digest_refusal_field,
            &facts.malformed_archive_refusal_code,
            &facts.malformed_archive_refusal_field,
            facts.malformed_archive_position,
            &facts.floor,
        ),
        (_, observation) => {
            incomplete
                .mismatched_observations
                .push(observation.case().id());
        }
    }
}

/// Compare one complete runner execution against the canonical case set.
pub fn qualify_operations_guide(
    evidence: &OperationsGuideExecution<'_>,
) -> Result<OperationsGuideReport, OperationsGuideError> {
    let mut incomplete = OperationsGuideIncomplete {
        wrong_guide_schema_version: evidence.guide_schema_version
            != OPERATIONS_GUIDE_SCHEMA_VERSION,
        wrong_schema_version: evidence.schema_version != OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION,
        ..OperationsGuideIncomplete::default()
    };
    let mut seen = BTreeMap::new();
    for fact in evidence.facts {
        if seen.insert(fact.case, ()).is_some() {
            incomplete.duplicate_cases.push(fact.case.id());
        }
        validate_fact(fact, &mut incomplete);
    }
    for case in OperationsGuideCase::all() {
        if !seen.contains_key(&case) {
            incomplete.missing_cases.push(case.id());
        }
    }
    if incomplete.any() {
        return Err(OperationsGuideError::Incomplete(Box::new(incomplete)));
    }

    let mut report = OperationsGuideReport {
        cases: seen.len(),
        restore_objects: 0,
        restore_receipts: 0,
        retry_max_attempts: 0,
        witness_operators: 0,
        archive_bytes: 0,
    };
    for fact in evidence.facts {
        match &fact.observation {
            OperationsGuideObservation::ReadOnlyRestore {
                object_count,
                receipt_count,
                ..
            } => {
                report.restore_objects = *object_count;
                report.restore_receipts = *receipt_count;
            }
            OperationsGuideObservation::WitnessOutage {
                established_operator_count,
                ..
            } => {
                report.witness_operators = *established_operator_count;
            }
            OperationsGuideObservation::BoundedRetry { max_attempts, .. } => {
                report.retry_max_attempts = *max_attempts;
            }
            OperationsGuideObservation::ArchiveWalkthrough(facts) => {
                report.archive_bytes = facts.byte_len;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_ops::group_boundary::Tuple;

    fn tuple(fill: u8) -> Tuple {
        Tuple {
            count: 7,
            end: 700,
            root: vec![fill; 48],
        }
    }

    fn floor(fill: u8) -> CertainFloor {
        CertainFloor {
            floor_fence: 9,
            pinned_hwm: tuple(fill),
            quorum_operators: 3,
            intersection_operators: 2,
        }
    }

    fn preservation() -> FloorPreservation {
        FloorPreservation {
            before: floor(0x51),
            after: floor(0x51),
        }
    }

    fn fact(
        case: OperationsGuideCase,
        observation: OperationsGuideObservation,
    ) -> OperationsGuideCaseFact {
        OperationsGuideCaseFact { case, observation }
    }

    fn valid_facts() -> Vec<OperationsGuideCaseFact> {
        vec![
            fact(
                OperationsGuideCase::ReadOnlyRestore,
                OperationsGuideObservation::ReadOnlyRestore {
                    attempts: 1,
                    delays_ms: Vec::new(),
                    preflight_live_mutations: 0,
                    dry_run_live_mutations: 0,
                    dry_run_scratch_mutations: 3,
                    execute_live_mutations: 3,
                    object_count: REQUIRED_RESTORE_OBJECTS,
                    receipt_count: REQUIRED_RESTORE_RECEIPTS,
                    plan_digest_match: true,
                    live_restore_materialized: true,
                    scratch_restore_materialized: true,
                    floor: preservation(),
                },
            ),
            fact(
                OperationsGuideCase::WitnessOutage,
                OperationsGuideObservation::WitnessOutage {
                    established_operator_count: REQUIRED_WITNESS_OPERATORS,
                    required_intersection: REQUIRED_WITNESS_INTERSECTION,
                    observed_intersection: REQUIRED_WITNESS_OPERATORS,
                    write_allowed_before_outage: true,
                    write_allowed_during_outage: false,
                    historical_verified_during_outage: true,
                    outage_refusals: vec![
                        ProtectedWriteRefusal::PairClockStale,
                        ProtectedWriteRefusal::CheckClockStale,
                    ],
                    state_digest_before: [9; 48],
                    state_digest_after: [9; 48],
                    evaluation_mutations: 0,
                },
            ),
            fact(
                OperationsGuideCase::BoundedRetry,
                OperationsGuideObservation::BoundedRetry {
                    max_attempts: REQUIRED_RETRY_MAX_ATTEMPTS,
                    base_ms: REQUIRED_RETRY_BASE_MS,
                    cap_ms: REQUIRED_RETRY_CAP_MS,
                    success_attempts: REQUIRED_RETRY_MAX_ATTEMPTS,
                    success_delays_ms: vec![REQUIRED_RETRY_BASE_MS, REQUIRED_RETRY_CAP_MS],
                    success_output_exact: true,
                    exhausted_attempts: REQUIRED_RETRY_MAX_ATTEMPTS,
                    exhausted_delays_ms: vec![REQUIRED_RETRY_BASE_MS, REQUIRED_RETRY_CAP_MS],
                    terminal_error_code: "ERR_OPERATIONS_QUORUM_UNREACHABLE".to_owned(),
                    exhausted_live_mutations: 0,
                    exhausted_scratch_mutations: 0,
                    floor: preservation(),
                },
            ),
            fact(
                OperationsGuideCase::ArchiveWalkthrough,
                OperationsGuideObservation::ArchiveWalkthrough(Box::new(ArchiveWalkthroughFacts {
                    byte_len: 1_024,
                    section_count: REQUIRED_ARCHIVE_SECTIONS,
                    preimage_items: REQUIRED_ARCHIVE_PREIMAGE_ITEMS,
                    bundle_digest: [7; 48],
                    reread_bundle_digest: [7; 48],
                    manifest_hash: [8; 48],
                    reread_manifest_hash: [8; 48],
                    warm_successor_exposed: true,
                    warm_missing_dependencies: 0,
                    artifact_digest_match: true,
                    swapped_digest_refusal_code: "ERR_WARM_ARTIFACT_INVALID_EVIDENCE".to_owned(),
                    swapped_digest_refusal_field: "artifactObject".to_owned(),
                    malformed_archive_refusal_code: "ERR_WIRE_UNKNOWN_RECORD".to_owned(),
                    malformed_archive_refusal_field: "tag".to_owned(),
                    malformed_archive_position: 0,
                    floor: preservation(),
                })),
            ),
        ]
    }

    fn evidence(facts: &[OperationsGuideCaseFact]) -> OperationsGuideExecution<'_> {
        OperationsGuideExecution {
            guide_schema_version: OPERATIONS_GUIDE_SCHEMA_VERSION,
            schema_version: OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION,
            facts,
        }
    }

    fn qualify(
        facts: &[OperationsGuideCaseFact],
    ) -> Result<OperationsGuideReport, OperationsGuideError> {
        qualify_operations_guide(&evidence(facts))
    }

    fn unpack_incomplete(error: OperationsGuideError) -> OperationsGuideIncomplete {
        match error {
            OperationsGuideError::Incomplete(incomplete) => *incomplete,
        }
    }

    #[test]
    fn positive_complete_operations_guide_execution_is_accepted() {
        let facts = valid_facts();
        let report = qualify(&facts).expect("valid operations-guide qualification");
        assert_eq!(report.cases, 4);
        assert_eq!(report.restore_objects, REQUIRED_RESTORE_OBJECTS);
        assert_eq!(report.restore_receipts, REQUIRED_RESTORE_RECEIPTS);
        assert_eq!(report.retry_max_attempts, REQUIRED_RETRY_MAX_ATTEMPTS);
        assert_eq!(report.witness_operators, REQUIRED_WITNESS_OPERATORS);
        assert_eq!(report.archive_bytes, 1_024);
    }

    #[test]
    fn wrong_schemas_missing_duplicate_and_mismatched_cases_are_incomplete() {
        let facts = valid_facts();
        let mut wrong = evidence(&facts);
        wrong.guide_schema_version = "wrong-guide";
        wrong.schema_version = "wrong-execution";
        let error = qualify_operations_guide(&wrong).unwrap_err();
        let incomplete = unpack_incomplete(error);
        assert!(incomplete.wrong_guide_schema_version);
        assert!(incomplete.wrong_schema_version);

        let missing = &facts[..3];
        let incomplete = unpack_incomplete(qualify(missing).unwrap_err());
        assert_eq!(incomplete.missing_cases, vec!["archive-walkthrough"]);

        let mut duplicate = valid_facts();
        duplicate.push(valid_facts()[0].clone());
        let incomplete = unpack_incomplete(qualify(&duplicate).unwrap_err());
        assert_eq!(incomplete.duplicate_cases, vec!["read-only-restore"]);

        let mismatched = vec![fact(
            OperationsGuideCase::WitnessOutage,
            valid_facts()[0].observation.clone(),
        )];
        let incomplete = unpack_incomplete(qualify(&mismatched).unwrap_err());
        assert_eq!(
            incomplete.mismatched_observations,
            vec!["read-only-restore"]
        );
    }

    #[test]
    fn restore_preflight_dry_run_counts_or_floor_mutants_fail_exact_case_fields() {
        let mut facts = valid_facts();
        let OperationsGuideObservation::ReadOnlyRestore {
            preflight_live_mutations,
            dry_run_live_mutations,
            object_count,
            floor,
            ..
        } = &mut facts[0].observation
        else {
            panic!("restore observation")
        };
        *preflight_live_mutations = 1;
        *dry_run_live_mutations = 1;
        *object_count = 1;
        floor.after.floor_fence = 8;
        let incomplete = unpack_incomplete(qualify(&facts).unwrap_err());
        for field in [
            "read-only-restore:preflightLiveMutations",
            "read-only-restore:dryRunLiveMutations",
            "read-only-restore:objectCount",
            "read-only-restore:floorPreserved",
        ] {
            assert!(
                incomplete.invalid_facts.iter().any(|fact| fact == field),
                "{field}"
            );
        }
    }

    #[test]
    fn witness_outage_mutants_fail_closed_case_fields() {
        let mut facts = valid_facts();
        let OperationsGuideObservation::WitnessOutage {
            write_allowed_during_outage,
            historical_verified_during_outage,
            outage_refusals,
            state_digest_after,
            evaluation_mutations,
            ..
        } = &mut facts[1].observation
        else {
            panic!("witness observation")
        };
        *write_allowed_during_outage = true;
        *historical_verified_during_outage = false;
        outage_refusals.clear();
        state_digest_after[0] ^= 1;
        *evaluation_mutations = 1;
        let incomplete = unpack_incomplete(qualify(&facts).unwrap_err());
        for field in [
            "witness-outage:writeAllowedDuringOutage",
            "witness-outage:historicalVerifiedDuringOutage",
            "witness-outage:pairClockStaleRefusal",
            "witness-outage:checkClockStaleRefusal",
            "witness-outage:stateDigestPreserved",
            "witness-outage:evaluationMutations",
        ] {
            assert!(
                incomplete.invalid_facts.iter().any(|fact| fact == field),
                "{field}"
            );
        }
    }

    #[test]
    fn bounded_retry_mutants_fail_exact_finite_and_zero_write_fields() {
        let mut facts = valid_facts();
        let OperationsGuideObservation::BoundedRetry {
            success_delays_ms,
            terminal_error_code,
            exhausted_live_mutations,
            exhausted_scratch_mutations,
            ..
        } = &mut facts[2].observation
        else {
            panic!("retry observation")
        };
        success_delays_ms[1] = 120;
        *terminal_error_code = "ERR_UNBOUNDED".to_owned();
        *exhausted_live_mutations = 1;
        *exhausted_scratch_mutations = 1;
        let incomplete = unpack_incomplete(qualify(&facts).unwrap_err());
        for field in [
            "bounded-retry:successDelaysMs",
            "bounded-retry:terminalErrorCode",
            "bounded-retry:exhaustedLiveMutations",
            "bounded-retry:exhaustedScratchMutations",
        ] {
            assert!(
                incomplete.invalid_facts.iter().any(|fact| fact == field),
                "{field}"
            );
        }
    }

    #[test]
    fn archive_mutants_fail_exact_independent_reread_and_position_fields() {
        let mut facts = valid_facts();
        let OperationsGuideObservation::ArchiveWalkthrough(archive) = &mut facts[3].observation
        else {
            panic!("archive observation")
        };
        let ArchiveWalkthroughFacts {
            reread_bundle_digest,
            warm_successor_exposed,
            artifact_digest_match,
            swapped_digest_refusal_field,
            malformed_archive_position,
            ..
        } = archive.as_mut();
        reread_bundle_digest[0] ^= 1;
        *warm_successor_exposed = false;
        *artifact_digest_match = false;
        *swapped_digest_refusal_field = "wrongField".to_owned();
        *malformed_archive_position = 1;
        let incomplete = unpack_incomplete(qualify(&facts).unwrap_err());
        for field in [
            "archive-walkthrough:bundleDigest",
            "archive-walkthrough:warmSuccessorExposed",
            "archive-walkthrough:artifactDigestMatch",
            "archive-walkthrough:swappedDigestRefusalField",
            "archive-walkthrough:malformedArchivePosition",
        ] {
            assert!(
                incomplete.invalid_facts.iter().any(|fact| fact == field),
                "{field}"
            );
        }
    }

    #[test]
    fn operations_guide_document_binds_schema_invariants_and_exact_refusals() {
        let guide = include_str!("../../../docs/m4/operations-guide.md");
        for required in [
            "m4-operations-guide/v1",
            "m4-operations-guide-execution/v1",
            "read-only-restore",
            "witness-outage",
            "bounded-retry",
            "archive-walkthrough",
            "ERR_OPERATIONS_QUORUM_UNREACHABLE",
            "ERR_WARM_ARTIFACT_INVALID_EVIDENCE",
            "ERR_WIRE_UNKNOWN_RECORD",
            "ERR_OPERATIONS_GUIDE_QUALIFICATION_INCOMPLETE",
            "does **not** introduce a new operations daemon",
            "pwsh scripts/check.ps1",
        ] {
            assert!(guide.contains(required), "guide missing {required}");
        }
    }

    #[test]
    fn error_display_and_class_are_stable() {
        let error = qualify(&[]).unwrap_err();
        assert_eq!(
            error.code(),
            "ERR_OPERATIONS_GUIDE_QUALIFICATION_INCOMPLETE"
        );
        assert_eq!(error.class(), ErrorClass::InvalidInput);
        let rendered = error.to_string();
        assert!(rendered.contains("missing=4"));
        assert!(rendered.contains("wrong_schema=false"));
    }
}
