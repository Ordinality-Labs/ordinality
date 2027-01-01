use std::sync::OnceLock;

use pqvcs_server_qualification::evidence_gate::HostPlatform;
use pqvcs_server_qualification::m4_experiment2::{
    evaluate_pass_bar, PassBarMeasurement, NH13_SPAN_NAMES,
};
use pqvcs_server_qualification::storage_performance::{
    check_storage_performance_row, evaluate_storage_performance_matrix,
    required_storage_matrix_expectations, DurabilityObjectKind, MeasurementScope,
    ObjectDurabilityRecord, PerformanceResultLabel, RetryEvidence, StorageAttemptKey,
    StorageAttemptOutcome, StorageAttemptRecord, StorageCrashBoundary, StorageDistribution,
    StorageDurableFact, StorageEvidenceDigests, StorageMatrixRowStatus, StorageMedium,
    StoragePerformanceError, StoragePerformanceMatrixEvaluator, StoragePerformanceProvenance,
    StoragePerformanceRow, StorageTiming, StorageWorkloadTopology, TimeoutEvidence,
    WitnessTailEvidence, DF02_GROUP_FRAME_SWEEP, REQUIRED_DF02_WRITERS,
    REQUIRED_STORAGE_COST_NAMES,
};

const TOTAL_ACTIONS: u32 = 1024;
const RETRY_SEQUENCE_BASE: u64 = 2000;

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn digest_for(fill: u8, index: u32) -> [u8; 48] {
    let mut out = [fill; 48];
    out[..4].copy_from_slice(&index.to_le_bytes());
    out
}

fn token_for(index: u32) -> [u8; 16] {
    let mut out = [3u8; 16];
    out[..4].copy_from_slice(&index.to_le_bytes());
    out
}

fn id(fill: u8) -> [u8; 16] {
    [fill; 16]
}

fn distribution(name: &'static str, censored: u64) -> StorageDistribution {
    StorageDistribution::new(
        name,
        u64::from(TOTAL_ACTIONS).saturating_sub(censored),
        censored,
        u64::from(TOTAL_ACTIONS),
        10,
        20,
        30,
        40,
        50,
        digest(9),
    )
    .expect("valid distribution")
}

fn spans() -> Vec<StorageDistribution> {
    NH13_SPAN_NAMES
        .iter()
        .map(|name| {
            let censored = if *name == "independent_witnessed_coverage" {
                1
            } else {
                0
            };
            distribution(name, censored)
        })
        .collect()
}

fn costs() -> Vec<StorageDistribution> {
    REQUIRED_STORAGE_COST_NAMES
        .iter()
        .map(|name| distribution(name, 0))
        .collect()
}

fn fact(action: u32, group_frames: u32) -> StorageDurableFact {
    let group = action / group_frames;
    StorageDurableFact {
        repository: id(2),
        serial: u64::from(group).saturating_add(1),
        payload_digest: digest_for(40, action),
        promise_digest: digest_for(50, action),
        group_frames,
        hwm_digest: digest_for(60, group),
        receipt_digest: digest_for(70, action),
        head_digest: digest_for(80, group),
    }
}

fn success_timing() -> StorageTiming {
    StorageTiming {
        eligibility_ns: Some(1),
        preseal_dispatch_ns: Some(2),
        signer_verified_return_ns: Some(3),
        promise_file_durable_ns: Some(4),
        promise_dir_durable_ns: Some(5),
        journal_flush_durable_ns: Some(6),
        hwm_file_durable_ns: Some(7),
        hwm_dir_durable_ns: Some(8),
        witness_coverage_ns: Some(9),
        response_sent_ns: Some(10),
        client_sync_ns: Some(11),
    }
}

fn partial_durable_timing() -> StorageTiming {
    StorageTiming {
        eligibility_ns: Some(1),
        preseal_dispatch_ns: Some(2),
        signer_verified_return_ns: Some(3),
        promise_file_durable_ns: Some(4),
        promise_dir_durable_ns: Some(5),
        journal_flush_durable_ns: Some(6),
        hwm_file_durable_ns: Some(7),
        hwm_dir_durable_ns: Some(8),
        witness_coverage_ns: None,
        response_sent_ns: None,
        client_sync_ns: None,
    }
}

fn attempt(
    action: u32,
    sequence: u64,
    outcome: StorageAttemptOutcome,
    group_frames: u32,
) -> StorageAttemptRecord {
    let writer = action % REQUIRED_DF02_WRITERS;
    let durable_install = matches!(
        outcome,
        StorageAttemptOutcome::Success
            | StorageAttemptOutcome::TransportFailure
            | StorageAttemptOutcome::WitnessCensored
    );
    StorageAttemptRecord {
        key: StorageAttemptKey {
            domain: id(1),
            repository: id(2),
            writer,
            token: token_for(action),
        },
        sequence,
        payload_digest: digest_for(40, action),
        outcome,
        durable: durable_install.then(|| fact(action, group_frames)),
        finality: (outcome == StorageAttemptOutcome::Success).then(|| fact(action, group_frames)),
        timing: match outcome {
            StorageAttemptOutcome::Success => success_timing(),
            StorageAttemptOutcome::TransportFailure | StorageAttemptOutcome::WitnessCensored => {
                partial_durable_timing()
            }
            _ => StorageTiming::default(),
        },
        touched_paths: vec![format!("writer-{writer}/object-{action}").into_bytes()],
    }
}

fn base_outcome(action: u32) -> StorageAttemptOutcome {
    match action {
        0 => StorageAttemptOutcome::TransportFailure,
        1 => StorageAttemptOutcome::Timeout,
        3 => StorageAttemptOutcome::WitnessCensored,
        _ => StorageAttemptOutcome::Success,
    }
}

fn durability_objects() -> Vec<ObjectDurabilityRecord> {
    [
        (
            DurabilityObjectKind::CasObject,
            StorageCrashBoundary::AfterCasObjectSync,
        ),
        (
            DurabilityObjectKind::Promise,
            StorageCrashBoundary::AfterPromiseDirSync,
        ),
        (
            DurabilityObjectKind::Journal,
            StorageCrashBoundary::AfterJournalFlush,
        ),
        (
            DurabilityObjectKind::Hwm,
            StorageCrashBoundary::AfterHwmDirSync,
        ),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (kind, crash_boundary))| ObjectDurabilityRecord {
        kind,
        object_digest: digest(u8::try_from(index).unwrap_or(0).saturating_add(20)),
        encoded_len: 256,
        crash_boundary,
        recovered_digest: digest(u8::try_from(index).unwrap_or(0).saturating_add(20)),
        recovered_len: 256,
        directory_synced_before_crash: true,
        metadata_exact: true,
    })
    .collect()
}

fn build_positive_row(
    topology: StorageWorkloadTopology,
    group_frames: u32,
) -> StoragePerformanceRow {
    let mut attempts = (0..TOTAL_ACTIONS)
        .map(|action| {
            attempt(
                action,
                u64::from(action).saturating_add(1),
                base_outcome(action),
                group_frames,
            )
        })
        .collect::<Vec<_>>();
    for (offset, action) in [0u32, 1, 3].into_iter().enumerate() {
        attempts.push(attempt(
            action,
            RETRY_SEQUENCE_BASE
                .saturating_add(u64::try_from(offset).unwrap_or(0).saturating_add(1)),
            StorageAttemptOutcome::Success,
            group_frames,
        ));
    }
    let mut conflict = attempt(
        2,
        RETRY_SEQUENCE_BASE.saturating_add(10),
        StorageAttemptOutcome::TokenConflict,
        group_frames,
    );
    conflict.payload_digest = digest_for(44, 2);
    attempts.push(conflict);

    StoragePerformanceRow {
        provenance: StoragePerformanceProvenance::Df02RealLinuxStorage,
        os: HostPlatform::Linux,
        medium: StorageMedium::Ssd,
        topology,
        group_frames,
        writers: REQUIRED_DF02_WRITERS,
        max_in_flight: REQUIRED_DF02_WRITERS,
        seed: 77,
        measurement_label: PerformanceResultLabel::MeasuredClean,
        measurement_scope: MeasurementScope::COMPLETE,
        digests: StorageEvidenceDigests {
            input: digest(10),
            environment: digest(11),
            executable: digest(12),
            dependencies: digest(13),
            hardware: digest(14),
            filesystem: digest(15),
            command_trace: digest(16),
            output: digest(19),
        },
        process_label: "df02 helper/server process manifest".to_string(),
        hardware_label: "linux ssd host manifest".to_string(),
        filesystem_label: "ext4 nvme mount manifest".to_string(),
        cache_state_label: "cold-page-cache".to_string(),
        attempts,
        spans: spans(),
        costs: costs(),
        overlapping_span_accounting: true,
        retry_evidence: RetryEvidence {
            exact_retries: 3,
            converged_exact_retries: 3,
            conflicting_token_refusals: 1,
            divergent_exact_retries: 0,
        },
        timeout_evidence: TimeoutEvidence {
            timeout_count: 1,
            expired_timer_count: 1,
            max_timeout_ns: 500,
            timeout_digest: digest(17),
        },
        witness_tail: WitnessTailEvidence {
            denominator: u64::from(TOTAL_ACTIONS),
            completed_count: u64::from(TOTAL_ACTIONS).saturating_sub(1),
            censored_count: 1,
            timeout_count: 1,
            longest_censored_lower_bound_ns: 500,
            tail_digest: digest(18),
        },
        real_storage_control_verified: true,
        real_crash_recovery_verified: true,
        durability_objects: durability_objects(),
    }
}

fn cached_hot_main_frame1_row() -> &'static StoragePerformanceRow {
    static BASE_ROW: OnceLock<StoragePerformanceRow> = OnceLock::new();
    BASE_ROW.get_or_init(|| build_positive_row(StorageWorkloadTopology::HotMain, 1))
}

fn retarget_group_frames(row: &mut StoragePerformanceRow, group_frames: u32) {
    if row.group_frames == group_frames {
        return;
    }
    row.group_frames = group_frames;
    for attempt in &mut row.attempts {
        let action = u32::from_le_bytes(
            attempt.key.token[..4]
                .try_into()
                .expect("token prefix holds action index"),
        );
        let group = action / group_frames;
        let serial = u64::from(group).saturating_add(1);
        let hwm_digest = digest_for(60, group);
        let head_digest = digest_for(80, group);
        if let Some(durable_fact) = &mut attempt.durable {
            durable_fact.serial = serial;
            durable_fact.group_frames = group_frames;
            durable_fact.hwm_digest = hwm_digest;
            durable_fact.head_digest = head_digest;
        }
        if let Some(finality_fact) = &mut attempt.finality {
            finality_fact.serial = serial;
            finality_fact.group_frames = group_frames;
            finality_fact.hwm_digest = hwm_digest;
            finality_fact.head_digest = head_digest;
        }
    }
}

fn positive_row(topology: StorageWorkloadTopology, group_frames: u32) -> StoragePerformanceRow {
    let mut row = cached_hot_main_frame1_row().clone();
    row.topology = topology;
    retarget_group_frames(&mut row, group_frames);
    row
}

fn passing_pass_bar() -> PassBarMeasurement {
    PassBarMeasurement {
        median_land_ms_1000_writers: 999,
        bytes_per_signed_action_cap: None,
        signing_time_published: true,
        verification_time_published: true,
        tier1_additional_fetch_basis_points: 999,
        tier2_audit_entries: 30_000,
        tier2_audit_elapsed_ms: 59_999,
    }
}

// Feature: m4-server-core, Task 7.1: complete DF-02 Linux SSD hot-main/disjoint group sweep passes as exact measured evidence
#[test]
fn df02_complete_linux_ssd_group_sweep_matrix_passes() {
    let mut row = cached_hot_main_frame1_row().clone();
    let mut evaluator = StoragePerformanceMatrixEvaluator::new();
    let mut evaluated_rows = 0usize;
    for group_frames in DF02_GROUP_FRAME_SWEEP {
        retarget_group_frames(&mut row, group_frames);
        row.topology = StorageWorkloadTopology::HotMain;
        evaluator.record_row(&row);
        row.topology = StorageWorkloadTopology::DisjointWriters;
        evaluator.record_row(&row);
        evaluated_rows += 2;
    }
    assert_eq!(evaluated_rows, required_storage_matrix_expectations().len());
    let report = evaluator.finish(passing_pass_bar());
    assert!(report.complete);
    assert!(report
        .rows
        .iter()
        .all(|row| matches!(row.status, StorageMatrixRowStatus::Pass(_))));
    assert!(report.pass_bar.all_passed);
}

// Feature: m4-server-core, Task 7.1: missing, simulated, Windows and non-SSD evidence are explicit matrix non-passes
#[test]
fn df02_missing_and_substituted_rows_are_not_passes() {
    let missing = evaluate_storage_performance_matrix(&[], passing_pass_bar());
    assert!(!missing.complete);
    assert!(missing
        .rows
        .iter()
        .all(|row| matches!(row.status, StorageMatrixRowStatus::Missing)));

    let mut evidence = vec![positive_row(StorageWorkloadTopology::HotMain, 1)];
    for (provenance, os, medium) in [
        (
            StoragePerformanceProvenance::SimulationOnly,
            HostPlatform::Linux,
            StorageMedium::Ssd,
        ),
        (
            StoragePerformanceProvenance::Df02RealLinuxStorage,
            HostPlatform::Windows,
            StorageMedium::Ssd,
        ),
        (
            StoragePerformanceProvenance::Df02RealLinuxStorage,
            HostPlatform::Linux,
            StorageMedium::VolatileMemory,
        ),
    ] {
        evidence[0].provenance = provenance;
        evidence[0].os = os;
        evidence[0].medium = medium;
        let report = evaluate_storage_performance_matrix(&evidence, passing_pass_bar());
        assert!(!report.complete);
        assert!(matches!(
            report.rows[0].status,
            StorageMatrixRowStatus::Missing
        ));
    }
}

// Feature: m4-server-core, Task 7.1: NH-13 exact span names and censored witness tails are mandatory accounted evidence
#[test]
fn df02_nh13_spans_and_censored_witness_tails_are_mandatory() {
    let mut row = positive_row(StorageWorkloadTopology::HotMain, 1);
    let removed_idx = row
        .spans
        .iter()
        .position(|span| span.name == "hwm_file_dir_durable")
        .expect("hwm span present");
    let removed_span = row.spans.remove(removed_idx);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::MissingMeasurementSpan(
            "hwm_file_dir_durable"
        ))
    );
    row.spans.insert(removed_idx, removed_span);

    let coverage = row
        .spans
        .iter_mut()
        .find(|span| span.name == "independent_witnessed_coverage")
        .expect("coverage span");
    *coverage = distribution("independent_witnessed_coverage", 0);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::WitnessTailMismatch)
    );
}

// Feature: m4-server-core, Task 7.1: exact retries converge and conflicting token reuse cannot become durable success
#[test]
fn df02_exact_retry_converges_and_conflict_is_refused() {
    let positive = cached_hot_main_frame1_row();
    check_storage_performance_row(positive).expect("positive retry/timeout evidence passes");

    let mut row = positive.clone();
    let retry_idx = row
        .attempts
        .iter()
        .position(|attempt| attempt.sequence == RETRY_SEQUENCE_BASE.saturating_add(1))
        .expect("writer zero retry");
    let orig_durable = row.attempts[retry_idx].durable;
    let orig_finality = row.attempts[retry_idx].finality;
    row.attempts[retry_idx]
        .durable
        .as_mut()
        .expect("retry durable fact")
        .receipt_digest = digest(99);
    row.attempts[retry_idx]
        .finality
        .as_mut()
        .expect("retry finality fact")
        .receipt_digest = digest(99);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::RetryDivergence)
    );
    row.attempts[retry_idx].durable = orig_durable;
    row.attempts[retry_idx].finality = orig_finality;

    let conflict = row.attempts.last_mut().expect("conflict record");
    let mut accepted_fact = fact(2, 1);
    accepted_fact.payload_digest = conflict.payload_digest;
    conflict.durable = Some(accepted_fact);
    conflict.finality = Some(accepted_fact);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::ConflictingTokenAccepted)
    );
}

// Feature: m4-server-core, Task 7.1: serialized groups must contain the exact declared sweep frame count
#[test]
fn df02_incomplete_group_frame_population_fails() {
    let mut row = positive_row(StorageWorkloadTopology::HotMain, 32);
    // Remove the second action for writer zero. The writer still succeeds through
    // the exact retry of action zero, but one serialized group is missing a frame.
    row.attempts.remove(1000);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );
}

// Feature: m4-server-core, Task 7.1: object durability requires exact recovered bytes at the required crash boundary
#[test]
fn df02_object_durability_mutants_fail_exactly() {
    let mut row = positive_row(StorageWorkloadTopology::HotMain, 1);
    let orig_recovered = row.durability_objects[0].recovered_digest;
    row.durability_objects[0].recovered_digest = digest(99);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::ObjectDurabilityMismatch("object"))
    );
    row.durability_objects[0].recovered_digest = orig_recovered;

    row.durability_objects[3].crash_boundary = StorageCrashBoundary::AfterHwmFileSync;
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::ObjectDurabilityMismatch(
            "crashBoundary"
        ))
    );
}

// Feature: m4-server-core, Task 7.1: disjoint writers may not overlap path namespaces, including ancestor paths
#[test]
fn df02_disjoint_writer_path_overlap_fails() {
    let mut row = positive_row(StorageWorkloadTopology::DisjointWriters, 1);
    row.attempts[1].touched_paths = vec![b"writer-0/nested".to_vec()];
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::TopologyMismatch(
            "disjointWriters.touchedPaths"
        ))
    );
}

// Feature: m4-server-core, Task 7.1: measured-label, reproducibility and count mutants fail with stable errors
#[test]
fn df02_label_reproducibility_and_count_mutants_fail_exactly() {
    let mut row = positive_row(StorageWorkloadTopology::HotMain, 1);
    for label in [
        PerformanceResultLabel::Estimate,
        PerformanceResultLabel::Unrun,
    ] {
        row.measurement_label = label;
        assert_eq!(
            check_storage_performance_row(&row),
            Err(StoragePerformanceError::InvalidConfiguration(
                "measurementScope"
            ))
        );
    }
    row.measurement_label = PerformanceResultLabel::MeasuredClean;

    let orig_output = row.digests.output;
    row.digests.output = [0; 48];
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::InvalidConfiguration(
            "digest.output"
        ))
    );
    row.digests.output = orig_output;

    let orig_exact_retries = row.retry_evidence.exact_retries;
    row.retry_evidence.exact_retries = 2;
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::EvidenceCountMismatch(
            "retryEvidence"
        ))
    );
    row.retry_evidence.exact_retries = orig_exact_retries;

    row.timeout_evidence.expired_timer_count = 0;
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::EvidenceCountMismatch(
            "timeoutEvidence"
        ))
    );
}

// Feature: m4-server-core, Task 7.1: requirement-15.5 target boundaries are exact and not redefined
#[test]
fn df02_pass_bar_boundaries_are_exact() {
    assert!(evaluate_pass_bar(passing_pass_bar()).all_passed);
    for (median, tier1_bp, tier2_entries, tier2_ms) in [
        (1000, 999, 30_000, 59_999),
        (999, 1000, 30_000, 59_999),
        (999, 999, 29_999, 59_999),
        (999, 999, 30_000, 60_000),
    ] {
        let outcome = evaluate_pass_bar(PassBarMeasurement {
            median_land_ms_1000_writers: median,
            bytes_per_signed_action_cap: None,
            signing_time_published: true,
            verification_time_published: true,
            tier1_additional_fetch_basis_points: tier1_bp,
            tier2_audit_entries: tier2_entries,
            tier2_audit_elapsed_ms: tier2_ms,
        });
        assert!(!outcome.all_passed);
    }
}
