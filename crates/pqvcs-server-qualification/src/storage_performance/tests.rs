use std::sync::OnceLock;

use super::*;
use crate::m4_experiment2::PassBarMeasurement;

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn id(fill: u8) -> [u8; 16] {
    [fill; 16]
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

fn distribution(name: &'static str) -> StorageDistribution {
    StorageDistribution::new(name, 999, 1, 1000, 10, 20, 30, 40, 50, digest(9))
        .expect("valid distribution")
}

fn distributions() -> Vec<StorageDistribution> {
    NH13_SPAN_NAMES
        .iter()
        .map(|name| distribution(name))
        .collect()
}

fn costs() -> Vec<StorageDistribution> {
    REQUIRED_STORAGE_COST_NAMES
        .iter()
        .map(|name| distribution(name))
        .collect()
}

fn fact(writer: u32) -> StorageDurableFact {
    let serial = u64::from(writer).saturating_add(1);
    let serial32 = writer.saturating_add(1);
    StorageDurableFact {
        repository: id(2),
        serial,
        payload_digest: digest_for(40, writer),
        promise_digest: digest_for(50, writer),
        group_frames: 1,
        hwm_digest: digest_for(60, serial32),
        receipt_digest: digest_for(70, writer),
        head_digest: digest_for(80, serial32),
    }
}

fn timing() -> StorageTiming {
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

fn attempt(writer: u32, sequence: u64, outcome: StorageAttemptOutcome) -> StorageAttemptRecord {
    let installed = outcome == StorageAttemptOutcome::Success;
    StorageAttemptRecord {
        key: StorageAttemptKey {
            domain: id(1),
            repository: id(2),
            writer,
            token: token_for(writer),
        },
        sequence,
        payload_digest: digest_for(40, writer),
        outcome,
        durable: installed.then(|| fact(writer)),
        finality: installed.then(|| fact(writer)),
        timing: if installed {
            timing()
        } else {
            StorageTiming::default()
        },
        touched_paths: vec![format!("writer/{writer}").into_bytes()],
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
        encoded_len: 128,
        crash_boundary,
        recovered_digest: digest(u8::try_from(index).unwrap_or(0).saturating_add(20)),
        recovered_len: 128,
        directory_synced_before_crash: true,
        metadata_exact: true,
    })
    .collect()
}

fn build_positive_row() -> StoragePerformanceRow {
    let mut attempts = Vec::new();
    for writer in 0..REQUIRED_DF02_WRITERS {
        let item = attempt(
            writer,
            u64::from(writer).saturating_add(1),
            StorageAttemptOutcome::Success,
        );
        attempts.push(item);
    }
    // One exact retry after a transport failure and one timeout are explicit
    // positive evidence, not omitted measurement artifacts.
    let writer_zero = attempts
        .first_mut()
        .expect("positive matrix has writer zero");
    writer_zero.outcome = StorageAttemptOutcome::TransportFailure;
    writer_zero.durable = Some(fact(0));
    writer_zero.finality = None;
    writer_zero.timing = StorageTiming::default();
    attempts.push(attempt(
        0,
        u64::from(REQUIRED_DF02_WRITERS).saturating_add(1),
        StorageAttemptOutcome::Success,
    ));
    let timeout = attempt(
        1,
        u64::from(REQUIRED_DF02_WRITERS).saturating_add(2),
        StorageAttemptOutcome::Timeout,
    );
    attempts.push(timeout);
    attempts.push(attempt(
        1,
        u64::from(REQUIRED_DF02_WRITERS).saturating_add(3),
        StorageAttemptOutcome::Success,
    ));
    let conflict = attempt(
        2,
        u64::from(REQUIRED_DF02_WRITERS).saturating_add(4),
        StorageAttemptOutcome::TokenConflict,
    );
    let mut conflict = conflict;
    conflict.payload_digest = digest(44);
    attempts.push(conflict);

    StoragePerformanceRow {
        provenance: StoragePerformanceProvenance::Df02RealLinuxStorage,
        os: HostPlatform::Linux,
        medium: StorageMedium::Ssd,
        topology: StorageWorkloadTopology::HotMain,
        group_frames: 1,
        writers: REQUIRED_DF02_WRITERS,
        max_in_flight: REQUIRED_DF02_WRITERS,
        seed: 7,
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
        process_label: "df02 server/client helper manifest".to_string(),
        hardware_label: "linux-ssd-test-host".to_string(),
        filesystem_label: "ext4 exact mount manifest".to_string(),
        cache_state_label: "cold-page-cache".to_string(),
        attempts,
        spans: distributions(),
        costs: costs(),
        overlapping_span_accounting: true,
        retry_evidence: RetryEvidence {
            exact_retries: 3,
            converged_exact_retries: 2,
            conflicting_token_refusals: 1,
            divergent_exact_retries: 0,
        },
        timeout_evidence: TimeoutEvidence {
            timeout_count: 1,
            expired_timer_count: 1,
            max_timeout_ns: 100,
            timeout_digest: digest(17),
        },
        witness_tail: WitnessTailEvidence {
            denominator: 1000,
            completed_count: 999,
            censored_count: 1,
            timeout_count: 1,
            longest_censored_lower_bound_ns: 50,
            tail_digest: digest(18),
        },
        real_storage_control_verified: true,
        real_crash_recovery_verified: true,
        durability_objects: durability_objects(),
    }
}

fn cached_positive_row() -> &'static StoragePerformanceRow {
    static BASE_ROW: OnceLock<StoragePerformanceRow> = OnceLock::new();
    BASE_ROW.get_or_init(build_positive_row)
}

fn positive_row() -> StoragePerformanceRow {
    cached_positive_row().clone()
}

#[test]
fn positive_df02_row_passes_invariant_checker() {
    let report = check_storage_performance_row(cached_positive_row()).expect("positive row passes");
    assert_eq!(report.schema, STORAGE_PERFORMANCE_SCHEMA);
    assert_eq!(report.writers, REQUIRED_DF02_WRITERS);
    assert!(report.successful_outcomes >= 2);
}

#[test]
fn simulation_windows_and_non_ssd_rows_never_pass() {
    let mut row = positive_row();
    for (provenance, os, medium, error) in [
        (
            StoragePerformanceProvenance::SimulationOnly,
            HostPlatform::Linux,
            StorageMedium::Ssd,
            StoragePerformanceError::WrongEvidenceProvenance,
        ),
        (
            StoragePerformanceProvenance::Df02RealLinuxStorage,
            HostPlatform::Windows,
            StorageMedium::Ssd,
            StoragePerformanceError::WrongOperatingSystem,
        ),
        (
            StoragePerformanceProvenance::Df02RealLinuxStorage,
            HostPlatform::Linux,
            StorageMedium::VolatileMemory,
            StoragePerformanceError::WrongStorageMedium,
        ),
    ] {
        row.provenance = provenance;
        row.os = os;
        row.medium = medium;
        assert_eq!(check_storage_performance_row(&row), Err(error));
    }
}

#[test]
fn missing_matrix_row_is_not_a_pass() {
    let report = evaluate_storage_performance_matrix(
        &[],
        PassBarMeasurement {
            median_land_ms_1000_writers: 999,
            bytes_per_signed_action_cap: None,
            signing_time_published: true,
            verification_time_published: true,
            tier1_additional_fetch_basis_points: 999,
            tier2_audit_entries: 30_000,
            tier2_audit_elapsed_ms: 59_999,
        },
    );
    assert!(!report.complete);
    assert!(report
        .rows
        .iter()
        .all(|row| matches!(row.status, StorageMatrixRowStatus::Missing)));
    assert!(report.pass_bar.all_passed);
}

#[test]
fn premature_success_before_witnessed_finality_fails() {
    let mut row = positive_row();
    let success = row
        .attempts
        .iter_mut()
        .find(|attempt| attempt.outcome == StorageAttemptOutcome::Success)
        .expect("success present");
    success.timing.witness_coverage_ns = Some(11);
    success.timing.response_sent_ns = Some(10);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::PrematureSuccess)
    );
}

#[test]
fn timing_validate_order_accepts_monotonic_and_equal_milestones() {
    assert_eq!(timing().validate_order(), Ok(()));

    let equal = StorageTiming {
        eligibility_ns: Some(5),
        preseal_dispatch_ns: Some(5),
        signer_verified_return_ns: Some(5),
        promise_file_durable_ns: Some(5),
        promise_dir_durable_ns: Some(5),
        journal_flush_durable_ns: Some(5),
        hwm_file_durable_ns: Some(5),
        hwm_dir_durable_ns: Some(5),
        witness_coverage_ns: Some(5),
        response_sent_ns: Some(5),
        client_sync_ns: Some(5),
    };
    assert_eq!(equal.validate_order(), Ok(()));
}

#[test]
fn timing_validate_order_handles_missing_optional_milestones() {
    let sparse = StorageTiming {
        eligibility_ns: Some(1),
        preseal_dispatch_ns: None,
        signer_verified_return_ns: Some(3),
        promise_file_durable_ns: None,
        promise_dir_durable_ns: None,
        journal_flush_durable_ns: Some(6),
        hwm_file_durable_ns: None,
        hwm_dir_durable_ns: Some(8),
        witness_coverage_ns: None,
        response_sent_ns: Some(10),
        client_sync_ns: None,
    };
    assert_eq!(sparse.validate_order(), Ok(()));

    let mut sparse_inverted = sparse;
    sparse_inverted.response_sent_ns = Some(7);
    assert_eq!(
        sparse_inverted.validate_order(),
        Err(StoragePerformanceError::TimingOrderViolation(
            "responseSent"
        ))
    );
}

#[test]
fn timing_validate_order_rejects_out_of_order_milestone() {
    let mut t = timing();
    t.journal_flush_durable_ns = Some(4);
    assert_eq!(
        t.validate_order(),
        Err(StoragePerformanceError::TimingOrderViolation(
            "journalFlushDurable"
        ))
    );

    let mut witness_early = timing();
    witness_early.witness_coverage_ns = Some(7);
    assert_eq!(
        witness_early.validate_order(),
        Err(StoragePerformanceError::TimingOrderViolation(
            "witnessCoverage"
        ))
    );

    let mut client_sync_early = timing();
    client_sync_early.client_sync_ns = Some(9);
    assert_eq!(
        client_sync_early.validate_order(),
        Err(StoragePerformanceError::TimingOrderViolation("clientSync"))
    );
}

#[test]
fn timing_validate_order_exempts_witness_coverage_ahead_of_response_and_client_sync() {
    let mut t = timing();
    t.witness_coverage_ns = Some(20);
    t.response_sent_ns = Some(10);
    t.client_sync_ns = Some(11);
    assert_eq!(t.validate_order(), Ok(()));
    assert_eq!(
        t.validate_success_complete(),
        Err(StoragePerformanceError::PrematureSuccess)
    );
}

#[test]
fn multi_frame_group_population_duplicate_promises_and_disjoint_borrowed_overlap() {
    // Multi-frame row (group_frames == 2) with 2 distinct promises per group passes.
    let mut multi = positive_row();
    multi.group_frames = 2;
    for attempt in &mut multi.attempts {
        let group = attempt.key.writer / 2;
        let serial = u64::from(group).saturating_add(1);
        let serial32 = group.saturating_add(1);
        for fact in [&mut attempt.durable, &mut attempt.finality]
            .into_iter()
            .flatten()
        {
            fact.group_frames = 2;
            fact.serial = serial;
            fact.hwm_digest = digest_for(60, serial32);
            fact.head_digest = digest_for(80, serial32);
        }
    }
    assert!(check_storage_performance_row(&multi).is_ok());

    // Duplicate promise within a 2-frame group reduces distinct promises to 1 -> GroupSweepMismatch.
    let writer_zero_promise = multi.attempts[0]
        .durable
        .expect("writer 0 durable")
        .promise_digest;
    for attempt in multi
        .attempts
        .iter_mut()
        .filter(|attempt| attempt.key.writer == 1)
    {
        for fact in [&mut attempt.durable, &mut attempt.finality]
            .into_iter()
            .flatten()
        {
            fact.promise_digest = writer_zero_promise;
        }
    }
    assert_eq!(
        check_storage_performance_row(&multi),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );

    // Extra distinct promise inside a 1-frame group -> GroupSweepMismatch.
    let mut row = positive_row();
    let first_fact = row.attempts[0].durable.expect("writer 0 durable");
    let saved_writer_one: Vec<(
        usize,
        Option<StorageDurableFact>,
        Option<StorageDurableFact>,
    )> = row
        .attempts
        .iter()
        .enumerate()
        .filter(|(_, attempt)| attempt.key.writer == 1)
        .map(|(index, attempt)| (index, attempt.durable, attempt.finality))
        .collect();
    for &(index, _, _) in &saved_writer_one {
        let attempt = &mut row.attempts[index];
        for fact in [&mut attempt.durable, &mut attempt.finality]
            .into_iter()
            .flatten()
        {
            fact.serial = first_fact.serial;
            fact.hwm_digest = first_fact.hwm_digest;
            fact.head_digest = first_fact.head_digest;
        }
    }
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );
    for (index, durable, finality) in saved_writer_one {
        row.attempts[index].durable = durable;
        row.attempts[index].finality = finality;
    }

    // DisjointWriters passes with unique single-segment and multi-segment namespaces
    // and rejects overlap via borrowed namespace slices.
    row.topology = StorageWorkloadTopology::DisjointWriters;
    for attempt in &mut row.attempts {
        let writer = attempt.key.writer;
        attempt.touched_paths = if writer == 0 {
            vec![b"ns-0".to_vec()]
        } else {
            vec![format!("ns-{writer}/leaf").into_bytes()]
        };
    }
    assert!(check_storage_performance_row(&row).is_ok());

    row.attempts[1].touched_paths = vec![b"ns-0/nested".to_vec()];
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::TopologyMismatch(
            "disjointWriters.touchedPaths"
        ))
    );

    // Primary writer-population check takes precedence over deferred topology mismatch.
    row.attempts
        .retain(|attempt| attempt.key.writer != REQUIRED_DF02_WRITERS - 1);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::MissingDeclaredWriters)
    );
}

#[test]
fn multi_fault_timing_and_fact_error_precedence_is_preserved() {
    // Missing milestone + timing order violation:
    // standalone validate_success_complete reports MissingTimingMilestone first,
    // while validate_attempt runs validate_order before milestone presence.
    let mut mixed_timing = timing();
    mixed_timing.preseal_dispatch_ns = None;
    mixed_timing.journal_flush_durable_ns = Some(2);
    assert_eq!(
        mixed_timing.validate_success_complete(),
        Err(StoragePerformanceError::MissingTimingMilestone(
            "presealDispatch"
        ))
    );
    fn first_success(row: &mut StoragePerformanceRow) -> &mut StorageAttemptRecord {
        row.attempts
            .iter_mut()
            .find(|attempt| attempt.outcome == StorageAttemptOutcome::Success)
            .expect("success present")
    }

    let mut row = positive_row();
    let orig_timing = first_success(&mut row).timing;
    let orig_durable = first_success(&mut row).durable;
    let orig_finality = first_success(&mut row).finality;

    first_success(&mut row).timing = mixed_timing;
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::TimingOrderViolation(
            "journalFlushDurable"
        ))
    );
    first_success(&mut row).timing = orig_timing;

    // Unequal durable + invalid finality -> InvalidConfiguration("attempt.finality")
    // before FactBindingMismatch or FinalityFactMismatch.
    let mut bad_finality = orig_finality.expect("finality present");
    bad_finality.serial = 0;
    bad_finality.payload_digest = digest(99);
    first_success(&mut row).finality = Some(bad_finality);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::InvalidConfiguration(
            "attempt.finality"
        ))
    );

    // Unequal durable + valid finality with mismatched payload -> FactBindingMismatch
    // before FinalityFactMismatch.
    let mut wrong_payload = orig_finality.expect("finality present");
    wrong_payload.payload_digest = digest(99);
    first_success(&mut row).finality = Some(wrong_payload);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::FactBindingMismatch)
    );

    // Unequal durable + valid finality with matching payload/group_frames -> FinalityFactMismatch.
    let mut different_head = orig_finality.expect("finality present");
    different_head.head_digest = digest(99);
    first_success(&mut row).finality = Some(different_head);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::FinalityFactMismatch)
    );

    // durable = None, finality = Some(invalid / wrong_payload / valid):
    // InvalidConfiguration -> FactBindingMismatch -> FinalityFactMismatch.
    let success = first_success(&mut row);
    success.durable = None;
    success.finality = orig_finality;
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::FinalityFactMismatch)
    );
    first_success(&mut row).finality = Some(wrong_payload);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::FactBindingMismatch)
    );
    first_success(&mut row).finality = Some(bad_finality);
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::InvalidConfiguration(
            "attempt.finality"
        ))
    );

    // durable = Some(valid), finality = None on Success -> SuccessFactMismatch.
    let success = first_success(&mut row);
    success.durable = orig_durable;
    success.finality = None;
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::SuccessFactMismatch)
    );
}

#[test]
fn group_serial_contiguity_overflow_multi_repo_and_precedence() {
    // 1. Serial contiguity gap -> GroupSweepMismatch.
    let mut row = positive_row();
    let last_writer_idx = usize::try_from(REQUIRED_DF02_WRITERS - 1).expect("writer index");
    let orig_last_durable = row.attempts[last_writer_idx].durable;
    let orig_last_finality = row.attempts[last_writer_idx].finality;
    let last = &mut row.attempts[last_writer_idx];
    for fact in [&mut last.durable, &mut last.finality]
        .into_iter()
        .flatten()
    {
        fact.serial = fact.serial.saturating_add(1);
    }
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );

    // 2. Error precedence: GroupSweepMismatch precedes deferred retry/head errors.
    let orig_retry_durable = row.attempts[1000].durable;
    let orig_retry_finality = row.attempts[1000].finality;
    let retry_attempt = &mut row.attempts[1000];
    for fact in [&mut retry_attempt.durable, &mut retry_attempt.finality]
        .into_iter()
        .flatten()
    {
        fact.receipt_digest = digest(99);
    }
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );

    // 3. Error precedence: HWM SerializationConflict precedes GroupSweepMismatch.
    let retry_attempt = &mut row.attempts[1000];
    for fact in [&mut retry_attempt.durable, &mut retry_attempt.finality]
        .into_iter()
        .flatten()
    {
        fact.hwm_digest = digest(98);
    }
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::SerializationConflict)
    );

    // Restore mutated attempts.
    row.attempts[last_writer_idx].durable = orig_last_durable;
    row.attempts[last_writer_idx].finality = orig_last_finality;
    row.attempts[1000].durable = orig_retry_durable;
    row.attempts[1000].finality = orig_retry_finality;

    // 4. u64::MAX serial overflow even when contiguous -> GroupSweepMismatch.
    let base_serial = u64::MAX - u64::from(REQUIRED_DF02_WRITERS - 1);
    for attempt in &mut row.attempts {
        let serial = base_serial + u64::from(attempt.key.writer);
        for fact in [&mut attempt.durable, &mut attempt.finality]
            .into_iter()
            .flatten()
        {
            fact.serial = serial;
        }
    }
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );

    // 5. Multi-repository contiguous serial sequences pass, and a gap in the
    // second repository fails with GroupSweepMismatch.
    row.topology = StorageWorkloadTopology::DisjointWriters;
    let repo_a = id(2);
    let repo_b = id(3);
    for attempt in &mut row.attempts {
        let writer = attempt.key.writer;
        attempt.touched_paths = vec![format!("ns-{writer}/leaf").into_bytes()];
        let (repo, serial) = if writer < 500 {
            (repo_a, u64::from(writer) + 1)
        } else {
            (repo_b, u64::from(writer - 500) + 10)
        };
        attempt.key.repository = repo;
        for fact in [&mut attempt.durable, &mut attempt.finality]
            .into_iter()
            .flatten()
        {
            fact.repository = repo;
            fact.serial = serial;
        }
    }
    assert!(check_storage_performance_row(&row).is_ok());

    let last = &mut row.attempts[last_writer_idx];
    for fact in [&mut last.durable, &mut last.finality]
        .into_iter()
        .flatten()
    {
        fact.serial += 1;
    }
    assert_eq!(
        check_storage_performance_row(&row),
        Err(StoragePerformanceError::GroupSweepMismatch)
    );
}

#[test]
fn validate_linux_relative_path_handles_single_pass_edge_cases() {
    for invalid in [
        b"".as_slice(),
        b"/",
        b"/a",
        b"a/",
        b"a//b",
        b".",
        b"..",
        b"a/./b",
        b"a/../b",
        b"a/.",
        b"a/..",
    ] {
        assert_eq!(validate_linux_relative_path(invalid), None, "{invalid:?}");
    }
    for (valid, expected_first) in [
        (b"...".as_slice(), b"...".as_slice()),
        (b".hidden", b".hidden"),
        (b"single", b"single"),
        (b"writer-0/object-1", b"writer-0"),
        (b"a/.../b", b"a"),
        (b"a/.b/c", b"a"),
        (b"a/b./c", b"a"),
    ] {
        assert_eq!(
            validate_linux_relative_path(valid),
            Some(expected_first),
            "{valid:?}"
        );
    }
}

#[test]
fn matrix_evaluator_matches_slice_api_for_missing_ignored_and_duplicate_rows() {
    let pass_bar = PassBarMeasurement {
        median_land_ms_1000_writers: 999,
        bytes_per_signed_action_cap: None,
        signing_time_published: true,
        verification_time_published: true,
        tier1_additional_fetch_basis_points: 999,
        tier2_audit_entries: 30_000,
        tier2_audit_elapsed_ms: 59_999,
    };
    let valid_row = cached_positive_row().clone();
    let mut ignored_row = valid_row.clone();
    ignored_row.provenance = StoragePerformanceProvenance::SimulationOnly;

    let evidence = vec![valid_row.clone(), ignored_row, valid_row];
    let slice_report = evaluate_storage_performance_matrix(&evidence, pass_bar);

    let mut evaluator = StoragePerformanceMatrixEvaluator::new();
    for row in &evidence {
        evaluator.record_row(row);
    }
    let incremental_report = evaluator.finish(pass_bar);

    assert_eq!(incremental_report, slice_report);
    assert!(!incremental_report.complete);
    assert_eq!(
        incremental_report.rows[0].status,
        StorageMatrixRowStatus::Fail(StoragePerformanceError::InvalidConfiguration(
            "duplicateMatrixRow"
        ))
    );
    assert!(incremental_report.rows[1..]
        .iter()
        .all(|row| matches!(row.status, StorageMatrixRowStatus::Missing)));
}
