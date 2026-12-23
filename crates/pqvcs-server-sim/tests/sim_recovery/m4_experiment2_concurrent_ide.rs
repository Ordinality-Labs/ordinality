use std::collections::BTreeSet;

use pqvcs_server_hosted::client_land_sync;
use pqvcs_server_qualification::m4_experiment2::{
    check_experiment2_row, classify_repository_path, evaluate_matrix, evaluate_pass_bar,
    required_matrix_expectations, AttemptKey, ClientOutcomeKind, ClientResult, EvidenceDigests,
    Experiment2Error, Experiment2Row, ExperimentPlatform, ExperimentProvenance, ExperimentTopology,
    IdeKind, LandAttemptRecord, LandFact, LocalOperationLane, LocalOperationObservation,
    MatrixRowStatus, MeasurementEvidence, PassBarMeasurement, PathAccess, PathActor,
    PathObservation, RepositoryArea, SpanMeasurement, M2_RESTORE_OPERATION_TYPE,
    M3_GIT_EXPORT_OPERATION_TYPE, NH13_SPAN_NAMES, TIER2_PASS_BAR_ELAPSED_MS,
    TIER2_PASS_BAR_ENTRIES,
};

fn digest(fill: u8) -> [u8; 48] {
    [fill; 48]
}

fn spans() -> MeasurementEvidence {
    MeasurementEvidence {
        spans: NH13_SPAN_NAMES
            .iter()
            .map(|name| SpanMeasurement::new(*name, 8, 2, 10).expect("valid span"))
            .collect(),
        overlapping_span_accounting: true,
        queueing_samples: Some(8),
        contention_samples: Some(8),
        object_wait_samples: Some(8),
        receipt_persistence_samples: Some(8),
        unavailable_pre_final_replies: Some(0),
        cache_state_label: "warm".to_string(),
        hardware_label: "integration-hardware".to_string(),
        filesystem_label: "integration-filesystem".to_string(),
        latency_summary_digest: digest(40),
        command_trace_digest: digest(41),
    }
}

fn fact(fill: u8, serial: u64) -> LandFact {
    LandFact {
        receipt_digest: digest(fill),
        remote_head_digest: digest(fill.wrapping_add(1)),
        serial,
    }
}

fn attempt(writer: u32, repo: [u8; 16], path: &[u8], fill: u8) -> LandAttemptRecord {
    let finality = fact(fill, 20);
    LandAttemptRecord {
        key: AttemptKey {
            writer,
            repo,
            token: [fill; 16],
        },
        payload_digest: digest(fill.wrapping_add(30)),
        touched_paths: BTreeSet::from([path.to_vec()]),
        durable: Some(fact(fill, 19)),
        finality: Some(finality),
        results: vec![ClientResult {
            kind: ClientOutcomeKind::Success,
            exposed: Some(finality),
            visible_serial: 20,
        }],
    }
}

fn row(platform: ExperimentPlatform, ide: IdeKind, topology: ExperimentTopology) -> Experiment2Row {
    let repo = [0x42; 16];
    let other_repo = [0x43; 16];
    let mut attempts = match topology {
        ExperimentTopology::SingleMainDisjointPaths => vec![
            attempt(0, repo, b"writer-a.txt", 7),
            attempt(1, repo, b"writer-b.txt", 9),
        ],
        ExperimentTopology::SingleMainConflictingPaths => vec![
            attempt(0, repo, b"contended.txt", 7),
            attempt(1, repo, b"contended.txt", 9),
        ],
        ExperimentTopology::DistinctRepositories => vec![
            attempt(0, repo, b"writer-a.txt", 7),
            attempt(1, other_repo, b"writer-b.txt", 9),
        ],
    };
    if topology == ExperimentTopology::DistinctRepositories {
        attempts[0].touched_paths.clear();
        attempts[1].touched_paths.clear();
    }
    Experiment2Row {
        provenance: ExperimentProvenance::M4ConcurrentServerLand,
        platform,
        ide,
        topology,
        writers: 2,
        max_in_flight: 2,
        seed: 0x5eed,
        digests: EvidenceDigests {
            input: digest(1),
            environment: digest(2),
            executable: digest(3),
            dependencies: digest(4),
        },
        attempts,
        path_observations: vec![
            PathObservation {
                actor: PathActor::IdeGitCommand,
                access: PathAccess::Metadata,
                path: b".ord".to_vec(),
            },
            PathObservation {
                actor: PathActor::RemoteFetch,
                access: PathAccess::Write,
                path: b".ord/remotes/origin/cursor".to_vec(),
            },
        ],
        local_operations: vec![LocalOperationObservation {
            lane: LocalOperationLane::GitBridge,
            op_type: M3_GIT_EXPORT_OPERATION_TYPE,
            real_transaction: true,
        }],
        local_main_before: digest(30),
        local_main_after: digest(30),
        local_view_before: digest(31),
        local_view_after: digest(31),
        ide_open_verified: true,
        colocated_git_verified: true,
        measurements: spans(),
    }
}

// Feature: m4-server-core, Task 7.2: platform-separated Linux/Windows IDE matrix rows pass without substituting M3 evidence
#[test]
fn m4e2_complete_linux_windows_matrix_is_platform_separated() {
    let evidence = required_matrix_expectations()
        .into_iter()
        .map(|expectation| row(expectation.platform, expectation.ide, expectation.topology))
        .collect::<Vec<_>>();
    let report = evaluate_matrix(&evidence);
    assert!(report.complete);
    assert_eq!(report.rows.len(), 12);
    assert!(report
        .rows
        .iter()
        .all(|row| matches!(row.status, MatrixRowStatus::Pass(_))));

    let mut wrong = evidence.clone();
    for evidence_row in &mut wrong {
        evidence_row.provenance = ExperimentProvenance::M3LocalFidelityE9;
    }
    let substituted = evaluate_matrix(&wrong);
    assert!(!substituted.complete);
    assert!(substituted
        .rows
        .iter()
        .all(|row| matches!(row.status, MatrixRowStatus::Missing)));
}

// Feature: m4-server-core, Task 7.2: Windows .ord spelling/separators and restore op type match colocated client semantics
#[test]
fn m4e2_windows_path_semantics_and_restore_lane_boundary() {
    assert_eq!(
        classify_repository_path(ExperimentPlatform::Windows, br"repo\.ORD\oplog"),
        RepositoryArea::OrdOperationLog
    );
    assert_eq!(
        classify_repository_path(ExperimentPlatform::Linux, br"repo\.ORD\oplog"),
        RepositoryArea::WorkingTree
    );
    assert_eq!(
        M2_RESTORE_OPERATION_TYPE,
        client_land_sync::M2_RESTORE_OPERATION_TYPE
    );

    let mut restore = row(
        ExperimentPlatform::Windows,
        IdeKind::VsCode,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    restore.local_operations.push(LocalOperationObservation {
        lane: LocalOperationLane::ExplicitRestore,
        op_type: M2_RESTORE_OPERATION_TYPE,
        real_transaction: true,
    });
    check_experiment2_row(&restore).expect("explicit type-5 restore remains valid");

    restore.local_operations.push(LocalOperationObservation {
        lane: LocalOperationLane::RemoteLand,
        op_type: M2_RESTORE_OPERATION_TYPE,
        real_transaction: true,
    });
    assert!(matches!(
        check_experiment2_row(&restore),
        Err(Experiment2Error::ForbiddenLocalOperation {
            lane: LocalOperationLane::RemoteLand,
            ..
        })
    ));
}

// Feature: m4-server-core, Task 7.2: exact retry converges while conflicting token reuse cannot become durable success
#[test]
fn m4e2_exact_retry_converges_and_conflict_is_refused() {
    let mut exact = row(
        ExperimentPlatform::Linux,
        IdeKind::JetBrains,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    let mut retry = exact.attempts[0].clone();
    retry.durable = None;
    retry.finality = None;
    retry.results = vec![ClientResult {
        kind: ClientOutcomeKind::TransportFailure,
        exposed: None,
        visible_serial: 18,
    }];
    exact.attempts.push(retry);
    check_experiment2_row(&exact).expect("byte-exact retry converges after transport failure");

    let mut conflict = row(
        ExperimentPlatform::Linux,
        IdeKind::JetBrains,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    conflict.attempts[1].key.token = conflict.attempts[0].key.token;
    assert_eq!(
        check_experiment2_row(&conflict),
        Err(Experiment2Error::ConflictingTokenAccepted)
    );

    conflict.attempts[1].durable = None;
    conflict.attempts[1].finality = None;
    conflict.attempts[1].results = vec![ClientResult {
        kind: ClientOutcomeKind::TokenPayloadMismatch,
        exposed: None,
        visible_serial: 21,
    }];
    check_experiment2_row(&conflict).expect("conflicting reuse is refused without durable success");
}

// Feature: m4-server-core, Task 7.2: premature pre-final success is rejected even when transport delivery later occurs
#[test]
fn m4e2_success_requires_exact_witnessed_finality() {
    let mut premature = row(
        ExperimentPlatform::Windows,
        IdeKind::JetBrains,
        ExperimentTopology::SingleMainDisjointPaths,
    );
    premature.attempts[0].results[0].visible_serial = 19;
    assert_eq!(
        check_experiment2_row(&premature),
        Err(Experiment2Error::PrematureSuccess)
    );
}

// Feature: m4-server-core, Task 7.2: requirement-15.5 target evaluation is exact and does not redefine failures
#[test]
fn m4e2_pass_bar_boundaries_are_exact() {
    let pass = evaluate_pass_bar(PassBarMeasurement {
        median_land_ms_1000_writers: 999,
        bytes_per_signed_action_cap: None,
        signing_time_published: true,
        verification_time_published: true,
        tier1_additional_fetch_basis_points: 999,
        tier2_audit_entries: TIER2_PASS_BAR_ENTRIES,
        tier2_audit_elapsed_ms: TIER2_PASS_BAR_ELAPSED_MS - 1,
    });
    assert!(pass.all_passed);

    let boundary_fail = evaluate_pass_bar(PassBarMeasurement {
        median_land_ms_1000_writers: 1_000,
        bytes_per_signed_action_cap: Some(1),
        signing_time_published: true,
        verification_time_published: true,
        tier1_additional_fetch_basis_points: 1_000,
        tier2_audit_entries: TIER2_PASS_BAR_ENTRIES,
        tier2_audit_elapsed_ms: TIER2_PASS_BAR_ELAPSED_MS,
    });
    assert!(!boundary_fail.all_passed);
    assert_eq!(
        boundary_fail
            .results
            .iter()
            .filter(|result| result.passed)
            .count(),
        2
    );
}
