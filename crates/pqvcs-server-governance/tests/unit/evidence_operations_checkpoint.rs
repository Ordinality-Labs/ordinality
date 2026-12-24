use pqvcs_server_ops::history_horizon::HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION;
use pqvcs_server_ops::profile_promotion::{
    CapabilityProducer, EvidenceKind, ProfilePromotionInput,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    REQUIRED_CRYPTO_PROVIDER, REQUIRED_CRYPTO_PROVIDER_VERSION, REQUIRED_CRYPTO_SYS_VERSION,
    REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES,
};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;

use pqvcs_server_governance::evidence_operations_checkpoint::{
    canonical_unresolved_items_sha256, evaluate_evidence_operations_checkpoint,
    EvidenceCoordinateKind, EvidenceOperationsCheckpointError,
    EvidenceOperationsCheckpointIncomplete, EvidenceOperationsCheckpointInput,
    EvidenceOperationsCheckpointReport, HistoryHorizonCheckpointEvidence,
    HistoryMatrixCheckpointEvidence, IndependentCorpusCheckpointFacts,
    IndependentReaderCheckpointEvidence, MatrixLaneCheckpointEvidence,
    OperationsCheckpointEvidence, OperationsLaneCheckpointFacts, OperationsRetryCheckpointFacts,
    PythonReaderCheckpointFacts, PythonReplayCheckpointFacts, PythonTrustCheckpointFacts,
    UnresolvedItemCheckpointRow, UnresolvedItemsCheckpointRegister,
    EVIDENCE_OPERATIONS_CHECKPOINT_SCHEMA_VERSION, HISTORY_HORIZON_CHECKPOINT_SCHEMA_VERSION,
    HISTORY_MATRIX_CHECKPOINT_SCHEMA_VERSION, INDEPENDENT_READER_EVIDENCE_SCHEMA_VERSION,
    OPERATIONS_CHECKPOINT_EVIDENCE_SCHEMA_VERSION, REQUIRED_CHECKPOINT_TASKS,
    REQUIRED_HORIZON_CASES, REQUIRED_MATRIX_CASES, REQUIRED_MATRIX_CONTRADICTION_ROWS,
    REQUIRED_MATRIX_INCONCLUSIVE_ROWS, REQUIRED_MATRIX_LEGAL_ROWS, REQUIRED_TARGET_PROFILE,
    REQUIRED_UNRESOLVED_ITEM_IDS, UNRESOLVED_ITEMS_REGISTER_SCHEMA_VERSION,
};
use pqvcs_server_ops::profile_promotion::{
    CapabilityDagNode, CapabilityDagSignature, CapabilityOutcome, EvidenceClaim, EvidenceReference,
    EvidenceResolution, ProfileExit, SignedCapabilityDag, StartupTarget, TaskPin,
    CAPABILITY_DAG_SCHEMA_VERSION, PROFILE_PROMOTION_SCHEMA_VERSION,
};

const TASKS: [&str; 10] = [
    "90.1", "90.2", "90.3", "6.4", "6.5", "6.6", "6.11", "6.12", "6.13", "6.14",
];

fn sha(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn static_sha(byte: u8) -> &'static str {
    Box::leak(sha(byte).into_boxed_str())
}

fn task_hash(index: usize) -> &'static str {
    static_sha(0x20_u8.saturating_add(index as u8))
}

fn artifact_hash(index: usize, kind: EvidenceKind) -> &'static str {
    let offset = match kind {
        EvidenceKind::Positive => 0,
        EvidenceKind::IntendedMutant => 1,
        EvidenceKind::OffProfileRefusal => 2,
    };
    static_sha(
        0x40_u8
            .saturating_add((index as u8).saturating_mul(3))
            .saturating_add(offset),
    )
}

fn state_hash(index: usize) -> &'static str {
    static_sha(0x90_u8.saturating_add(index as u8))
}

fn prerequisites(index: usize) -> &'static [&'static str] {
    if index == 0 {
        &[]
    } else {
        Box::leak(vec![TASKS[index - 1]].into_boxed_slice())
    }
}

fn pins() -> Vec<TaskPin<'static>> {
    TASKS
        .iter()
        .enumerate()
        .map(|(index, task)| TaskPin {
            task,
            task_sha256: task_hash(index),
            producer: CapabilityProducer::all()[index],
            prerequisites: prerequisites(index),
        })
        .collect()
}

fn produced(index: usize) -> Vec<EvidenceClaim<'static>> {
    vec![
        EvidenceClaim {
            artifact_sha256: artifact_hash(index, EvidenceKind::Positive),
            kind: EvidenceKind::Positive,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(index, EvidenceKind::IntendedMutant),
            kind: EvidenceKind::IntendedMutant,
        },
        EvidenceClaim {
            artifact_sha256: artifact_hash(index, EvidenceKind::OffProfileRefusal),
            kind: EvidenceKind::OffProfileRefusal,
        },
    ]
}

fn consumes(index: usize) -> Vec<EvidenceReference<'static>> {
    if index == 0 {
        Vec::new()
    } else {
        vec![EvidenceReference {
            task: TASKS[index - 1],
            profile: REQUIRED_TARGET_PROFILE,
            artifact_sha256: artifact_hash(index - 1, EvidenceKind::Positive),
        }]
    }
}

fn dag() -> SignedCapabilityDag<'static> {
    SignedCapabilityDag {
        schema_version: CAPABILITY_DAG_SCHEMA_VERSION,
        dag_sha256: static_sha(0x11),
        task_graph_sha256: static_sha(0x12),
        signature: CapabilityDagSignature {
            signer_identity: "capability-dag-signer",
            signature_sha256: static_sha(0x13),
            signed_dag_sha256: static_sha(0x11),
            verified: true,
            binds_dag: true,
            signer_authorized: true,
        },
        contains_unproduced: false,
        contains_off_outcome: false,
        nodes: TASKS
            .iter()
            .enumerate()
            .map(|(index, task)| CapabilityDagNode {
                task,
                task_sha256: task_hash(index),
                prerequisites: prerequisites(index),
                exits: vec![ProfileExit {
                    profile: REQUIRED_TARGET_PROFILE,
                    outcome: CapabilityOutcome::EvidenceQualified,
                    produced: produced(index),
                    consumes: consumes(index),
                }],
            })
            .collect(),
    }
}

fn resolutions() -> Vec<EvidenceResolution<'static>> {
    let pin_list = pins();
    let mut rows = Vec::new();
    for (index, task) in TASKS.iter().enumerate() {
        for kind in [
            EvidenceKind::Positive,
            EvidenceKind::IntendedMutant,
            EvidenceKind::OffProfileRefusal,
        ] {
            rows.push(EvidenceResolution {
                task,
                profile: REQUIRED_TARGET_PROFILE,
                kind,
                artifact_sha256: artifact_hash(index, kind),
                recomputed_sha256: artifact_hash(index, kind),
                bound_task_sha256: task_hash(index),
                producer: pin_list[index].producer,
                positive_cases: if kind == EvidenceKind::Positive { 1 } else { 0 },
                refusal_detected: kind != EvidenceKind::Positive,
                exact_error_code: if kind == EvidenceKind::Positive {
                    None
                } else {
                    Some("ERR_TEST_EXACT")
                },
                exact_error_position: if kind == EvidenceKind::Positive {
                    None
                } else {
                    Some(1)
                },
                state_before_sha256: if kind == EvidenceKind::Positive {
                    None
                } else {
                    Some(state_hash(index))
                },
                state_after_sha256: if kind == EvidenceKind::Positive {
                    None
                } else {
                    Some(state_hash(index))
                },
                attempted_profile: if kind == EvidenceKind::OffProfileRefusal {
                    Some("test")
                } else {
                    None
                },
            });
        }
    }
    rows
}

fn capability_input() -> ProfilePromotionInput<'static> {
    ProfilePromotionInput {
        schema_version: PROFILE_PROMOTION_SCHEMA_VERSION,
        expected_task_graph_sha256: static_sha(0x12),
        target: StartupTarget {
            capability: "evidence-operations",
            profile: REQUIRED_TARGET_PROFILE,
            root_tasks: &REQUIRED_CHECKPOINT_TASKS,
        },
        dag: dag(),
        task_pins: Box::leak(pins().into_boxed_slice()),
        evidence_resolutions: Box::leak(resolutions().into_boxed_slice()),
    }
}

fn matrix_lane(fill: u8) -> MatrixLaneCheckpointEvidence<'static> {
    MatrixLaneCheckpointEvidence {
        artifact_sha256: static_sha(fill),
        report_sha256: static_sha(fill.saturating_add(1)),
        fixture_sha256: static_sha(0xe0),
        cases: REQUIRED_MATRIX_CASES,
        legal_rows: REQUIRED_MATRIX_LEGAL_ROWS,
        contradiction_rows: REQUIRED_MATRIX_CONTRADICTION_ROWS,
        inconclusive_rows: REQUIRED_MATRIX_INCONCLUSIVE_ROWS,
        exact_linux_fixture: true,
        independent_checker: true,
        real_process: true,
        real_filesystem: true,
        bounded_witness_present: true,
        seed_versions_archived: true,
    }
}

fn unresolved_items() -> Vec<UnresolvedItemCheckpointRow<'static>> {
    REQUIRED_UNRESOLVED_ITEM_IDS
        .into_iter()
        .enumerate()
        .map(|(index, id)| UnresolvedItemCheckpointRow {
            id,
            owner: "evidence-owner",
            gate: "final-evidence-gate",
            evidence_sha256: static_sha(0xf1_u8.saturating_add(index as u8)),
            founder_dependency: "none",
            closing_evidence: "named-independent-evidence-artifact",
            invalidation_rule: "any host or hash change invalidates the closure evidence",
            coordinate_kind: match index {
                0 => EvidenceCoordinateKind::RepositoryCommitPath,
                1 => EvidenceCoordinateKind::GeneratedReplacement,
                2 => EvidenceCoordinateKind::ImmutableObject,
                _ => EvidenceCoordinateKind::UnavailableOriginal,
            },
            replacement_reproducible: true,
            explicit_status: true,
        })
        .collect()
}

fn input() -> EvidenceOperationsCheckpointInput<'static> {
    let capability = capability_input();
    let artifact = |task| {
        capability
            .evidence_resolutions
            .iter()
            .find(|resolution| {
                resolution.task == task
                    && resolution.profile == REQUIRED_TARGET_PROFILE
                    && resolution.kind == EvidenceKind::Positive
            })
            .unwrap()
            .artifact_sha256
    };
    EvidenceOperationsCheckpointInput {
        schema_version: EVIDENCE_OPERATIONS_CHECKPOINT_SCHEMA_VERSION,
        capability_dag: capability,
        independent_reader: IndependentReaderCheckpointEvidence {
            schema_version: INDEPENDENT_READER_EVIDENCE_SCHEMA_VERSION,
            standalone_format_sha256: static_sha(0xa0),
            registry_sha256: static_sha(0xa1),
            vector_manifest_sha256: static_sha(0xa2),
            reader: PythonReaderCheckpointFacts {
                artifact_sha256: artifact("6.4"),
                positive_decode_cases: 35,
                negative_position_cases: 7,
                covered_record_types: m4_decoder_corpus().unwrap().targets().count() as u64,
                byte_for_byte_reencode: true,
                production_parser_reuse_absent: true,
            },
            trust: PythonTrustCheckpointFacts {
                artifact_sha256: artifact("6.5"),
                primitive_provider: REQUIRED_CRYPTO_PROVIDER,
                primitive_provider_version: REQUIRED_CRYPTO_PROVIDER_VERSION,
                primitive_sys_version: REQUIRED_CRYPTO_SYS_VERSION,
                provider_boundary_sha256: static_sha(0xa3),
                verified_positive_reports: 4,
                invalid_signature_mutants: 3,
                missing_agreement_unverified: true,
                byte_equality_rejected: true,
                refusal_mutation_free: true,
            },
            replay: PythonReplayCheckpointFacts {
                artifact_sha256: artifact("6.6"),
                positive_prefix_cases: 4,
                negative_position_cases: 3,
                identity_role_cases: 2,
                merge_cases: 2,
                redaction_cases: 2,
            },
            corpus: IndependentCorpusCheckpointFacts {
                generator_script: REQUIRED_GENERATOR_SCRIPT,
                input_manifest_sha256: static_sha(0xa4),
                output_corpus_sha256: static_sha(0xa5),
                mutation_manifest_sha256: static_sha(0xa6),
                exact_command_sha256: static_sha(0xa7),
                key_references_sha256: static_sha(0xa8),
                positive_cases: 48,
                negative_cases: 32,
                vector_families: REQUIRED_VECTOR_FAMILIES.len(),
                selected_header: "native-a",
                registry_manifest_validated: true,
                generator_independence_verified: true,
                mutation_manifest_complete: true,
                byte_lengths_complete: true,
                error_positions_complete: true,
                independent_polarity_check: true,
                local_equivalence_classes_complete: true,
                release_closure_equivalence_complete: true,
            },
        },
        operations: OperationsCheckpointEvidence {
            schema_version: OPERATIONS_CHECKPOINT_EVIDENCE_SCHEMA_VERSION,
            artifact_sha256: artifact("6.12"),
            restore: OperationsLaneCheckpointFacts {
                preflight_read_only: true,
                dry_run_isolated: true,
                dry_run_live_mutations: 0,
                dry_run_scratch_mutations: 2,
                execute_after_certain_floor: true,
                exact_floor_binding: true,
                plan_digest_match: true,
                output_matches_dry_run: true,
            },
            export: OperationsLaneCheckpointFacts {
                preflight_read_only: true,
                dry_run_isolated: true,
                dry_run_live_mutations: 0,
                dry_run_scratch_mutations: 1,
                execute_after_certain_floor: true,
                exact_floor_binding: true,
                plan_digest_match: true,
                output_matches_dry_run: true,
            },
            retry: OperationsRetryCheckpointFacts {
                max_attempts: 3,
                observed_attempts: 3,
                observed_delays_ms: vec![100, 200],
                terminal_error_code: "ERR_OPERATIONS_QUORUM_UNREACHABLE",
                mutations_after_exhaustion: 0,
            },
            uncertain_floor_error_code: "ERR_FLOOR_ROLLBACK_UNCERTAIN",
            uncertain_floor_zero_writes: true,
            dry_run_mismatch_error_code: "ERR_OPERATIONS_DRY_RUN_MISMATCH",
            mismatch_blocked_execute: true,
            mismatch_zero_live_writes: true,
        },
        history_matrix: HistoryMatrixCheckpointEvidence {
            schema_version: HISTORY_MATRIX_CHECKPOINT_SCHEMA_VERSION,
            linux: matrix_lane(0xb0),
            windows: MatrixLaneCheckpointEvidence {
                artifact_sha256: artifact("6.14"),
                ..matrix_lane(0xc0)
            },
            linux_fixture_parity_only: true,
            dm_flakey_substituted: false,
        },
        history_horizon: HistoryHorizonCheckpointEvidence {
            schema_version: HISTORY_HORIZON_CHECKPOINT_SCHEMA_VERSION,
            artifact_sha256: artifact("6.13"),
            execution_schema_version: HISTORY_HORIZON_EXECUTION_SCHEMA_VERSION,
            cases: REQUIRED_HORIZON_CASES,
            alarm_before_cap: true,
            reserve_settlement_exact: true,
            journal_refusal_code: "ERR_HISTORY_HORIZON_REACHED",
            cold_export_digest_match: true,
            monitor_overflow_mutation_free: true,
            intended_mutants_detected: true,
            refusal_state_unchanged: true,
        },
        unresolved_items: UnresolvedItemsCheckpointRegister {
            schema_version: UNRESOLVED_ITEMS_REGISTER_SCHEMA_VERSION,
            register_sha256: Box::leak(
                canonical_unresolved_items_sha256(&unresolved_items()).into_boxed_str(),
            ),
            review_artifact_sha256: static_sha(0xf2),
            independently_reviewed: true,
            items: Box::leak(unresolved_items().into_boxed_slice()),
        },
    }
}

fn failure(
    result: Result<EvidenceOperationsCheckpointReport, EvidenceOperationsCheckpointError>,
) -> EvidenceOperationsCheckpointIncomplete {
    match result {
        Err(EvidenceOperationsCheckpointError::Incomplete(report)) => *report,
        Ok(report) => panic!("unexpected checkpoint success: {report:?}"),
    }
}

#[test]
fn positive_complete_checkpoint_composes_without_production_enablement() {
    let report = evaluate_evidence_operations_checkpoint(&input()).unwrap();
    assert_eq!(report.verified_tasks, TASKS.len());
    assert_eq!(report.dag_evidence_artifacts, TASKS.len() * 3);
    assert_eq!(report.consumed_edges, TASKS.len() - 1);
    assert_eq!(report.vector_families, REQUIRED_VECTOR_FAMILIES.len());
    assert_eq!(report.operations_lanes, 2);
    assert_eq!(report.matrix_cases_per_lane, REQUIRED_MATRIX_CASES);
    assert_eq!(report.history_horizon_cases, REQUIRED_HORIZON_CASES);
    assert_eq!(report.unresolved_items, 4);
}

#[test]
fn wrong_schema_and_capability_root_shape_fail_closed() {
    let mut changed = input();
    changed.schema_version = "wrong";
    changed.capability_dag.target.profile = "test";
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report.wrong_schema_version);
    assert!(report
        .capability_failures
        .iter()
        .any(|failure| failure.contains("target.profile")));
}

#[test]
fn missing_producer_and_direct_task_evidence_are_reported() {
    let mut changed = input();
    let mut pins = changed.capability_dag.task_pins.to_vec();
    pins.retain(|pin| pin.producer != CapabilityProducer::ClosedRunConsumption);
    changed.capability_dag.task_pins = Box::leak(pins.into_boxed_slice());
    let mut resolutions = changed.capability_dag.evidence_resolutions.to_vec();
    resolutions.retain(|resolution| {
        !(resolution.task == "6.12" && resolution.kind == EvidenceKind::Positive)
    });
    changed.capability_dag.evidence_resolutions = Box::leak(resolutions.into_boxed_slice());
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report
        .missing_producers
        .iter()
        .any(|failure| failure.contains("closed-run-consumption")));
    assert!(report
        .missing_direct_task_evidence
        .iter()
        .any(|failure| failure.contains("task=6.12") && failure.contains("positive")));
    assert!(!report.capability_failures.is_empty());
}

#[test]
fn independent_reader_mutants_fail_exactly() {
    let mut changed = input();
    changed
        .independent_reader
        .reader
        .production_parser_reuse_absent = false;
    changed.independent_reader.trust.byte_equality_rejected = false;
    changed.independent_reader.trust.primitive_provider = "not-aws-lc";
    changed.independent_reader.corpus.selected_header = "native-b";
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report
        .invalid_independent_reader
        .iter()
        .any(|failure| failure.contains("production parser reuse")));
    assert!(report
        .invalid_independent_reader
        .iter()
        .any(|failure| failure.contains("byte equality")));
    assert!(report
        .invalid_independent_reader
        .iter()
        .any(|failure| failure.contains("native-b")));
    assert!(report
        .invalid_independent_reader
        .iter()
        .any(|failure| failure.contains("differs from approved")));
}

#[test]
fn operations_mutants_fail_exactly() {
    let mut changed = input();
    changed.operations.restore.dry_run_live_mutations = 1;
    changed.operations.retry.observed_attempts = 2;
    changed.operations.uncertain_floor_zero_writes = false;
    changed.operations.dry_run_mismatch_error_code = "ERR_OTHER";
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report
        .invalid_operations
        .iter()
        .any(|failure| failure.contains("dry-run-live-mutations=1")));
    assert!(report
        .invalid_operations
        .iter()
        .any(|failure| failure.contains("attempts/delays")));
    assert!(report
        .invalid_operations
        .iter()
        .any(|failure| failure.contains("uncertain floor")));
    assert!(report
        .invalid_operations
        .iter()
        .any(|failure| failure.contains("ERR_OTHER")));
}

#[test]
fn copied_linux_windows_matrix_and_substitution_fail() {
    let mut changed = input();
    changed.history_matrix.windows.artifact_sha256 = changed.history_matrix.linux.artifact_sha256;
    changed.history_matrix.dm_flakey_substituted = true;
    changed.history_matrix.windows.real_process = false;
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report
        .invalid_history_matrix
        .iter()
        .any(|failure| failure.contains("copied artifacts")));
    assert!(report
        .invalid_history_matrix
        .iter()
        .any(|failure| failure.contains("dm-flakey")));
    assert!(report
        .invalid_history_matrix
        .iter()
        .any(|failure| failure.contains("real operating-system process")));
}

#[test]
fn horizon_and_unresolved_register_mutants_fail() {
    let mut changed = input();
    changed.history_horizon.cases = 7;
    changed.history_horizon.journal_refusal_code = "ERR_OTHER";
    let row = UnresolvedItemCheckpointRow {
        coordinate_kind: EvidenceCoordinateKind::LiveMutableReference,
        explicit_status: false,
        ..changed.unresolved_items.items[0].clone()
    };
    changed.unresolved_items.items = Box::leak(vec![row].into_boxed_slice());
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report
        .invalid_history_horizon
        .iter()
        .any(|failure| failure.contains("cases=7")));
    assert!(report
        .invalid_history_horizon
        .iter()
        .any(|failure| failure.contains("ERR_OTHER")));
    assert!(report
        .invalid_unresolved_items
        .iter()
        .any(|failure| failure.contains("mutable")));
    assert!(report
        .invalid_unresolved_items
        .iter()
        .any(|failure| failure.contains("explicit status")));
    assert!(report
        .invalid_unresolved_items
        .iter()
        .any(|failure| failure.contains("register hash")));
}

#[test]
fn typed_artifacts_must_be_the_dag_positive_artifacts() {
    let mut changed = input();
    changed.operations.artifact_sha256 = static_sha(0xdd);
    let report = failure(evaluate_evidence_operations_checkpoint(&changed));
    assert!(report
        .cross_binding_failures
        .iter()
        .any(|failure| failure.contains("task=6.12")));
}
