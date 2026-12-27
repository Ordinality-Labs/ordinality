use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_ops_workflows::operations_automation::CertainFloor;
use pqvcs_server_proofs_witness::witness_intake_reconciliation::ProtectedWriteRefusal;

use pqvcs_server_hosted_lifecycle::operations_guide::{
    qualify_operations_guide, ArchiveWalkthroughFacts, FloorPreservation, OperationsGuideCase,
    OperationsGuideCaseFact, OperationsGuideError, OperationsGuideExecution,
    OperationsGuideIncomplete, OperationsGuideObservation, OperationsGuideReport,
    OPERATIONS_GUIDE_EXECUTION_SCHEMA_VERSION, OPERATIONS_GUIDE_SCHEMA_VERSION,
    REQUIRED_ARCHIVE_PREIMAGE_ITEMS, REQUIRED_ARCHIVE_SECTIONS, REQUIRED_RESTORE_OBJECTS,
    REQUIRED_RESTORE_RECEIPTS, REQUIRED_RETRY_BASE_MS, REQUIRED_RETRY_CAP_MS,
    REQUIRED_RETRY_MAX_ATTEMPTS, REQUIRED_WITNESS_INTERSECTION, REQUIRED_WITNESS_OPERATORS,
};
use pqvcs_server_ops_core::group_boundary::Tuple;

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
    let OperationsGuideObservation::ArchiveWalkthrough(archive) = &mut facts[3].observation else {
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
    let guide = include_str!("../../../../docs/m4/operations-guide.md");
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
