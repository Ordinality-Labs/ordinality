//! Integration evidence tests for the M4 task-7.5 independent acceptance checker.

use pqvcs_server_qualification::conformance_index::{
    FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256, FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    IndependentProducer, VectorFamilyCoverage, REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES,
    SELECTED_HEADER,
};
use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};
use pqvcs_server_qualification::independent_acceptance::{
    evaluate_independent_acceptance, CorpusAcceptance, DesignChangeEvidence, GuidePublication,
    HeaderCoverage, IndependentAcceptanceError, IndependentAcceptancePacket, ModelReviewImpact,
    NativeHeaderRole, PlatformAcceptanceRun, PrerequisiteEvidence, PublisherFacts,
    ReleaseAbstention, ReopenAction, RequirementCoverage, TestDossier, ACCEPTANCE_PACKET_SCHEMA,
    CORPUS_ACCEPTANCE_SCHEMA, DESIGN_CHANGE_SCHEMA, GUIDE_PUBLICATION_SCHEMA, PLATFORM_RUN_SCHEMA,
    PRIVATE_DISTRIBUTION, PUBLICATION_RIGHTS_NONE_IMPLIED, PUBLIC_RELEASE_ACTION_NONE,
    RELEASE_ABSTENTION_SCHEMA, REQUIRED_AUDIENCE, REQUIRED_GUIDE_SECTIONS,
    REQUIRED_IMPACT_ARTIFACTS, REQUIRED_PREREQUISITE_TASKS, REQUIRED_REQUIREMENTS,
    TEST_DOSSIER_SCHEMA,
};

const A40: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B40: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const A64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B64: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C64: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const D64: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const E64: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const F64: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const ZERO64: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ONE64: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const TWO64: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const THREE64: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const FOUR64: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const FIVE64: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const SIX64: &str = "6666666666666666666666666666666666666666666666666666666666666666";
const SEVEN64: &str = "7777777777777777777777777777777777777777777777777777777777777777";
const EIGHT64: &str = "8888888888888888888888888888888888888888888888888888888888888888";
const NINE64: &str = "9999999999999999999999999999999999999999999999999999999999999999";

fn freeze() -> FreezeTree<'static> {
    FreezeTree {
        commit: A40,
        tree: B40,
    }
}

fn publisher(identity: &'static str) -> PublisherFacts<'static> {
    PublisherFacts {
        identity,
        key_id_sha256: ZERO64,
        human_verified: true,
        independence_verified: true,
    }
}

fn producer() -> IndependentProducer<'static> {
    IndependentProducer {
        identity: FD15_GENERATOR_IDENTITY,
        version: FD15_GENERATOR_VERSION,
        implementation_sha256: FD15_GENERATOR_SHA256,
        input_manifest_sha256: FD15_INPUTS_SHA256,
        independence_verified: true,
        no_production_parser_reuse_verified: true,
        no_production_encoder_reuse_verified: true,
    }
}

fn vector_families() -> Vec<VectorFamilyCoverage<'static>> {
    REQUIRED_VECTOR_FAMILIES
        .iter()
        .enumerate()
        .map(|(index, family)| VectorFamilyCoverage {
            family,
            positive_cases: 2,
            negative_cases: 3,
            single_field_mutations: 2,
            valid_prefix_truncations: 1,
            artifact_sha256: match index % 4 {
                0 => ONE64,
                1 => TWO64,
                2 => THREE64,
                _ => FOUR64,
            },
        })
        .collect()
}

fn corpus() -> CorpusAcceptance<'static> {
    CorpusAcceptance {
        schema_version: CORPUS_ACCEPTANCE_SCHEMA,
        freeze: freeze(),
        artifact_sha256: A64,
        conformance_manifest_sha256: B64,
        registry_validation_sha256: C64,
        corpus_sha256: D64,
        mutation_manifest_sha256: E64,
        exact_command_sha256: NINE64,
        key_references_sha256: EIGHT64,
        polarity_check_sha256: F64,
        df09_report_sha256: ZERO64,
        generator_script: REQUIRED_GENERATOR_SCRIPT,
        selected_header: SELECTED_HEADER,
        producer: producer(),
        positive_cases: 24,
        negative_cases: 36,
        mutation_manifest_rows: 36,
        registry_rows: pqvcs_server_qualification::conformance_index::m4_conformance_manifest()
            .expect("registry compiles")
            .rows()
            .count(),
        supported_tags: pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus()
            .expect("decoder corpus compiles")
            .targets()
            .count(),
        vector_families: vector_families(),
        registry_manifest_validated: true,
        mutation_manifest_complete: true,
        byte_lengths_complete: true,
        error_positions_complete: true,
        independent_polarity_check: true,
        header_rows: NativeHeaderRole::all()
            .into_iter()
            .map(|role| HeaderCoverage {
                role,
                positive_cases: 2,
                negative_cases: 2,
                cross_role_refusals: 1,
                crc_cases: 1,
                artifact_sha256: if role == NativeHeaderRole::NativeA {
                    FIVE64
                } else {
                    SIX64
                },
            })
            .collect(),
        df09_verified: true,
    }
}

fn dossier() -> TestDossier<'static> {
    TestDossier {
        schema_version: TEST_DOSSIER_SCHEMA,
        freeze: freeze(),
        artifact_sha256: SEVEN64,
        publisher: publisher("independent-test-dossier-author"),
        audience: REQUIRED_AUDIENCE,
        distribution: PRIVATE_DISTRIBUTION,
        immutable_artifact_verified: true,
        exact_scope_verified: true,
        requirements: REQUIRED_REQUIREMENTS
            .iter()
            .enumerate()
            .map(|(index, requirement)| RequirementCoverage {
                requirement,
                positive_cases: 2,
                intended_mutant_cases: 1,
                exact_error_positions: 1,
                unchanged_state_checks: 1,
                artifact_sha256: if index % 2 == 0 { EIGHT64 } else { NINE64 },
            })
            .collect(),
    }
}

fn prerequisites() -> Vec<PrerequisiteEvidence<'static>> {
    REQUIRED_PREREQUISITE_TASKS
        .iter()
        .map(|task| PrerequisiteEvidence {
            task,
            freeze: freeze(),
            artifact_sha256: A64,
            permit_or_report_sha256: B64,
            positive_cases: 2,
            intended_mutant_cases: 1,
            exact_error_positions: 1,
            unchanged_state_verified: true,
        })
        .collect()
}

fn platform_run(platform: HostPlatform, artifact: &'static str) -> PlatformAcceptanceRun<'static> {
    PlatformAcceptanceRun {
        schema_version: PLATFORM_RUN_SCHEMA,
        freeze: freeze(),
        platform,
        artifact_sha256: artifact,
        guide_sha256: C64,
        dossier_sha256: SEVEN64,
        corpus_sha256: D64,
        runner: publisher(match platform {
            HostPlatform::Linux => "linux-independent-runner",
            HostPlatform::Windows => "windows-independent-runner",
        }),
        positive_cases: 6,
        intended_mutant_cases: 3,
        exact_error_positions: 3,
        unchanged_state_checks: 3,
        list_execute_compare_exact: true,
        production_adapter_absent_verified: true,
    }
}

fn impact_rows(action: ReopenAction) -> Vec<ModelReviewImpact<'static>> {
    REQUIRED_IMPACT_ARTIFACTS
        .iter()
        .map(|artifact| ModelReviewImpact {
            artifact,
            affected: action != ReopenAction::NotAffected && *artifact == "M-ORD",
            action: if *artifact == "M-ORD" {
                action
            } else {
                ReopenAction::NotAffected
            },
            artifact_sha256: C64,
            evidence_sha256: D64,
            reviewer: publisher("design-impact-reviewer"),
        })
        .collect()
}

fn design_change(changed: bool) -> DesignChangeEvidence<'static> {
    let current = if changed { E64 } else { C64 };
    DesignChangeEvidence {
        schema_version: DESIGN_CHANGE_SCHEMA,
        freeze: freeze(),
        approved_requirements_sha256: C64,
        approved_design_sha256: C64,
        approved_tasks_sha256: C64,
        current_requirements_sha256: C64,
        current_design_sha256: current,
        current_tasks_sha256: C64,
        impact_assessment_sha256: F64,
        design_changed: changed,
        impact_rows: impact_rows(if changed {
            ReopenAction::Reopened
        } else {
            ReopenAction::NotAffected
        }),
        unchanged_scope_verified: !changed,
        stale_evidence_invalidated: changed,
    }
}

fn valid_packet(changed: bool) -> IndependentAcceptancePacket<'static> {
    IndependentAcceptancePacket {
        schema_version: ACCEPTANCE_PACKET_SCHEMA,
        freeze: freeze(),
        evidence_manifest_sha256: ONE64,
        guide: GuidePublication {
            schema_version: GUIDE_PUBLICATION_SCHEMA,
            freeze: freeze(),
            artifact_sha256: C64,
            publisher: publisher("independent-acceptance-publisher"),
            audience: REQUIRED_AUDIENCE,
            distribution: PRIVATE_DISTRIBUTION,
            sections: REQUIRED_GUIDE_SECTIONS.to_vec(),
            immutable_artifact_verified: true,
            exact_scope_verified: true,
            no_public_release_action_verified: true,
        },
        dossier: dossier(),
        corpus: corpus(),
        prerequisites: prerequisites(),
        platforms: vec![
            platform_run(HostPlatform::Linux, TWO64),
            platform_run(HostPlatform::Windows, THREE64),
        ],
        design_change: design_change(changed),
        release_abstention: ReleaseAbstention {
            schema_version: RELEASE_ABSTENTION_SCHEMA,
            freeze: freeze(),
            artifact_sha256: FOUR64,
            publication_rights: PUBLICATION_RIGHTS_NONE_IMPLIED,
            distribution: PRIVATE_DISTRIBUTION,
            public_release_action: PUBLIC_RELEASE_ACTION_NONE,
            public_artifact_count: 0,
            no_public_release_action_verified: true,
            release_gate_not_invoked_verified: true,
        },
    }
}

fn incomplete(
    packet: &IndependentAcceptancePacket<'_>,
) -> pqvcs_server_qualification::independent_acceptance::IndependentAcceptanceIncomplete {
    match evaluate_independent_acceptance(freeze(), packet) {
        Err(IndependentAcceptanceError::Incomplete(report)) => *report,
        Ok(_) => panic!("independent acceptance mutant unexpectedly verified"),
    }
}

#[test]
fn complete_private_acceptance_closes_without_public_release() {
    let report = evaluate_independent_acceptance(freeze(), &valid_packet(false))
        .expect("complete private acceptance packet");
    assert_eq!(report.requirements, 6);
    assert_eq!(report.prerequisite_tasks, 5);
    assert_eq!(report.vector_families, 12);
    assert_eq!(report.positive_cases, 24);
    assert_eq!(report.negative_cases, 36);
    assert_eq!(report.mutant_cases, 6);
    assert_eq!(report.platform_runs, 2);
    assert_eq!(report.reopened_items, 0);
}

#[test]
fn changed_design_requires_reopened_affected_model_or_review() {
    let report = evaluate_independent_acceptance(freeze(), &valid_packet(true))
        .expect("changed design packet with reopened M-ORD");
    assert_eq!(report.reopened_items, 1);

    let mut packet = valid_packet(true);
    packet.design_change.impact_rows[1].action = ReopenAction::NotAffected;
    let report = incomplete(&packet);
    assert!(report
        .design_change_failures
        .iter()
        .any(|failure| failure.contains("affected artifact was not reopened")));
}

#[test]
fn missing_requirement_row_refuses_with_closed_set_positions() {
    let mut packet = valid_packet(false);
    packet
        .dossier
        .requirements
        .retain(|row| row.requirement != "16.5");
    let report = incomplete(&packet);
    assert_eq!(report.missing_requirements, vec!["16.5"]);
    assert!(report.any());
}

#[test]
fn wrong_platform_artifact_binding_refuses() {
    let mut packet = valid_packet(false);
    packet.platforms[0].corpus_sha256 = A64;
    let report = incomplete(&packet);
    assert!(report
        .platform_failures
        .iter()
        .any(|failure| failure.contains("corpus digest mismatch")));
}

#[test]
fn any_public_release_action_refuses_fail_closed() {
    let mut packet = valid_packet(false);
    packet.release_abstention.public_release_action = "candidate-published";
    let report = incomplete(&packet);
    assert!(report
        .release_abstention_failures
        .iter()
        .any(|failure| failure.contains("public release action")));
}

#[test]
fn hollow_mutant_position_coverage_refuses() {
    let mut packet = valid_packet(false);
    packet.dossier.requirements[0].exact_error_positions = 0;
    let report = incomplete(&packet);
    assert!(report
        .dossier_failures
        .iter()
        .any(|failure| failure.contains("exact error positions")));
}

#[test]
fn public_dossier_distribution_refuses_private_acceptance() {
    let mut packet = valid_packet(false);
    packet.dossier.distribution = "public";
    let report = incomplete(&packet);
    assert!(report
        .dossier_failures
        .iter()
        .any(|failure| failure.contains("distribution is not private")));
}

#[test]
fn wrong_prerequisite_freeze_refuses_exact_scope() {
    let mut packet = valid_packet(false);
    packet.prerequisites[0].freeze.tree = A40;
    let report = incomplete(&packet);
    assert!(report
        .freeze_mismatches
        .iter()
        .any(|mismatch| mismatch == "prerequisites.6.11"));
}

#[test]
fn incomplete_corpus_error_positions_refuse() {
    let mut packet = valid_packet(false);
    packet.corpus.error_positions_complete = false;
    let report = incomplete(&packet);
    assert!(report
        .corpus_failures
        .iter()
        .any(|failure| failure.contains("exact error positions incomplete")));
}

#[test]
fn unchanged_design_cannot_carry_an_affected_reopen_row() {
    let mut packet = valid_packet(false);
    packet.design_change.impact_rows[1].affected = true;
    packet.design_change.impact_rows[1].action = ReopenAction::Reopened;
    let report = incomplete(&packet);
    assert!(report
        .design_change_failures
        .iter()
        .any(|failure| failure.contains("despite unchanged design/spec hashes")));
}
