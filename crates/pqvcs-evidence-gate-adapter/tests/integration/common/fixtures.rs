#![allow(dead_code)]

use super::{freeze, sha};

use pqvcs_server_qualification::conformance_index::{
    m4_conformance_manifest, FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256,
    FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    REQUIRED_GENERATOR_SCRIPT, REQUIRED_VECTOR_FAMILIES, SELECTED_HEADER,
};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;
use pqvcs_server_qualification::e5_test_inventory::m4_e5_test_inventory;
use pqvcs_server_qualification::evidence_gate::SelectorLane;
use pqvcs_server_qualification::independent_acceptance::{
    ACCEPTANCE_PACKET_SCHEMA, CORPUS_ACCEPTANCE_SCHEMA, DESIGN_CHANGE_SCHEMA,
    GUIDE_PUBLICATION_SCHEMA, PLATFORM_RUN_SCHEMA, PRIVATE_DISTRIBUTION,
    PUBLICATION_RIGHTS_NONE_IMPLIED, PUBLIC_RELEASE_ACTION_NONE, RELEASE_ABSTENTION_SCHEMA,
    REQUIRED_AUDIENCE, REQUIRED_GUIDE_SECTIONS, REQUIRED_IMPACT_ARTIFACTS,
    REQUIRED_PREREQUISITE_TASKS, REQUIRED_REQUIREMENTS, TEST_DOSSIER_SCHEMA,
};
use pqvcs_server_qualification::m4_experiment2::NH13_SPAN_NAMES;
use pqvcs_server_qualification::m5_handoff::{
    DF07_TIMING_RUN_SCHEMA, EXPERIMENT1_ACTIONS_PER_CONFIG, EXPERIMENT1_BATCH_SIZE,
    EXPERIMENT1_CHANGE_SIZES, EXPERIMENT1_WRITERS, HOT_MAIN_END_TO_END_SPAN,
    M5_HANDOFF_PACKET_SCHEMA, TIME_TO_FIRST_SAVED_CHANGE_SPAN,
};
use pqvcs_server_qualification::verifier_admission_checkpoint::{
    verifier_admission_case_inventory, EXACT_PASS, INVENTORY_SCHEMA_VERSION, PACKET_SCHEMA_VERSION,
};
use serde_json::{json, Value};

pub fn evidence_gate_platform_packet(platform: &str) -> Value {
    let sha_a = sha('a');
    let lanes = SelectorLane::all()
        .into_iter()
        .map(|lane| {
            json!({
                "lane": lane.id(),
                "listed": 3,
                "executed": 3,
                "passed": 3,
                "comparison": "exact-pass",
                "artifact_sha256": sha_a
            })
        })
        .collect::<Vec<_>>();
    let fuzz = m4_decoder_corpus()
        .unwrap()
        .targets()
        .map(|(_, target)| {
            json!({
                "target": target.fuzz_target,
                "compiled": true,
                "smoke_cases": 1,
                "artifact_sha256": sha_a
            })
        })
        .collect::<Vec<_>>();
    let mut outcomes = Vec::new();
    for (_, feature) in m4_e5_test_inventory().unwrap().features() {
        for case in &feature.cases {
            if case.polarity.counts_mutant() {
                outcomes.push(json!({
                    "case_id": format!("{}/{}", feature.feature, case.case),
                    "detected": true,
                    "artifact_sha256": sha_a
                }));
            }
        }
    }
    json!({
        "schema_version": "m4-evidence-gate-platform/v1",
        "platform": platform,
        "freeze": freeze(),
        "lanes": lanes,
        "fault_feature_lint": {
            "command": "cargo clippy --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings",
            "exit_code": 0,
            "artifact_sha256": sha_a
        },
        "production_negative_capability": {
            "feature_refusals": 1,
            "startup_refusals": 1,
            "artifact_sha256": sha_a
        },
        "fuzz_targets": fuzz,
        "mutation_archive": {
            "schema_version": "m4-mutation-outcomes/v1",
            "archive_sha256": sha_a,
            "outcomes": outcomes
        }
    })
}

pub fn verifier_admission_valid_packet() -> Value {
    let positive = || {
        json!({
            "selector": "checkpoint::positive",
            "platform": "linux",
            "comparison": EXACT_PASS,
            "assertions": 3,
            "artifact_sha256": sha('a')
        })
    };
    let mutant = |id: &str| {
        json!({
            "mutant_id": id,
            "selector": "checkpoint::intended_mutant",
            "platform": "linux",
            "detected": true,
            "expected_error": "ERR_INTENDED_MUTANT",
            "actual_error": "ERR_INTENDED_MUTANT",
            "expected_position": 17,
            "actual_position": 17,
            "durable_state_before_sha256": sha('b'),
            "durable_state_after_sha256": sha('b'),
            "artifact_sha256": sha('c')
        })
    };
    let comparison = || {
        json!({
            "linux_artifact_sha256": sha('a'),
            "windows_artifact_sha256": sha('d'),
            "linux_output_sha256": sha('e'),
            "windows_output_sha256": sha('e'),
            "comparison": EXACT_PASS
        })
    };
    let cases = verifier_admission_case_inventory()
        .iter()
        .map(|spec| {
            let mutants = spec
                .mutant_cases
                .iter()
                .map(|id| mutant(id))
                .collect::<Vec<_>>();
            let mut row = json!({
                "case_id": spec.case_id,
                "positive": positive(),
                "mutants": mutants
            });
            if spec.requires_cross_platform_comparison {
                row["cross_platform_comparison"] = comparison();
            }
            row
        })
        .collect::<Vec<_>>();
    json!({
        "schema_version": PACKET_SCHEMA_VERSION,
        "inventory_schema_version": INVENTORY_SCHEMA_VERSION,
        "freeze": freeze(),
        "cases": cases
    })
}

pub fn m5_handoff_valid_packet() -> Value {
    let pins = |output: char| {
        json!({
            "host_fingerprint_sha256": sha('0'),
            "environment_sha256": sha('1'),
            "input_sha256": sha('2'),
            "executable_sha256": sha('3'),
            "dependency_sha256": sha('4'),
            "command_trace_sha256": sha('5'),
            "output_artifact_sha256": sha(output),
        })
    };
    let distribution = |span: &str, median_ns: u64, censored: u64| {
        json!({
            "span": span,
            "sample_count": 100 - censored,
            "censored_count": censored,
            "denominator": 100,
            "min_ns": 1,
            "median_ns": median_ns,
            "p95_ns": median_ns + 10,
            "p99_ns": median_ns + 20,
            "max_ns": median_ns + 30,
            "samples_artifact_sha256": sha('6'),
        })
    };
    let spans = |workload: &str| {
        let mut rows: Vec<Value> = NH13_SPAN_NAMES
            .iter()
            .map(|span| {
                distribution(
                    span,
                    100,
                    u64::from(*span == "independent_witnessed_coverage"),
                )
            })
            .collect();
        if workload == "time-to-first-saved-change" {
            rows.push(distribution(TIME_TO_FIRST_SAVED_CHANGE_SPAN, 700, 0));
        } else {
            rows.push(distribution(HOT_MAIN_END_TO_END_SPAN, 800_000_000, 0));
        }
        Value::Array(rows)
    };
    let timing_run = |workload: &str, output: char| {
        json!({
            "schema_version": DF07_TIMING_RUN_SCHEMA,
            "platform": "linux",
            "workload": workload,
            "measurement_label": "[MEASURED - CLEAN]",
            "measurement_scope": {
                "includes_signing": true,
                "includes_verification": true,
                "includes_fsync": true,
                "includes_network": true,
                "includes_witness_coverage": true
            },
            "pins": pins(output),
            "clean_idle_verified": true,
            "spans": spans(workload),
            "overlapping_span_accounting": true,
            "censored_tail_accounting": true
        })
    };
    let timing_pair = |workload: &str| {
        json!({
            "original": timing_run(workload, 'e'),
            "rerun": timing_run(workload, 'f'),
            "rerun_original_artifact_sha256": sha('e'),
            "comparison_artifact_sha256": sha('7'),
            "original_artifacts_preserved": true,
            "independent_rerun_verified": true
        })
    };
    let experiment_measurement = |algorithm: &str, output: char| {
        let log_metrics = if algorithm == "ecdsa-p384" {
            Value::Null
        } else {
            json!({
                "append_time_median_ns": 100,
                "append_time_p99_ns": 120,
                "bytes_per_action_median": 2048,
                "bytes_per_action_max": 4096,
                "checkpoint_sign_time_median_ns": 50,
                "checkpoint_sign_time_p99_ns": 60,
                "full_log_verify_time_ns": 1000,
                "log_verification_passed": true
            })
        };
        json!({
            "pins": pins(output),
            "sign_time_median_ns": 20,
            "sign_time_p99_ns": 30,
            "verify_time_median_ns": 40,
            "verify_time_p99_ns": 50,
            "throughput_milli_actions_per_second": 10_000,
            "log_metrics": log_metrics
        })
    };
    let mut experiment_rows = Vec::new();
    for algorithm in ["composite", "ml-dsa-87", "ecdsa-p384"] {
        for writers in EXPERIMENT1_WRITERS {
            for change_size_bytes in EXPERIMENT1_CHANGE_SIZES {
                experiment_rows.push(json!({
                    "algorithm": algorithm,
                    "writers": writers,
                    "change_size_bytes": change_size_bytes,
                    "actions": EXPERIMENT1_ACTIONS_PER_CONFIG,
                    "batch_size": EXPERIMENT1_BATCH_SIZE,
                    "original": experiment_measurement(algorithm, 'e'),
                    "rerun": experiment_measurement(algorithm, 'f'),
                    "rerun_original_artifact_sha256": sha('e'),
                    "comparison_artifact_sha256": sha('7'),
                    "original_artifacts_preserved": true,
                    "independent_rerun_verified": true
                }));
            }
        }
    }
    let topic = |artifact: char| {
        json!({
            "disposition": "accepted-for-m5",
            "owner": "m5-performance-owner",
            "review_artifact_sha256": sha(artifact),
            "positive_artifact_sha256": sha('a'),
            "intended_mutant_artifact_sha256": sha('b'),
            "mutant_error_position": "adapter-test intended-mutant-position",
            "unchanged_state_verified": true
        })
    };
    json!({
        "schema_version": M5_HANDOFF_PACKET_SCHEMA,
        "freeze": freeze(),
        "evidence_manifest_sha256": sha('c'),
        "df07_pairs": [
            timing_pair("time-to-first-saved-change"),
            timing_pair("hot-main-1000-writers")
        ],
        "experiment1_rows": experiment_rows,
        "hot_main": {
            "writers": 1000,
            "max_in_flight": 1000,
            "pass_bar": {
                "median_land_ms_1000_writers": 800,
                "bytes_per_signed_action_cap": null,
                "signing_time_published": true,
                "verification_time_published": true,
                "tier1_additional_fetch_basis_points": 999,
                "tier2_audit_entries": 30_000,
                "tier2_audit_elapsed_ms": 59_999
            },
            "df02_matrix_report_sha256": sha('d'),
            "df07_evidence_manifest_sha256": sha('c')
        },
        "reviews": {
            "performance_ledger_artifact_sha256": sha('a'),
            "branches": topic('d'),
            "workspaces": topic('e'),
            "storage_packing": {
                "review": topic('f'),
                "garbage_collection_explicitly_excluded": true,
                "object_reclamation_verified_absent": true,
                "history_rewrite_verified_absent": true
            }
        }
    })
}

pub fn independent_acceptance_valid_packet() -> Value {
    let publisher = |identity: &str| {
        json!({
            "identity": identity,
            "key_id_sha256": sha('0'),
            "human_verified": true,
            "independence_verified": true
        })
    };
    let vector_families: Vec<Value> = REQUIRED_VECTOR_FAMILIES
        .iter()
        .map(|family| {
            json!({
                "family": family,
                "positive_cases": 2,
                "negative_cases": 3,
                "single_field_mutations": 2,
                "valid_prefix_truncations": 1,
                "artifact_sha256": sha('1')
            })
        })
        .collect();
    let platform = |name: &str, artifact: char| {
        json!({
            "schema_version": PLATFORM_RUN_SCHEMA,
            "freeze": freeze(),
            "platform": name,
            "artifact_sha256": sha(artifact),
            "guide_sha256": sha('c'),
            "dossier_sha256": sha('7'),
            "corpus_sha256": sha('d'),
            "runner": publisher(&format!("{name}-independent-runner")),
            "positive_cases": 6,
            "intended_mutant_cases": 3,
            "exact_error_positions": 3,
            "unchanged_state_checks": 3,
            "list_execute_compare_exact": true,
            "production_adapter_absent_verified": true
        })
    };
    json!({
        "schema_version": ACCEPTANCE_PACKET_SCHEMA,
        "freeze": freeze(),
        "evidence_manifest_sha256": sha('1'),
        "guide": {
            "schema_version": GUIDE_PUBLICATION_SCHEMA,
            "freeze": freeze(),
            "artifact_sha256": sha('c'),
            "publisher": publisher("independent-acceptance-publisher"),
            "audience": REQUIRED_AUDIENCE,
            "distribution": PRIVATE_DISTRIBUTION,
            "sections": REQUIRED_GUIDE_SECTIONS,
            "immutable_artifact_verified": true,
            "exact_scope_verified": true,
            "no_public_release_action_verified": true
        },
        "dossier": {
            "schema_version": TEST_DOSSIER_SCHEMA,
            "freeze": freeze(),
            "artifact_sha256": sha('7'),
            "publisher": publisher("independent-test-dossier-author"),
            "audience": REQUIRED_AUDIENCE,
            "distribution": PRIVATE_DISTRIBUTION,
            "immutable_artifact_verified": true,
            "exact_scope_verified": true,
            "requirements": REQUIRED_REQUIREMENTS.iter().map(|requirement| json!({
                "requirement": requirement,
                "positive_cases": 2,
                "intended_mutant_cases": 1,
                "exact_error_positions": 1,
                "unchanged_state_checks": 1,
                "artifact_sha256": sha('8')
            })).collect::<Vec<_>>()
        },
        "corpus": {
            "schema_version": CORPUS_ACCEPTANCE_SCHEMA,
            "freeze": freeze(),
            "artifact_sha256": sha('a'),
            "conformance_manifest_sha256": sha('b'),
            "registry_validation_sha256": sha('c'),
            "corpus_sha256": sha('d'),
            "mutation_manifest_sha256": sha('e'),
            "exact_command_sha256": sha('9'),
            "key_references_sha256": sha('8'),
            "polarity_check_sha256": sha('f'),
            "df09_report_sha256": sha('0'),
            "generator_script": REQUIRED_GENERATOR_SCRIPT,
            "selected_header": SELECTED_HEADER,
            "producer": {
                "identity": FD15_GENERATOR_IDENTITY,
                "version": FD15_GENERATOR_VERSION,
                "implementation_sha256": FD15_GENERATOR_SHA256,
                "input_manifest_sha256": FD15_INPUTS_SHA256,
                "independence_verified": true,
                "no_production_parser_reuse_verified": true,
                "no_production_encoder_reuse_verified": true
            },
            "positive_cases": 24,
            "negative_cases": 36,
            "mutation_manifest_rows": 36,
            "registry_rows": m4_conformance_manifest().unwrap().rows().count(),
            "supported_tags": m4_decoder_corpus().unwrap().targets().count(),
            "vector_families": vector_families,
            "header_rows": [
                {"role": "native-a", "positive_cases": 2, "negative_cases": 2, "cross_role_refusals": 1, "crc_cases": 1, "artifact_sha256": sha('5')},
                {"role": "native-b", "positive_cases": 2, "negative_cases": 2, "cross_role_refusals": 1, "crc_cases": 1, "artifact_sha256": sha('6')}
            ],
            "registry_manifest_validated": true,
            "mutation_manifest_complete": true,
            "byte_lengths_complete": true,
            "error_positions_complete": true,
            "independent_polarity_check": true,
            "df09_verified": true
        },
        "prerequisites": REQUIRED_PREREQUISITE_TASKS.iter().map(|task| json!({
            "task": task,
            "freeze": freeze(),
            "artifact_sha256": sha('a'),
            "permit_or_report_sha256": sha('b'),
            "positive_cases": 2,
            "intended_mutant_cases": 1,
            "exact_error_positions": 1,
            "unchanged_state_verified": true
        })).collect::<Vec<_>>(),
        "platforms": [platform("linux", '2'), platform("windows", '3')],
        "design_change": {
            "schema_version": DESIGN_CHANGE_SCHEMA,
            "freeze": freeze(),
            "approved_requirements_sha256": sha('c'),
            "approved_design_sha256": sha('c'),
            "approved_tasks_sha256": sha('c'),
            "current_requirements_sha256": sha('c'),
            "current_design_sha256": sha('c'),
            "current_tasks_sha256": sha('c'),
            "impact_assessment_sha256": sha('f'),
            "design_changed": false,
            "impact_rows": REQUIRED_IMPACT_ARTIFACTS.iter().map(|artifact| json!({
                "artifact": artifact,
                "affected": false,
                "action": "not-affected",
                "artifact_sha256": sha('c'),
                "evidence_sha256": sha('d'),
                "reviewer": publisher("design-impact-reviewer")
            })).collect::<Vec<_>>(),
            "unchanged_scope_verified": true,
            "stale_evidence_invalidated": false
        },
        "release_abstention": {
            "schema_version": RELEASE_ABSTENTION_SCHEMA,
            "freeze": freeze(),
            "artifact_sha256": sha('4'),
            "publication_rights": PUBLICATION_RIGHTS_NONE_IMPLIED,
            "distribution": PRIVATE_DISTRIBUTION,
            "public_release_action": PUBLIC_RELEASE_ACTION_NONE,
            "public_artifact_count": 0,
            "no_public_release_action_verified": true,
            "release_gate_not_invoked_verified": true
        }
    })
}
