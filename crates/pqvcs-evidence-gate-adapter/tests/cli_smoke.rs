#![forbid(unsafe_code)]

//! Dedicated CLI smoke tests for the `pqvcs-evidence-gate-adapter` binary.
//!
//! Full packet matrices execute in-process in the sibling integration suites;
//! this binary covers argument parsing, `--help`, pass paths, exit code 1
//! failures, and exit code 7 for external-pending public-release packets.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_server_qualification::conformance_index::{
    m4_conformance_manifest, FD15_GENERATOR_IDENTITY, FD15_GENERATOR_SHA256,
    FD15_GENERATOR_VERSION, FD15_INPUTS_SHA256, REGISTRY_SCHEMA_VERSION,
};
use pqvcs_server_qualification::contract_vector_checkpoint::{
    CANONICAL_VECTOR_ERRORS, CHECKPOINT_SCHEMA_VERSION, CONFORMANCE_EVIDENCE_SCHEMA_VERSION,
    CORPUS_EVIDENCE_SCHEMA_VERSION, ERROR_MATRIX_SCHEMA_VERSION, POSITION_RULE_ID,
    REPRO_EVIDENCE_SCHEMA_VERSION, REQUIRED_CRYPTO_PROVIDER, REQUIRED_CRYPTO_PROVIDER_VERSION,
    REQUIRED_CRYPTO_SYS, REQUIRED_CRYPTO_SYS_VERSION, REQUIRED_OPERATIONAL_CONTEXTS,
    REQUIRED_RESERVED_NAME_REFUSALS, REQUIRED_UNALLOCATED_NAME_REFUSALS, REQUIRED_VECTOR_FAMILIES,
    SELECTED_BALLOT, SELECTED_HEADER, SELECTED_HEADER_HEX, SPLIT_REVIEW_SCHEMA_VERSION,
    SUPPLY_CHAIN_EVIDENCE_SCHEMA_VERSION,
};
use pqvcs_server_qualification::decoder_corpus::m4_decoder_corpus;
use pqvcs_server_qualification::final_unresolved_register::{
    canonical_final_unresolved_items_sha256, EvidenceCoordinate, ExplicitRefusalEvidence,
    FinalItemStatus, FinalUnresolvedItem, EXPLICIT_REFUSAL_EVIDENCE_SCHEMA,
};
use serde_json::{json, Value};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";
const SHA64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA64B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sha(byte: char) -> String {
    std::iter::repeat_n(byte, 64).collect()
}

fn freeze() -> Value {
    json!({"commit": COMMIT, "tree": TREE})
}

fn adapter_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-evidence-gate-adapter")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter")))
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(adapter_binary()).args(args).output().unwrap()
}

fn run_subcommand(subcommand: &str, path: &Path, commit: &str, tree: &str) -> Output {
    Command::new(adapter_binary())
        .args([subcommand, "--commit", commit, "--tree", tree])
        .arg(path)
        .output()
        .unwrap()
}

fn write_packet(name: &str, packet: &Value) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "pqvcs-evidence-cli-smoke-{name}-{}.json",
        std::process::id()
    ));
    fs::write(&path, serde_json::to_vec_pretty(packet).unwrap()).unwrap();
    path
}

fn public_release_closed_packet() -> Value {
    let key_a = "abcdef0123456789".repeat(4);
    let key_b = "fedcba9876543210".repeat(4);
    let decision_a = "0123".repeat(16);
    let decision_b = "4567".repeat(16);
    let decision_c = "789a".repeat(16);
    let platform = |platform: &str,
                    producer: &str,
                    producer_key: String,
                    artifact: String,
                    evidence_artifact: String,
                    df_report: String| {
        json!({
            "schema_version": "m4-public-release-platform-provenance/v1",
            "platform": platform,
            "freeze": freeze(),
            "producer_identity": producer,
            "producer_key_id": producer_key,
            "independence_verified": true,
            "artifact_sha256": artifact,
            "source_archive_sha256": sha('a'),
            "evidence_gate": {
                "artifact_sha256": evidence_artifact,
                "report_sha256": sha('9'),
                "comparison": "exact-pass",
                "hosts": 2,
                "tests": 100,
                "mutations": 12
            },
            "full_verifier": {
                "manifest_sha256": sha('b'),
                "report_sha256": df_report,
                "status": "verified",
                "positive_vectors": 35,
                "negative_vectors": 86
            }
        })
    };
    let signoff = |kind: &str, signer: &str, key: &str, decision: &str| {
        json!({
            "schema_version": "m4-public-release-signoff/v1",
            "kind": kind,
            "freeze": freeze(),
            "evidence_manifest_sha256": sha('c'),
            "artifact_sha256": sha('d'),
            "decision": {
                "status": "approved",
                "signer_identity": signer,
                "signer_key_id": key,
                "decision_sha256": decision,
                "human_signer_verified": true,
                "exact_scope_verified": true,
                "independent_of_release_producers": true
            }
        })
    };
    json!({
        "schema_version": "m4-public-release-packet/v1",
        "publication_rights": "none-implied",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha('c'),
        "source_archive_sha256": sha('a'),
        "platform_provenance": [
            platform("linux", "linux-runner-01", sha('1'), sha('2'), sha('3'), sha('4')),
            platform("windows", "windows-runner-01", sha('5'), sha('6'), sha('e'), sha('4'))
        ],
        "source_sanitization": {
            "schema_version": "m4-public-release-source-sanitization/v1",
            "freeze": freeze(),
            "source_archive_sha256": sha('a'),
            "scanner_identity": "scanner-01",
            "scanner_key_id": sha('7'),
            "scanner_independence_verified": true,
            "rule_manifest_sha256": sha('8'),
            "report_sha256": sha('b'),
            "verdict": "clean",
            "coverage": "complete",
            "scanned_bytes": 1048576,
            "skipped_bytes": 0,
            "tier1_findings": 0,
            "tier2_findings": 0
        },
        "signoffs": [
            signoff("legal-counsel", "counsel-01", &key_a, &decision_a),
            signoff("release-clearance", "clearance-01", &key_b, &decision_b)
        ],
        "naming_hold": {
            "schema_version": "m4-public-release-naming-hold/v1",
            "freeze": freeze(),
            "evidence_manifest_sha256": sha('c'),
            "artifact_sha256": sha('0'),
            "state": {
                "status": "lifted",
                "decision_sha256": decision_c,
                "legal_counsel_decision_sha256": decision_a,
                "lifted_by": "naming-authority-01",
                "human_signoff_verified": true,
                "exact_scope_verified": true
            }
        }
    })
}

fn contract_vector_valid_packet() -> Value {
    let producer = json!({
        "identity": FD15_GENERATOR_IDENTITY,
        "version": FD15_GENERATOR_VERSION,
        "implementation_sha256": FD15_GENERATOR_SHA256,
        "input_manifest_sha256": FD15_INPUTS_SHA256,
        "independence_verified": true,
        "no_production_parser_reuse_verified": true,
        "no_production_encoder_reuse_verified": true
    });
    let record_coverage = m4_decoder_corpus()
        .unwrap()
        .targets()
        .map(|(record_type, _)| {
            json!({
                "record_type": record_type,
                "positive_cases": 1,
                "negative_cases": 2,
                "single_field_mutations": 1,
                "valid_prefix_truncations": 1,
                "artifact_sha256": SHA64
            })
        })
        .collect::<Vec<_>>();
    let family_coverage = REQUIRED_VECTOR_FAMILIES
        .iter()
        .map(|family| {
            json!({
                "family": family,
                "positive_cases": 1,
                "negative_cases": 2,
                "single_field_mutations": 1,
                "valid_prefix_truncations": 1,
                "artifact_sha256": SHA64
            })
        })
        .collect::<Vec<_>>();
    let error_rows = (0..90)
        .map(|i| {
            let (error, offset) = match i {
                88 => ("RunAlreadyConsumed", Value::Null),
                89 => ("Incomplete", Value::Null),
                _ => ("Truncated", json!(1)),
            };
            json!({
                "case_id": format!("negative-{i:03}"),
                "error": error,
                "field": "tag",
                "offset": offset,
                "artifact_sha256": SHA64
            })
        })
        .collect::<Vec<_>>();
    json!({
        "schema_version": CHECKPOINT_SCHEMA_VERSION,
        "freeze": freeze(),
        "conformance": {
            "schema_version": CONFORMANCE_EVIDENCE_SCHEMA_VERSION,
            "freeze": freeze(),
            "artifact_sha256": SHA64,
            "registry_schema_version": REGISTRY_SCHEMA_VERSION,
            "registry_rows": m4_conformance_manifest().unwrap().rows().count(),
            "supported_tags": 35,
            "canonical_errors": CANONICAL_VECTOR_ERRORS.len(),
            "feature_floors": 2,
            "positive_vector_hashes": 46,
            "negative_mutations": 90,
            "producer": producer
        },
        "corpus": {
            "schema_version": CORPUS_EVIDENCE_SCHEMA_VERSION,
            "freeze": freeze(),
            "artifact_sha256": SHA64,
            "ballot": SELECTED_BALLOT,
            "header": SELECTED_HEADER,
            "header_hex": SELECTED_HEADER_HEX,
            "operational_contexts": REQUIRED_OPERATIONAL_CONTEXTS,
            "generator_command": "python3 docs/research/pre-m4/fd15-vectors/encode_vectors.py",
            "output_sha256": SHA64,
            "corpus_sha256": SHA64,
            "mutation_manifest_sha256": SHA64,
            "polarity_check_sha256": SHA64,
            "generator": producer,
            "key_references": 3,
            "positive_cases": 46,
            "negative_cases": 90,
            "reserved_name_refusals": REQUIRED_RESERVED_NAME_REFUSALS,
            "unallocated_name_refusals": REQUIRED_UNALLOCATED_NAME_REFUSALS,
            "record_coverage": record_coverage,
            "family_coverage": family_coverage
        },
        "supply_chain": {
            "schema_version": SUPPLY_CHAIN_EVIDENCE_SCHEMA_VERSION,
            "freeze": freeze(),
            "build_firewall_report_sha256": SHA64,
            "qualification_report_sha256": SHA64,
            "provenance_attestation_sha256": SHA64,
            "sbom_sha256": SHA64,
            "cargo_deny_report_sha256": SHA64,
            "cargo_vet_report_sha256": SHA64,
            "offline_source_archive_sha256": SHA64,
            "cargo_lock_sha256": SHA64,
            "approved_graph_sha256": SHA64,
            "registry_packages": 100,
            "workspace_packages": 10,
            "crypto_provider": REQUIRED_CRYPTO_PROVIDER,
            "crypto_provider_version": REQUIRED_CRYPTO_PROVIDER_VERSION,
            "crypto_sys": REQUIRED_CRYPTO_SYS,
            "crypto_sys_version": REQUIRED_CRYPTO_SYS_VERSION,
            "crypto_provider_count": 1,
            "test_signer_free_release_dag": true,
            "substitute_source_negative_detected": true,
            "comparison": "exact-pass"
        },
        "windows_repro": {
            "schema_version": REPRO_EVIDENCE_SCHEMA_VERSION,
            "freeze": freeze(),
            "platform": "windows",
            "left_environment": "runner-windows-a",
            "right_environment": "runner-windows-b",
            "left_record_sha256": SHA64,
            "right_record_sha256": SHA64B,
            "report_sha256": SHA64,
            "artifact_count": 2,
            "comparison": "exact-pass",
            "source_date_epoch_pinned": true,
            "brepro_used": true,
            "path_remapping_used": true,
            "toolchain_inputs_match": true,
            "artifact_digests_match": true
        },
        "error_matrix": {
            "schema_version": ERROR_MATRIX_SCHEMA_VERSION,
            "freeze": freeze(),
            "artifact_sha256": SHA64,
            "position_rule": POSITION_RULE_ID,
            "rows": error_rows
        },
        "split_review": {
            "schema_version": SPLIT_REVIEW_SCHEMA_VERSION,
            "freeze": freeze(),
            "reviewer_identity": "human-split-reviewer",
            "reviewer_key_id": SHA64,
            "producer_identity": FD15_GENERATOR_IDENTITY,
            "consumer_identity": "pqvcs-rust-consumer",
            "artifact_sha256": SHA64,
            "decision": "approved",
            "reviewed_cases": 136,
            "human_reviewer_verified": true,
            "exact_scope_verified": true,
            "independent_of_producer": true,
            "independent_of_consumer": true,
            "production_parser_reuse_absent": true,
            "production_encoder_reuse_absent": true
        }
    })
}

fn final_unresolved_valid_packet() -> Value {
    let sha_a = sha('a');
    let sha_c = sha('c');
    let canonical_item = FinalUnresolvedItem {
        id: "EV-FORMAL-RERUN",
        owner: "formal-lead",
        gate: "8.100-closure-review",
        evidence_sha256: &sha_a,
        founder_dependency: "none",
        closing_evidence: "exact-hash-independent-rerun-evidence",
        invalidation_rule: "any input digest change invalidates dependent closure",
        coordinate: EvidenceCoordinate::ImmutableObject {
            object_sha256: &sha_a,
        },
        coordinate_provenance_independently_verified: true,
        status: FinalItemStatus::Open,
        refusal: ExplicitRefusalEvidence {
            schema_version: EXPLICIT_REFUSAL_EVIDENCE_SCHEMA,
            dependent_claim: "production-deployment",
            artifact_sha256: &sha_c,
            startup_refusal_cases: 1,
            profile_refusal_cases: 2,
            exact_error_positions: 3,
            unchanged_state_verified: true,
            explicit_refusal_verified: true,
            not_represented_as_qualified: true,
        },
    };
    let register_hash = canonical_final_unresolved_items_sha256(&[canonical_item]);
    let prereq = |task: &str, artifact: char, report: char| {
        json!({
            "schema_version": "m4-final-register-prerequisite/v1",
            "task": task,
            "freeze": freeze(),
            "status": "closed",
            "artifact_sha256": sha(artifact),
            "report_sha256": sha(report),
            "positive_cases": 2,
            "intended_mutant_cases": 1,
            "exact_error_positions": 1,
            "unchanged_state_verified": true
        })
    };
    json!({
        "schema_version": "m4-final-unresolved-items-packet/v1",
        "freeze": freeze(),
        "evidence_manifest_sha256": sha('e'),
        "exact_hash_approval": {
            "schema_version": "m4-exact-hash-approval/v1",
            "freeze": freeze(),
            "independent_review_artifact_sha256": sha('1'),
            "reviewer_identity": "independent-reviewer-01",
            "reviewer_key_sha256": sha('2'),
            "reviewer_independence_verified": true,
            "review_exact_scope_verified": true,
            "review_precedes_approval_verified": true,
            "approval_artifact_sha256": sha('3'),
            "founder_identity": "founder-01",
            "founder_key_sha256": sha('4'),
            "founder_human_verified": true,
            "approval_exact_scope_verified": true,
            "requirements_sha256": sha('a'),
            "design_sha256": sha('b'),
            "tasks_sha256": sha('c'),
            "decision_log_sha256": sha('d'),
            "evidence_manifest_sha256": sha('e'),
            "capability_dag_sha256": sha('f'),
            "unresolved_decision_register_sha256": sha('1'),
            "scope_dispositions": [
                {"scope": "research-text", "disposition": "approved"},
                {"scope": "candidate-spec-freeze", "disposition": "approved"},
                {"scope": "implementation-authorization", "disposition": "not-approved"},
                {"scope": "deployment-qualification", "disposition": "not-approved"}
            ],
            "silent_edits_invalidate_approval": true,
            "input_digest_changes_reopen_dependents": true
        },
        "coding_authorization": {
            "schema_version": "m4-coding-authorization/v1",
            "freeze": freeze(),
            "artifact_sha256": sha('a'),
            "authorization_sha256": sha('b'),
            "authorizer_identity": "founder-01",
            "authorizer_key_sha256": sha('4'),
            "human_authorizer_verified": true,
            "exact_scope_verified": true,
            "separate_from_founder_approval_verified": true,
            "after_preconditions_verified": true,
            "implementation_authorization_granted": true,
            "deployment_qualification_granted": false,
            "public_release_granted": false
        },
        "prerequisites": [
            prereq("0.5", 'a', 'c'),
            prereq("0.6", 'b', 'd'),
            prereq("6.11", 'a', 'c'),
            prereq("7.5", 'b', 'd'),
            prereq("8.1", 'a', 'c'),
            prereq("8.2", 'b', 'd'),
            prereq("8.3", 'a', 'c'),
            prereq("8.4", 'b', 'd')
        ],
        "register": {
            "schema_version": "m4-final-unresolved-items-register/v1",
            "freeze": freeze(),
            "register_sha256": register_hash,
            "review_artifact_sha256": sha('d'),
            "reviewer_identity": "register-reviewer-01",
            "reviewer_key_sha256": sha('2'),
            "reviewer_independence_verified": true,
            "exact_register_hash_reviewed": true,
            "items": [{
                "id": "EV-FORMAL-RERUN",
                "owner": "formal-lead",
                "gate": "8.100-closure-review",
                "evidence_sha256": sha_a,
                "founder_dependency": "none",
                "closing_evidence": "exact-hash-independent-rerun-evidence",
                "invalidation_rule": "any input digest change invalidates dependent closure",
                "coordinate": {"kind": "immutable-object", "object_sha256": sha_a},
                "coordinate_provenance_independently_verified": true,
                "status": "open",
                "refusal": {
                    "schema_version": "m4-explicit-refusal-evidence/v1",
                    "dependent_claim": "production-deployment",
                    "artifact_sha256": sha_c,
                    "startup_refusal_cases": 1,
                    "profile_refusal_cases": 2,
                    "exact_error_positions": 3,
                    "unchanged_state_verified": true,
                    "explicit_refusal_verified": true,
                    "not_represented_as_qualified": true
                }
            }]
        }
    })
}

#[test]
fn cli_help_and_argument_parsing_exit_codes() {
    let help = run_cli(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let stderr = String::from_utf8(help.stderr).unwrap();
    assert!(stderr.contains("Usage:"));
    assert!(stderr.contains("verify-public-release"));
    assert!(stderr.contains("verify-contract-vector"));

    let bad = run_cli(&["verify-public-release", "--commit", COMMIT]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(String::from_utf8(bad.stderr).unwrap().contains("Usage:"));
}

#[test]
fn cli_public_release_pass_pending_exit_seven_and_failure_exit_one() {
    let closed_path = write_packet("public-closed", &public_release_closed_packet());
    let pass = run_subcommand("verify-public-release", &closed_path, COMMIT, TREE);
    assert_eq!(pass.status.code(), Some(0));
    let stdout = String::from_utf8(pass.stdout).unwrap();
    assert!(stdout.contains("automated public-release evidence closed"));
    assert!(stdout.contains("publication rights are not implied"));
    assert!(stdout.contains("separate explicit authority is required"));

    let fail = run_subcommand("verify-public-release", &closed_path, TREE, COMMIT);
    assert_eq!(fail.status.code(), Some(1));
    assert!(String::from_utf8(fail.stderr)
        .unwrap()
        .contains("ERR_PUBLIC_RELEASE_GATE_INCOMPLETE"));
    let _ = fs::remove_file(&closed_path);

    let mut pending = public_release_closed_packet();
    pending["signoffs"][0]["decision"] = json!({"status": "pending"});
    pending["signoffs"][1]["decision"] = json!({"status": "pending"});
    pending["naming_hold"]["state"] = json!({"status": "active"});
    let pending_path = write_packet("public-pending", &pending);
    let pending_out = run_subcommand("verify-public-release", &pending_path, COMMIT, TREE);
    assert_eq!(pending_out.status.code(), Some(7));
    let stderr = String::from_utf8(pending_out.stderr).unwrap();
    assert!(stderr.contains("pending_signoffs=2"));
    assert!(stderr.contains("naming_pending=1"));
    assert!(stderr.contains("not publication authorization"));
    let _ = fs::remove_file(&pending_path);
}

#[test]
fn cli_contract_vector_and_final_unresolved_register_pass_and_fail_paths() {
    let cv_path = write_packet("cv-valid", &contract_vector_valid_packet());
    let pass = run_subcommand("verify-contract-vector", &cv_path, COMMIT, TREE);
    assert_eq!(pass.status.code(), Some(0));
    let stdout = String::from_utf8(pass.stdout).unwrap();
    assert!(stdout.contains("contract-vector checkpoint closed"));
    assert!(stdout.contains("record_types=35"));
    assert!(stdout.contains("negative_cases=90"));
    let _ = fs::remove_file(&cv_path);

    let bad_cv_path = write_packet(
        "cv-malformed",
        &json!({"schema_version": CHECKPOINT_SCHEMA_VERSION}),
    );
    let fail = run_subcommand("verify-contract-vector", &bad_cv_path, COMMIT, TREE);
    assert_eq!(fail.status.code(), Some(1));
    assert!(String::from_utf8(fail.stderr)
        .unwrap()
        .contains("packet: missing object field freeze"));
    let _ = fs::remove_file(&bad_cv_path);

    let register_path = write_packet("register-valid", &final_unresolved_valid_packet());
    let reg_pass = run_subcommand(
        "verify-final-unresolved-register",
        &register_path,
        COMMIT,
        TREE,
    );
    assert_eq!(reg_pass.status.code(), Some(0));
    let reg_stdout = String::from_utf8(reg_pass.stdout).unwrap();
    assert!(reg_stdout.contains("final unresolved-items register verified"));
    assert!(reg_stdout.contains("no item is closed"));
    assert!(reg_stdout.contains("no dependent claim is qualified"));
    let _ = fs::remove_file(&register_path);
}
