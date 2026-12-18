use std::fs;
use std::path::PathBuf;
use std::process::Command;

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
use serde_json::{json, Value};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const TREE: &str = "89abcdef0123456789abcdef0123456789abcdef";
const SHA64: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA64B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn freeze() -> Value {
    json!({"commit": COMMIT, "tree": TREE})
}
fn producer() -> Value {
    json!({
        "identity": FD15_GENERATOR_IDENTITY,
        "version": FD15_GENERATOR_VERSION,
        "implementation_sha256": FD15_GENERATOR_SHA256,
        "input_manifest_sha256": FD15_INPUTS_SHA256,
        "independence_verified": true,
        "no_production_parser_reuse_verified": true,
        "no_production_encoder_reuse_verified": true
    })
}
fn valid_packet() -> Value {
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
            "producer": producer()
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
            "generator": producer(),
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

fn packet_path(name: &str, packet: &Value) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-contract-vector-test-{}-{name}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("packet.json");
    fs::write(&path, serde_json::to_vec_pretty(packet).unwrap()).unwrap();
    path
}

fn adapter_binary() -> PathBuf {
    std::env::var_os("NEXTEST_BIN_EXE_pqvcs-evidence-gate-adapter")
        .or_else(|| std::env::var_os("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_pqvcs-evidence-gate-adapter")))
}

fn run_adapter(path: &std::path::Path, commit: &str, tree: &str) -> std::process::Output {
    Command::new(adapter_binary())
        .args(["verify-contract-vector", "--commit", commit, "--tree", tree])
        .arg(path)
        .output()
        .unwrap()
}

#[test]
fn valid_packet_closes_through_the_cli() {
    let path = packet_path("valid", &valid_packet());
    let output = run_adapter(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("contract-vector checkpoint closed"));
    assert!(stdout.contains("record_types=35"));
    assert!(stdout.contains("negative_cases=90"));
}

#[test]
fn substitute_source_mutant_fails_closed_through_the_cli() {
    let mut packet = valid_packet();
    packet["supply_chain"]["substitute_source_negative_detected"] = json!(false);
    let path = packet_path("substitute-negative", &packet);
    let output = run_adapter(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("contract-vector checkpoint incomplete"));
    assert!(stderr.contains("supply_chain=1"));
}

#[test]
fn wrong_freeze_is_refused_before_closure() {
    let packet = valid_packet();
    let path = packet_path("wrong-freeze", &packet);
    let output = run_adapter(&path, "ffffffffffffffffffffffffffffffffffffffff", TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("wrong_freeze"));
}

#[test]
fn malformed_packet_shape_is_an_input_refusal() {
    let packet = json!({"schema_version": CHECKPOINT_SCHEMA_VERSION});
    let path = packet_path("malformed", &packet);
    let output = run_adapter(&path, COMMIT, TREE);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("packet: missing object field freeze"));
}

#[test]
fn schema_closed_enums_match_checkpoint_constants() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../../artifacts/contract-vector-checkpoint/contract-vector-checkpoint.schema.json"
    ))
    .unwrap();
    let enum_at = |pointer: &str| {
        schema
            .pointer(pointer)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("missing enum at {pointer}"))
    };
    let families = REQUIRED_VECTOR_FAMILIES
        .iter()
        .map(|family| json!(family))
        .collect::<Vec<_>>();
    assert_eq!(
        enum_at("/$defs/familyCoverage/properties/family/enum"),
        &families
    );
    let errors = CANONICAL_VECTOR_ERRORS
        .iter()
        .map(|error| json!(error))
        .collect::<Vec<_>>();
    assert_eq!(
        enum_at("/properties/error_matrix/properties/rows/items/properties/error/enum"),
        &errors
    );
    let contexts = REQUIRED_OPERATIONAL_CONTEXTS
        .iter()
        .map(|context| json!(context))
        .collect::<Vec<_>>();
    assert_eq!(
        enum_at("/properties/corpus/properties/operational_contexts/items/enum"),
        &contexts
    );
    assert_eq!(
        schema.pointer("/properties/corpus/properties/family_coverage/minItems"),
        Some(&json!(REQUIRED_VECTOR_FAMILIES.len()))
    );
    assert_eq!(
        schema.pointer("/properties/corpus/properties/family_coverage/maxItems"),
        Some(&json!(REQUIRED_VECTOR_FAMILIES.len()))
    );
    assert_eq!(
        schema.pointer("/properties/error_matrix/properties/rows/items/properties/offset/type"),
        Some(&json!(["integer", "null"]))
    );
}
