use super::*;
use pqvcs_server_qualification::m4_experiment2::NH13_SPAN_NAMES;
use pqvcs_server_qualification::m5_handoff::{
    HotMainQualification, DF07_TIMING_RUN_SCHEMA, EXPERIMENT1_ACTIONS_PER_CONFIG,
    EXPERIMENT1_BATCH_SIZE, EXPERIMENT1_CHANGE_SIZES, EXPERIMENT1_WRITERS,
    HOT_MAIN_END_TO_END_SPAN, M5_HANDOFF_PACKET_SCHEMA, TIME_TO_FIRST_SAVED_CHANGE_SPAN,
};
use serde_json::json;
use std::fs;

const A40: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B40: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn hex64(fill: char) -> String {
    fill.to_string().repeat(64)
}

fn pins(output: char) -> Value {
    json!({
        "host_fingerprint_sha256": hex64('0'),
        "environment_sha256": hex64('1'),
        "input_sha256": hex64('2'),
        "executable_sha256": hex64('3'),
        "dependency_sha256": hex64('4'),
        "command_trace_sha256": hex64('5'),
        "output_artifact_sha256": hex64(output),
    })
}

fn distribution(span: &str, median_ns: u64, censored: u64) -> Value {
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
        "samples_artifact_sha256": hex64('6'),
    })
}

fn spans(workload: &str) -> Value {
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
}

fn timing_run(workload: &str, output: char) -> Value {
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
}

fn timing_pair(workload: &str) -> Value {
    json!({
        "original": timing_run(workload, 'e'),
        "rerun": timing_run(workload, 'f'),
        "rerun_original_artifact_sha256": hex64('e'),
        "comparison_artifact_sha256": hex64('7'),
        "original_artifacts_preserved": true,
        "independent_rerun_verified": true
    })
}

fn experiment_measurement(algorithm: &str, output: char) -> Value {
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
}

fn experiment_rows() -> Value {
    let mut rows = Vec::new();
    for algorithm in ["composite", "ml-dsa-87", "ecdsa-p384"] {
        for writers in EXPERIMENT1_WRITERS {
            for change_size_bytes in EXPERIMENT1_CHANGE_SIZES {
                rows.push(json!({
                    "algorithm": algorithm,
                    "writers": writers,
                    "change_size_bytes": change_size_bytes,
                    "actions": EXPERIMENT1_ACTIONS_PER_CONFIG,
                    "batch_size": EXPERIMENT1_BATCH_SIZE,
                    "original": experiment_measurement(algorithm, 'e'),
                    "rerun": experiment_measurement(algorithm, 'f'),
                    "rerun_original_artifact_sha256": hex64('e'),
                    "comparison_artifact_sha256": hex64('7'),
                    "original_artifacts_preserved": true,
                    "independent_rerun_verified": true
                }));
            }
        }
    }
    Value::Array(rows)
}

fn topic(artifact: char) -> Value {
    json!({
        "disposition": "accepted-for-m5",
        "owner": "m5-performance-owner",
        "review_artifact_sha256": hex64(artifact),
        "positive_artifact_sha256": hex64('a'),
        "intended_mutant_artifact_sha256": hex64('b'),
        "mutant_error_position": "adapter-test intended-mutant-position",
        "unchanged_state_verified": true
    })
}

fn build_valid_packet() -> Value {
    json!({
        "schema_version": M5_HANDOFF_PACKET_SCHEMA,
        "freeze": {"commit": A40, "tree": B40},
        "evidence_manifest_sha256": hex64('c'),
        "df07_pairs": [
            timing_pair("time-to-first-saved-change"),
            timing_pair("hot-main-1000-writers")
        ],
        "experiment1_rows": experiment_rows(),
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
            "df02_matrix_report_sha256": hex64('d'),
            "df07_evidence_manifest_sha256": hex64('c')
        },
        "reviews": {
            "performance_ledger_artifact_sha256": hex64('a'),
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

fn base_valid_packet() -> &'static Value {
    static PACKET: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    PACKET.get_or_init(build_valid_packet)
}

fn valid_packet() -> Value {
    base_valid_packet().clone()
}

fn with_packet_file<T>(
    packet: &Value,
    verify: impl FnOnce(&Path) -> Result<T, AdapterError>,
) -> Result<T, AdapterError> {
    static NEXT_FILE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let unique = NEXT_FILE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pqvcs-m5-handoff-adapter-test-{}-{unique}.json",
        std::process::id()
    ));
    fs::write(
        &path,
        serde_json::to_vec(packet).expect("test packet serializes"),
    )
    .expect("test packet writes");
    let result = verify(&path);
    let _ = fs::remove_file(&path);
    result
}

fn verify_json(packet: &Value) -> Result<M5HandoffReport, AdapterError> {
    verify_m5_handoff_packet_value(packet, A40, B40)
}

fn verify_capability_json(packet: &Value) -> Result<M5BuildEvidenceInput, AdapterError> {
    verify_m5_handoff_capability_value(packet, A40, B40)
}

#[test]
fn strict_packet_positive_closes_without_implying_m5_authorization() {
    let report = with_packet_file(base_valid_packet(), |path| {
        verify_m5_handoff_packet(path, A40, B40)
    })
    .expect("valid strict packet");
    assert_eq!(report.df07_rows, 2);
    assert_eq!(report.experiment1_rows, 48);
    assert_eq!(
        report.hot_main_qualification,
        HotMainQualification::Qualified
    );
}

#[test]
fn closed_packet_produces_build_evidence_input_without_change_authorization() {
    let capability = verify_capability_json(base_valid_packet()).expect("valid strict packet");
    assert_eq!(capability.freeze_commit, A40);
    assert_eq!(capability.freeze_tree, B40);
    assert_eq!(capability.evidence_manifest_sha256, hex64('c'));
    assert_eq!(capability.report.df07_rows, 2);
    assert_eq!(capability.report.experiment1_rows, 48);
    assert_eq!(
        capability.performance_qualification(),
        HotMainQualification::Qualified
    );
    assert_eq!(
        capability.producer_build_id(),
        format!("m5-handoff-evidence/sha256/{}", hex64('c'))
    );
    assert!(!capability.authorizes_per_change());
}

#[test]
fn not_qualified_performance_is_evidence_not_change_authorization() {
    let mut packet = valid_packet();
    packet["hot_main"]["pass_bar"]["signing_time_published"] = json!(false);
    let capability = verify_capability_json(&packet).expect("exact failed target is evidence");
    assert_eq!(
        capability.performance_qualification(),
        HotMainQualification::NotQualified
    );
    assert!(!capability.report.pass_bar.all_passed);
    assert!(!capability.authorizes_per_change());
}

#[test]
fn unknown_packet_field_is_rejected_before_gate_evaluation() {
    let mut packet = valid_packet();
    packet
        .as_object_mut()
        .expect("packet object")
        .insert("process_success".to_string(), Value::Bool(true));
    let error = verify_json(&packet).expect_err("unknown fields are not evidence");
    assert!(matches!(error, AdapterError::Shape(_)));
    assert!(error
        .to_string()
        .contains("unexpected field process_success"));
}

#[test]
fn mutant_packet_surfaces_exact_core_refusal() {
    let mut packet = valid_packet();
    packet["reviews"]["storage_packing"]["garbage_collection_explicitly_excluded"] =
        Value::Bool(false);
    let error = verify_json(&packet).expect_err("GC substitution refuses");
    assert!(matches!(
        error,
        AdapterError::M5Handoff(
            pqvcs_server_qualification::m5_handoff::M5HandoffError::GarbageCollectionSubstitution
        )
    ));
}
