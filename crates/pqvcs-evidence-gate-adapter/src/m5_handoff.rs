//! JSON adapter for the task 8.2 M5 handoff evidence checker.
//!
//! The adapter strictly parses one immutable packet and forwards exact facts
//! to the sans-I/O checker. It does not execute benchmarks, infer measurement
//! labels from host success, inspect performance artifacts, or authorize M5.

use std::fs;
use std::path::Path;

use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};
use pqvcs_server_qualification::m4_experiment2::PassBarMeasurement;
use pqvcs_server_qualification::m5_handoff::{
    evaluate_m5_handoff_capability, ArtifactPins, Experiment1Algorithm, Experiment1LogMetrics,
    Experiment1Measurement, Experiment1Row, HandoffReviews, HotMainEvidence, M5BuildEvidenceInput,
    M5HandoffPacket, M5HandoffReport, MatchedTimingPair, ReviewDisposition, StoragePackingReview,
    TimingDistribution, TimingRun, TimingWorkload, TopicReview,
};
use pqvcs_server_qualification::storage_performance::{MeasurementScope, PerformanceResultLabel};
use serde_json::Value;

use crate::{array, boolean, input, shape, text, AdapterError};

fn require_keys(value: &Value, path: &str, keys: &[&str]) -> Result<(), AdapterError> {
    let object = value
        .as_object()
        .ok_or_else(|| shape(path, "expected object"))?;
    for key in object.keys() {
        if !keys.contains(&key.as_str()) {
            return Err(shape(path, format!("unexpected field {key}")));
        }
    }
    Ok(())
}

fn object<'a>(value: &'a Value, path: &str, key: &str) -> Result<&'a Value, AdapterError> {
    value
        .get(key)
        .filter(|value| value.is_object())
        .ok_or_else(|| shape(path, format!("missing object field {key}")))
}

fn count_u64(value: &Value, path: &str, key: &str) -> Result<u64, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| shape(path, format!("missing nonnegative integer field {key}")))
}

fn count_u32(value: &Value, path: &str, key: &str) -> Result<u32, AdapterError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| shape(path, format!("missing u32 field {key}")))
}

fn parse_freeze<'a>(value: &'a Value, path: &str) -> Result<FreezeTree<'a>, AdapterError> {
    require_keys(value, path, &["commit", "tree"])?;
    Ok(FreezeTree {
        commit: text(value, path, "commit")?,
        tree: text(value, path, "tree")?,
    })
}

fn parse_platform(value: &Value, path: &str) -> Result<HostPlatform, AdapterError> {
    match text(value, path, "platform")? {
        "linux" => Ok(HostPlatform::Linux),
        "windows" => Ok(HostPlatform::Windows),
        other => Err(shape(path, format!("unsupported platform {other}"))),
    }
}

fn parse_workload(value: &Value, path: &str) -> Result<TimingWorkload, AdapterError> {
    match text(value, path, "workload")? {
        "time-to-first-saved-change" => Ok(TimingWorkload::TimeToFirstSavedChange),
        "hot-main-1000-writers" => Ok(TimingWorkload::HotMain1000Writers),
        other => Err(shape(path, format!("unsupported workload {other}"))),
    }
}

fn parse_algorithm(value: &Value, path: &str) -> Result<Experiment1Algorithm, AdapterError> {
    match text(value, path, "algorithm")? {
        "composite" => Ok(Experiment1Algorithm::Composite),
        "ml-dsa-87" => Ok(Experiment1Algorithm::MlDsa87),
        "ecdsa-p384" => Ok(Experiment1Algorithm::EcdsaP384),
        other => Err(shape(path, format!("unsupported algorithm {other}"))),
    }
}

fn parse_measurement_label(
    value: &Value,
    path: &str,
) -> Result<PerformanceResultLabel, AdapterError> {
    match text(value, path, "measurement_label")? {
        "[MEASURED - CLEAN]" => Ok(PerformanceResultLabel::MeasuredClean),
        "[MEASURED - LOAD UPPER BOUND]" => Ok(PerformanceResultLabel::MeasuredLoadUpperBound),
        "[ESTIMATE]" => Ok(PerformanceResultLabel::Estimate),
        "[UNRUN]" => Ok(PerformanceResultLabel::Unrun),
        other => Err(shape(
            path,
            format!("unsupported measurement label {other}"),
        )),
    }
}

fn parse_scope(value: &Value, path: &str) -> Result<MeasurementScope, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "includes_signing",
            "includes_verification",
            "includes_fsync",
            "includes_network",
            "includes_witness_coverage",
        ],
    )?;
    Ok(MeasurementScope {
        includes_signing: boolean(value, path, "includes_signing")?,
        includes_verification: boolean(value, path, "includes_verification")?,
        includes_fsync: boolean(value, path, "includes_fsync")?,
        includes_network: boolean(value, path, "includes_network")?,
        includes_witness_coverage: boolean(value, path, "includes_witness_coverage")?,
    })
}

fn parse_pins<'a>(value: &'a Value, path: &str) -> Result<ArtifactPins<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "host_fingerprint_sha256",
            "environment_sha256",
            "input_sha256",
            "executable_sha256",
            "dependency_sha256",
            "command_trace_sha256",
            "output_artifact_sha256",
        ],
    )?;
    Ok(ArtifactPins {
        host_fingerprint_sha256: text(value, path, "host_fingerprint_sha256")?,
        environment_sha256: text(value, path, "environment_sha256")?,
        input_sha256: text(value, path, "input_sha256")?,
        executable_sha256: text(value, path, "executable_sha256")?,
        dependency_sha256: text(value, path, "dependency_sha256")?,
        command_trace_sha256: text(value, path, "command_trace_sha256")?,
        output_artifact_sha256: text(value, path, "output_artifact_sha256")?,
    })
}

fn parse_distribution<'a>(
    value: &'a Value,
    path: &str,
) -> Result<TimingDistribution<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "span",
            "sample_count",
            "censored_count",
            "denominator",
            "min_ns",
            "median_ns",
            "p95_ns",
            "p99_ns",
            "max_ns",
            "samples_artifact_sha256",
        ],
    )?;
    Ok(TimingDistribution {
        span: text(value, path, "span")?,
        sample_count: count_u64(value, path, "sample_count")?,
        censored_count: count_u64(value, path, "censored_count")?,
        denominator: count_u64(value, path, "denominator")?,
        min_ns: count_u64(value, path, "min_ns")?,
        median_ns: count_u64(value, path, "median_ns")?,
        p95_ns: count_u64(value, path, "p95_ns")?,
        p99_ns: count_u64(value, path, "p99_ns")?,
        max_ns: count_u64(value, path, "max_ns")?,
        samples_artifact_sha256: text(value, path, "samples_artifact_sha256")?,
    })
}

fn parse_timing_run<'a>(value: &'a Value, path: &str) -> Result<TimingRun<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "platform",
            "workload",
            "measurement_label",
            "measurement_scope",
            "pins",
            "clean_idle_verified",
            "spans",
            "overlapping_span_accounting",
            "censored_tail_accounting",
        ],
    )?;
    let scope = object(value, path, "measurement_scope")?;
    let pins = object(value, path, "pins")?;
    let mut spans = Vec::new();
    for (index, row) in array(value, path, "spans")?.iter().enumerate() {
        spans.push(parse_distribution(row, &format!("{path}.spans[{index}]"))?);
    }
    Ok(TimingRun {
        schema_version: text(value, path, "schema_version")?,
        platform: parse_platform(value, path)?,
        workload: parse_workload(value, path)?,
        measurement_label: parse_measurement_label(value, path)?,
        measurement_scope: parse_scope(scope, &format!("{path}.measurement_scope"))?,
        pins: parse_pins(pins, &format!("{path}.pins"))?,
        clean_idle_verified: boolean(value, path, "clean_idle_verified")?,
        spans,
        overlapping_span_accounting: boolean(value, path, "overlapping_span_accounting")?,
        censored_tail_accounting: boolean(value, path, "censored_tail_accounting")?,
    })
}

fn parse_timing_pair<'a>(
    value: &'a Value,
    path: &str,
) -> Result<MatchedTimingPair<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "original",
            "rerun",
            "rerun_original_artifact_sha256",
            "comparison_artifact_sha256",
            "original_artifacts_preserved",
            "independent_rerun_verified",
        ],
    )?;
    let original = object(value, path, "original")?;
    let rerun = object(value, path, "rerun")?;
    Ok(MatchedTimingPair {
        original: parse_timing_run(original, &format!("{path}.original"))?,
        rerun: parse_timing_run(rerun, &format!("{path}.rerun"))?,
        rerun_original_artifact_sha256: text(value, path, "rerun_original_artifact_sha256")?,
        comparison_artifact_sha256: text(value, path, "comparison_artifact_sha256")?,
        original_artifacts_preserved: boolean(value, path, "original_artifacts_preserved")?,
        independent_rerun_verified: boolean(value, path, "independent_rerun_verified")?,
    })
}

fn parse_log_metrics(value: &Value, path: &str) -> Result<Experiment1LogMetrics, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "append_time_median_ns",
            "append_time_p99_ns",
            "bytes_per_action_median",
            "bytes_per_action_max",
            "checkpoint_sign_time_median_ns",
            "checkpoint_sign_time_p99_ns",
            "full_log_verify_time_ns",
            "log_verification_passed",
        ],
    )?;
    Ok(Experiment1LogMetrics {
        append_time_median_ns: count_u64(value, path, "append_time_median_ns")?,
        append_time_p99_ns: count_u64(value, path, "append_time_p99_ns")?,
        bytes_per_action_median: count_u64(value, path, "bytes_per_action_median")?,
        bytes_per_action_max: count_u64(value, path, "bytes_per_action_max")?,
        checkpoint_sign_time_median_ns: count_u64(value, path, "checkpoint_sign_time_median_ns")?,
        checkpoint_sign_time_p99_ns: count_u64(value, path, "checkpoint_sign_time_p99_ns")?,
        full_log_verify_time_ns: count_u64(value, path, "full_log_verify_time_ns")?,
        log_verification_passed: boolean(value, path, "log_verification_passed")?,
    })
}

fn parse_experiment_measurement<'a>(
    value: &'a Value,
    path: &str,
) -> Result<Experiment1Measurement<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "pins",
            "sign_time_median_ns",
            "sign_time_p99_ns",
            "verify_time_median_ns",
            "verify_time_p99_ns",
            "throughput_milli_actions_per_second",
            "log_metrics",
        ],
    )?;
    let pins = object(value, path, "pins")?;
    let log_metrics = match value.get("log_metrics") {
        Some(row) if row.is_object() => {
            Some(parse_log_metrics(row, &format!("{path}.log_metrics"))?)
        }
        Some(row) if row.is_null() => None,
        _ => return Err(shape(path, "log_metrics must be an object or null")),
    };
    Ok(Experiment1Measurement {
        pins: parse_pins(pins, &format!("{path}.pins"))?,
        sign_time_median_ns: count_u64(value, path, "sign_time_median_ns")?,
        sign_time_p99_ns: count_u64(value, path, "sign_time_p99_ns")?,
        verify_time_median_ns: count_u64(value, path, "verify_time_median_ns")?,
        verify_time_p99_ns: count_u64(value, path, "verify_time_p99_ns")?,
        throughput_milli_actions_per_second: count_u64(
            value,
            path,
            "throughput_milli_actions_per_second",
        )?,
        log_metrics,
    })
}

fn parse_experiment_row<'a>(
    value: &'a Value,
    path: &str,
) -> Result<Experiment1Row<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "algorithm",
            "writers",
            "change_size_bytes",
            "actions",
            "batch_size",
            "original",
            "rerun",
            "rerun_original_artifact_sha256",
            "comparison_artifact_sha256",
            "original_artifacts_preserved",
            "independent_rerun_verified",
        ],
    )?;
    let original = object(value, path, "original")?;
    let rerun = object(value, path, "rerun")?;
    Ok(Experiment1Row {
        algorithm: parse_algorithm(value, path)?,
        writers: count_u32(value, path, "writers")?,
        change_size_bytes: count_u32(value, path, "change_size_bytes")?,
        actions: count_u32(value, path, "actions")?,
        batch_size: count_u32(value, path, "batch_size")?,
        original: parse_experiment_measurement(original, &format!("{path}.original"))?,
        rerun: parse_experiment_measurement(rerun, &format!("{path}.rerun"))?,
        rerun_original_artifact_sha256: text(value, path, "rerun_original_artifact_sha256")?,
        comparison_artifact_sha256: text(value, path, "comparison_artifact_sha256")?,
        original_artifacts_preserved: boolean(value, path, "original_artifacts_preserved")?,
        independent_rerun_verified: boolean(value, path, "independent_rerun_verified")?,
    })
}

fn parse_disposition(value: &Value, path: &str) -> Result<ReviewDisposition, AdapterError> {
    match text(value, path, "disposition")? {
        "accepted-for-m5" => Ok(ReviewDisposition::AcceptedForM5),
        "deferred-to-m5" => Ok(ReviewDisposition::DeferredToM5),
        "rejected-for-m5" => Ok(ReviewDisposition::RejectedForM5),
        other => Err(shape(path, format!("unsupported disposition {other}"))),
    }
}

fn parse_topic_review<'a>(value: &'a Value, path: &str) -> Result<TopicReview<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "disposition",
            "owner",
            "review_artifact_sha256",
            "positive_artifact_sha256",
            "intended_mutant_artifact_sha256",
            "mutant_error_position",
            "unchanged_state_verified",
        ],
    )?;
    Ok(TopicReview {
        disposition: parse_disposition(value, path)?,
        owner: text(value, path, "owner")?,
        review_artifact_sha256: text(value, path, "review_artifact_sha256")?,
        positive_artifact_sha256: text(value, path, "positive_artifact_sha256")?,
        intended_mutant_artifact_sha256: text(value, path, "intended_mutant_artifact_sha256")?,
        mutant_error_position: text(value, path, "mutant_error_position")?,
        unchanged_state_verified: boolean(value, path, "unchanged_state_verified")?,
    })
}

fn parse_reviews<'a>(value: &'a Value, path: &str) -> Result<HandoffReviews<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "performance_ledger_artifact_sha256",
            "branches",
            "workspaces",
            "storage_packing",
        ],
    )?;
    let branches = object(value, path, "branches")?;
    let workspaces = object(value, path, "workspaces")?;
    let storage_value = object(value, path, "storage_packing")?;
    require_keys(
        storage_value,
        &format!("{path}.storage_packing"),
        &[
            "review",
            "garbage_collection_explicitly_excluded",
            "object_reclamation_verified_absent",
            "history_rewrite_verified_absent",
        ],
    )?;
    let storage_review = object(storage_value, &format!("{path}.storage_packing"), "review")?;
    Ok(HandoffReviews {
        performance_ledger_artifact_sha256: text(
            value,
            path,
            "performance_ledger_artifact_sha256",
        )?,
        branches: parse_topic_review(branches, &format!("{path}.branches"))?,
        workspaces: parse_topic_review(workspaces, &format!("{path}.workspaces"))?,
        storage_packing: StoragePackingReview {
            review: parse_topic_review(storage_review, &format!("{path}.storage_packing.review"))?,
            garbage_collection_explicitly_excluded: boolean(
                storage_value,
                &format!("{path}.storage_packing"),
                "garbage_collection_explicitly_excluded",
            )?,
            object_reclamation_verified_absent: boolean(
                storage_value,
                &format!("{path}.storage_packing"),
                "object_reclamation_verified_absent",
            )?,
            history_rewrite_verified_absent: boolean(
                storage_value,
                &format!("{path}.storage_packing"),
                "history_rewrite_verified_absent",
            )?,
        },
    })
}

fn parse_pass_bar(value: &Value, path: &str) -> Result<PassBarMeasurement, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "median_land_ms_1000_writers",
            "bytes_per_signed_action_cap",
            "signing_time_published",
            "verification_time_published",
            "tier1_additional_fetch_basis_points",
            "tier2_audit_entries",
            "tier2_audit_elapsed_ms",
        ],
    )?;
    let cap = match value.get("bytes_per_signed_action_cap") {
        Some(row) if row.is_null() => None,
        Some(row) => row.as_u64().map(Some).ok_or_else(|| {
            shape(
                path,
                "bytes_per_signed_action_cap must be null or a nonnegative integer",
            )
        })?,
        None => return Err(shape(path, "missing bytes_per_signed_action_cap")),
    };
    Ok(PassBarMeasurement {
        median_land_ms_1000_writers: count_u64(value, path, "median_land_ms_1000_writers")?,
        bytes_per_signed_action_cap: cap,
        signing_time_published: boolean(value, path, "signing_time_published")?,
        verification_time_published: boolean(value, path, "verification_time_published")?,
        tier1_additional_fetch_basis_points: count_u32(
            value,
            path,
            "tier1_additional_fetch_basis_points",
        )?,
        tier2_audit_entries: count_u64(value, path, "tier2_audit_entries")?,
        tier2_audit_elapsed_ms: count_u64(value, path, "tier2_audit_elapsed_ms")?,
    })
}

fn parse_hot_main<'a>(value: &'a Value, path: &str) -> Result<HotMainEvidence<'a>, AdapterError> {
    require_keys(
        value,
        path,
        &[
            "writers",
            "max_in_flight",
            "pass_bar",
            "df02_matrix_report_sha256",
            "df07_evidence_manifest_sha256",
        ],
    )?;
    let pass_bar = object(value, path, "pass_bar")?;
    Ok(HotMainEvidence {
        writers: count_u32(value, path, "writers")?,
        max_in_flight: count_u32(value, path, "max_in_flight")?,
        pass_bar: parse_pass_bar(pass_bar, &format!("{path}.pass_bar"))?,
        df02_matrix_report_sha256: text(value, path, "df02_matrix_report_sha256")?,
        df07_evidence_manifest_sha256: text(value, path, "df07_evidence_manifest_sha256")?,
    })
}

fn parse_packet<'a>(value: &'a Value) -> Result<M5HandoffPacket<'a>, AdapterError> {
    let path = "m5_handoff_packet";
    require_keys(
        value,
        path,
        &[
            "schema_version",
            "freeze",
            "evidence_manifest_sha256",
            "df07_pairs",
            "experiment1_rows",
            "hot_main",
            "reviews",
        ],
    )?;
    let freeze = object(value, path, "freeze")?;
    let mut df07_pairs = Vec::new();
    for (index, row) in array(value, path, "df07_pairs")?.iter().enumerate() {
        df07_pairs.push(parse_timing_pair(
            row,
            &format!("{path}.df07_pairs[{index}]"),
        )?);
    }
    let mut experiment1_rows = Vec::new();
    for (index, row) in array(value, path, "experiment1_rows")?.iter().enumerate() {
        experiment1_rows.push(parse_experiment_row(
            row,
            &format!("{path}.experiment1_rows[{index}]"),
        )?);
    }
    let hot_main = object(value, path, "hot_main")?;
    let reviews = object(value, path, "reviews")?;
    Ok(M5HandoffPacket {
        schema_version: text(value, path, "schema_version")?,
        freeze: parse_freeze(freeze, &format!("{path}.freeze"))?,
        evidence_manifest_sha256: text(value, path, "evidence_manifest_sha256")?,
        df07_pairs,
        experiment1_rows,
        hot_main: parse_hot_main(hot_main, &format!("{path}.hot_main"))?,
        reviews: parse_reviews(reviews, &format!("{path}.reviews"))?,
    })
}

/// Parses and evaluates one immutable M5 handoff packet against exact
/// externally supplied freeze object IDs, returning the build/evidence
/// capability input derived from that validated packet.
///
/// The returned input is producer-build provenance and performance evidence
/// only. It does not authorize any individual M5 change.
pub fn verify_m5_handoff_capability(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<M5BuildEvidenceInput, AdapterError> {
    let bytes = fs::read(path).map_err(|error| input(path, error))?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| input(path, error))?;
    let packet = parse_packet(&value)?;
    evaluate_m5_handoff_capability(FreezeTree { commit, tree }, &packet)
        .map_err(AdapterError::M5Handoff)
}

/// Parses and evaluates one immutable M5 handoff packet against exact
/// externally supplied freeze object IDs.
pub fn verify_m5_handoff_packet(
    path: &Path,
    commit: &str,
    tree: &str,
) -> Result<M5HandoffReport, AdapterError> {
    verify_m5_handoff_capability(path, commit, tree).map(|capability| capability.report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_qualification::m4_experiment2::NH13_SPAN_NAMES;
    use pqvcs_server_qualification::m5_handoff::{
        HotMainQualification, DF07_TIMING_RUN_SCHEMA, EXPERIMENT1_ACTIONS_PER_CONFIG,
        EXPERIMENT1_BATCH_SIZE, EXPERIMENT1_CHANGE_SIZES, EXPERIMENT1_WRITERS,
        HOT_MAIN_END_TO_END_SPAN, M5_HANDOFF_PACKET_SCHEMA, TIME_TO_FIRST_SAVED_CHANGE_SPAN,
    };
    use serde_json::json;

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

    fn valid_packet() -> Value {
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
        with_packet_file(packet, |path| verify_m5_handoff_packet(path, A40, B40))
    }

    fn verify_capability_json(packet: &Value) -> Result<M5BuildEvidenceInput, AdapterError> {
        with_packet_file(packet, |path| verify_m5_handoff_capability(path, A40, B40))
    }

    #[test]
    fn strict_packet_positive_closes_without_implying_m5_authorization() {
        let report = verify_json(&valid_packet()).expect("valid strict packet");
        assert_eq!(report.df07_rows, 2);
        assert_eq!(report.experiment1_rows, 48);
        assert_eq!(
            report.hot_main_qualification,
            HotMainQualification::Qualified
        );
    }

    #[test]
    fn closed_packet_produces_build_evidence_input_without_change_authorization() {
        let capability = verify_capability_json(&valid_packet()).expect("valid strict packet");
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
}
