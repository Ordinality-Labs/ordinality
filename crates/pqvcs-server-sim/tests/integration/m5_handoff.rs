//! Integration evidence tests for the M4 task-8.2 M5 handoff checker.

use pqvcs_server_qualification::evidence_gate::{FreezeTree, HostPlatform};
use pqvcs_server_qualification::m4_experiment2::{PassBarMeasurement, NH13_SPAN_NAMES};
use pqvcs_server_qualification::m5_handoff::{
    evaluate_m5_handoff, ArtifactPins, Experiment1Algorithm, Experiment1LogMetrics,
    Experiment1Measurement, Experiment1Row, HandoffReviews, HotMainEvidence, HotMainQualification,
    M5HandoffError, M5HandoffPacket, MatchedTimingPair, ReviewDisposition, StoragePackingReview,
    TimingDistribution, TimingRun, TimingWorkload, TopicReview, DF07_TIMING_RUN_SCHEMA,
    EXPERIMENT1_ACTIONS_PER_CONFIG, EXPERIMENT1_BATCH_SIZE, EXPERIMENT1_CHANGE_SIZES,
    EXPERIMENT1_WRITERS, HOT_MAIN_END_TO_END_SPAN, M5_HANDOFF_PACKET_SCHEMA,
    TIME_TO_FIRST_SAVED_CHANGE_SPAN,
};
use pqvcs_server_qualification::storage_performance::{MeasurementScope, PerformanceResultLabel};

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

fn hex64(fill: char) -> &'static str {
    match fill {
        'a' => A64,
        'b' => B64,
        'c' => C64,
        'd' => D64,
        'e' => E64,
        'f' => F64,
        '0' => ZERO64,
        '1' => ONE64,
        '2' => TWO64,
        '3' => THREE64,
        '4' => FOUR64,
        '5' => FIVE64,
        '6' => SIX64,
        '7' => SEVEN64,
        _ => panic!("unsupported test digest fill"),
    }
}

fn pins(output: char) -> ArtifactPins<'static> {
    ArtifactPins {
        host_fingerprint_sha256: ZERO64,
        environment_sha256: ONE64,
        input_sha256: TWO64,
        executable_sha256: THREE64,
        dependency_sha256: FOUR64,
        command_trace_sha256: FIVE64,
        output_artifact_sha256: hex64(output),
    }
}

fn distribution(span: &'static str, median_ns: u64) -> TimingDistribution<'static> {
    let p95 = median_ns.saturating_add(10);
    let p99 = p95.saturating_add(10);
    TimingDistribution {
        span,
        sample_count: 100,
        censored_count: if span == "independent_witnessed_coverage" {
            2
        } else {
            0
        },
        denominator: if span == "independent_witnessed_coverage" {
            102
        } else {
            100
        },
        min_ns: 1,
        median_ns,
        p95_ns: p95,
        p99_ns: p99,
        max_ns: p99.saturating_add(10),
        samples_artifact_sha256: SIX64,
    }
}

fn spans(workload: TimingWorkload) -> Vec<TimingDistribution<'static>> {
    let mut rows: Vec<_> = NH13_SPAN_NAMES
        .iter()
        .map(|span| distribution(span, 100))
        .collect();
    match workload {
        TimingWorkload::TimeToFirstSavedChange => {
            rows.push(distribution(TIME_TO_FIRST_SAVED_CHANGE_SPAN, 700));
        }
        TimingWorkload::HotMain1000Writers => {
            rows.push(distribution(HOT_MAIN_END_TO_END_SPAN, 800_000_000));
        }
    }
    rows
}

fn timing_run(workload: TimingWorkload, output: char) -> TimingRun<'static> {
    TimingRun {
        schema_version: DF07_TIMING_RUN_SCHEMA,
        platform: HostPlatform::Linux,
        workload,
        measurement_label: PerformanceResultLabel::MeasuredClean,
        measurement_scope: MeasurementScope::COMPLETE,
        pins: pins(output),
        clean_idle_verified: true,
        spans: spans(workload),
        overlapping_span_accounting: true,
        censored_tail_accounting: true,
    }
}

fn timing_pair(workload: TimingWorkload) -> MatchedTimingPair<'static> {
    MatchedTimingPair {
        original: timing_run(workload, 'e'),
        rerun: timing_run(workload, 'f'),
        rerun_original_artifact_sha256: E64,
        comparison_artifact_sha256: SEVEN64,
        original_artifacts_preserved: true,
        independent_rerun_verified: true,
    }
}

fn log_metrics() -> Experiment1LogMetrics {
    Experiment1LogMetrics {
        append_time_median_ns: 100,
        append_time_p99_ns: 120,
        bytes_per_action_median: 2048,
        bytes_per_action_max: 4096,
        checkpoint_sign_time_median_ns: 50,
        checkpoint_sign_time_p99_ns: 60,
        full_log_verify_time_ns: 1000,
        log_verification_passed: true,
    }
}

fn experiment_measurement(
    algorithm: Experiment1Algorithm,
    output: char,
) -> Experiment1Measurement<'static> {
    Experiment1Measurement {
        pins: pins(output),
        sign_time_median_ns: 20,
        sign_time_p99_ns: 30,
        verify_time_median_ns: 40,
        verify_time_p99_ns: 50,
        throughput_milli_actions_per_second: 10_000,
        log_metrics: (algorithm != Experiment1Algorithm::EcdsaP384).then(log_metrics),
    }
}

fn experiment1_rows() -> Vec<Experiment1Row<'static>> {
    let mut rows = Vec::new();
    for algorithm in Experiment1Algorithm::all() {
        for writers in EXPERIMENT1_WRITERS {
            for change_size_bytes in EXPERIMENT1_CHANGE_SIZES {
                rows.push(Experiment1Row {
                    algorithm,
                    writers,
                    change_size_bytes,
                    actions: EXPERIMENT1_ACTIONS_PER_CONFIG,
                    batch_size: EXPERIMENT1_BATCH_SIZE,
                    original: experiment_measurement(algorithm, 'e'),
                    rerun: experiment_measurement(algorithm, 'f'),
                    rerun_original_artifact_sha256: E64,
                    comparison_artifact_sha256: SEVEN64,
                    original_artifacts_preserved: true,
                    independent_rerun_verified: true,
                });
            }
        }
    }
    rows
}

fn topic(disposition: ReviewDisposition, artifact: &'static str) -> TopicReview<'static> {
    TopicReview {
        disposition,
        owner: "m5-performance-owner",
        review_artifact_sha256: artifact,
        positive_artifact_sha256: A64,
        intended_mutant_artifact_sha256: B64,
        mutant_error_position: "test intended-mutant-position",
        unchanged_state_verified: true,
    }
}

fn pass_bar(median_ms: u64) -> PassBarMeasurement {
    PassBarMeasurement {
        median_land_ms_1000_writers: median_ms,
        bytes_per_signed_action_cap: None,
        signing_time_published: true,
        verification_time_published: true,
        tier1_additional_fetch_basis_points: 999,
        tier2_audit_entries: 30_000,
        tier2_audit_elapsed_ms: 59_999,
    }
}

fn valid_packet() -> M5HandoffPacket<'static> {
    M5HandoffPacket {
        schema_version: M5_HANDOFF_PACKET_SCHEMA,
        freeze: FreezeTree {
            commit: A40,
            tree: B40,
        },
        evidence_manifest_sha256: C64,
        df07_pairs: vec![
            timing_pair(TimingWorkload::TimeToFirstSavedChange),
            timing_pair(TimingWorkload::HotMain1000Writers),
        ],
        experiment1_rows: experiment1_rows(),
        hot_main: HotMainEvidence {
            writers: 1000,
            max_in_flight: 1000,
            pass_bar: pass_bar(800),
            df02_matrix_report_sha256: D64,
            df07_evidence_manifest_sha256: C64,
        },
        reviews: HandoffReviews {
            performance_ledger_artifact_sha256: A64,
            branches: topic(ReviewDisposition::AcceptedForM5, D64),
            workspaces: topic(ReviewDisposition::DeferredToM5, E64),
            storage_packing: StoragePackingReview {
                review: topic(ReviewDisposition::AcceptedForM5, F64),
                garbage_collection_explicitly_excluded: true,
                object_reclamation_verified_absent: true,
                history_rewrite_verified_absent: true,
            },
        },
    }
}

fn expected_freeze() -> FreezeTree<'static> {
    FreezeTree {
        commit: A40,
        tree: B40,
    }
}

fn evaluate(
    packet: &M5HandoffPacket<'static>,
) -> Result<pqvcs_server_qualification::m5_handoff::M5HandoffReport, M5HandoffError> {
    evaluate_m5_handoff(expected_freeze(), packet)
}

#[test]
fn complete_m5_handoff_evidence_closes_matrix_and_qualifies_hot_main() {
    let report = evaluate(&valid_packet()).expect("complete exact evidence is accepted");
    assert_eq!(report.schema, M5_HANDOFF_PACKET_SCHEMA);
    assert_eq!(report.df07_rows, 2);
    assert_eq!(report.experiment1_rows, 48);
    assert_eq!(report.review_topics, 3);
    assert!(report.pass_bar.all_passed);
    assert_eq!(
        report.hot_main_qualification,
        HotMainQualification::Qualified
    );
}

#[test]
fn missing_time_to_first_saved_change_row_is_exact_non_pass() {
    let mut packet = valid_packet();
    packet
        .df07_pairs
        .retain(|pair| pair.original.workload != TimingWorkload::TimeToFirstSavedChange);
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::MissingDf07Row(
            "linux/time-to-first-saved-change"
        ))
    );
}

#[test]
fn missing_nh13_span_is_exact_non_pass() {
    let mut packet = valid_packet();
    packet.df07_pairs[0]
        .rerun
        .spans
        .retain(|span| span.span != "independent_witnessed_coverage");
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::MissingMeasurementSpan(
            "independent_witnessed_coverage"
        ))
    );
}

#[test]
fn estimate_and_load_upper_bound_labels_are_not_df07_clean_idle_evidence() {
    for label in [
        PerformanceResultLabel::Estimate,
        PerformanceResultLabel::Unrun,
        PerformanceResultLabel::MeasuredLoadUpperBound,
    ] {
        let mut packet = valid_packet();
        packet.df07_pairs[0].rerun.measurement_label = label;
        assert_eq!(
            evaluate(&packet),
            Err(M5HandoffError::InvalidMeasurement("timing.cleanIdleScope")),
            "{label:?}"
        );
    }
}

#[test]
fn copied_original_output_is_not_an_independent_matched_rerun() {
    let mut packet = valid_packet();
    packet.df07_pairs[0].rerun.pins.output_artifact_sha256 = E64;
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::TimingPairMismatch("rerunCopiedOriginal"))
    );
}

#[test]
fn mismatched_input_pin_is_not_matched_host_evidence() {
    let mut packet = valid_packet();
    packet.df07_pairs[0].rerun.pins.input_sha256 = A64;
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::TimingPairMismatch("hostOrInputs"))
    );
}

#[test]
fn windows_rows_are_valid_but_never_substitute_for_linux_df07_rows() {
    let mut packet = valid_packet();
    for pair in &mut packet.df07_pairs {
        pair.original.platform = HostPlatform::Windows;
        pair.rerun.platform = HostPlatform::Windows;
    }
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::MissingDf07Row(
            "linux/time-to-first-saved-change"
        ))
    );
}

#[test]
fn missing_experiment1_matrix_row_is_exact_non_pass() {
    let mut packet = valid_packet();
    packet.experiment1_rows.retain(|row| {
        !(row.algorithm == Experiment1Algorithm::Composite
            && row.writers == 1
            && row.change_size_bytes == 500)
    });
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::MissingExperiment1Row {
            algorithm: Experiment1Algorithm::Composite,
            writers: 1,
            change_size_bytes: 500,
        })
    );
}

#[test]
fn duplicate_experiment1_matrix_row_is_exact_non_pass() {
    let mut packet = valid_packet();
    let duplicate = packet.experiment1_rows[0];
    packet.experiment1_rows.push(duplicate);
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::DuplicateExperiment1Row {
            algorithm: Experiment1Algorithm::Composite,
            writers: 1,
            change_size_bytes: 500,
        })
    );
}

#[test]
fn raw_ecdsa_primitive_cannot_claim_log_metrics() {
    let mut packet = valid_packet();
    let row = packet
        .experiment1_rows
        .iter_mut()
        .find(|row| row.algorithm == Experiment1Algorithm::EcdsaP384)
        .expect("raw ECDSA row exists");
    row.original.log_metrics = Some(log_metrics());
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::Experiment1RowMismatch(
            "rawPrimitiveLogMetrics"
        ))
    );
}

#[test]
fn garbage_collection_cannot_substitute_for_storage_packing_review() {
    let mut packet = valid_packet();
    packet
        .reviews
        .storage_packing
        .garbage_collection_explicitly_excluded = false;
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::GarbageCollectionSubstitution)
    );
}

#[test]
fn intended_mutant_review_requires_unchanged_durable_state() {
    let mut packet = valid_packet();
    packet.reviews.branches.unchanged_state_verified = false;
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::InvalidReviewEvidence("branches"))
    );
}

#[test]
fn wrong_freeze_is_a_refusal_not_a_performance_result() {
    let mut packet = valid_packet();
    packet.freeze.tree = "cccccccccccccccccccccccccccccccccccccccc";
    assert_eq!(evaluate(&packet), Err(M5HandoffError::WrongFreezeTree));
}

#[test]
fn hot_main_pass_bar_must_be_bound_to_conservative_matched_span_statistic() {
    let mut packet = valid_packet();
    packet.hot_main.pass_bar.median_land_ms_1000_writers = 799;
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::HotMainBindingMismatch(
            "medianLandStatistic"
        ))
    );
}

#[test]
fn failed_hot_main_target_is_explicit_evidence_not_implied_success() {
    let mut packet = valid_packet();
    for pair in &mut packet.df07_pairs {
        if pair.original.workload != TimingWorkload::HotMain1000Writers {
            continue;
        }
        for span in &mut pair.original.spans {
            if span.span == HOT_MAIN_END_TO_END_SPAN {
                *span = distribution(HOT_MAIN_END_TO_END_SPAN, 1_200_000_000);
            }
        }
        for span in &mut pair.rerun.spans {
            if span.span == HOT_MAIN_END_TO_END_SPAN {
                *span = distribution(HOT_MAIN_END_TO_END_SPAN, 1_200_000_000);
            }
        }
    }
    packet.hot_main.pass_bar.median_land_ms_1000_writers = 1200;
    let report = evaluate(&packet).expect("exact failing target is still evidence");
    assert!(!report.pass_bar.all_passed);
    assert_eq!(
        report.hot_main_qualification,
        HotMainQualification::NotQualified
    );
}

#[test]
fn malformed_artifact_digest_is_exact_configuration_error() {
    let mut packet = valid_packet();
    packet.evidence_manifest_sha256 = "not-a-sha256";
    assert_eq!(
        evaluate(&packet),
        Err(M5HandoffError::InvalidConfiguration(
            "packet.evidenceManifest"
        ))
    );
}
