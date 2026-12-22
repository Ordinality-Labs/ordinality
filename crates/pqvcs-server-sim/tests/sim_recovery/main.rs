//! Kernel-independent integration tests (shard 2) for `pqvcs-server-sim`.

#[path = "../integration/at04_at06_artifact_ingest.rs"]
mod at04_at06_artifact_ingest;
#[path = "../integration/at07_default_root_signer_recovery.rs"]
mod at07_default_root_signer_recovery;
#[path = "../integration/at07_root_operation_recovery.rs"]
mod at07_root_operation_recovery;
#[path = "../integration/at08_at21_trace_oracle.rs"]
mod at08_at21_trace_oracle;
#[path = "../integration/at08_request_index.rs"]
mod at08_request_index;
#[path = "../integration/at08_verifier_status.rs"]
mod at08_verifier_status;
#[path = "../integration/at09_group_hwm.rs"]
mod at09_group_hwm;
#[path = "../integration/at15_floor_custody.rs"]
mod at15_floor_custody;
#[path = "../integration/at18_proof_serving.rs"]
mod at18_proof_serving;
#[path = "../integration/at19_client_freshness.rs"]
mod at19_client_freshness;
#[path = "../integration/at19_independent_stop_observation.rs"]
mod at19_independent_stop_observation;
#[path = "../integration/at19_monitor_f3.rs"]
mod at19_monitor_f3;
#[path = "../integration/at19_unpublished_work_determinism.rs"]
mod at19_unpublished_work_determinism;
#[path = "../integration/at20_unpublished_work_accounting.rs"]
mod at20_unpublished_work_accounting;
#[path = "../integration/atc03_physical_disposal.rs"]
mod atc03_physical_disposal;
#[path = "../integration/atc04_enrollment_pins.rs"]
mod atc04_enrollment_pins;
#[path = "../integration/atc07_atc09_at16_atc18_conditional_companion.rs"]
mod atc07_atc09_at16_atc18_conditional_companion;
#[path = "../integration/atc08_concealment_acl.rs"]
mod atc08_concealment_acl;
#[path = "../integration/atc12_at09_real_os_fault_runner.rs"]
mod atc12_at09_real_os_fault_runner;
#[path = "../integration/atc12_at09_windows_history_matrix.rs"]
mod atc12_at09_windows_history_matrix;
#[path = "../integration/atc18_http_export.rs"]
mod atc18_http_export;
#[path = "../integration/closure_checkpoint.rs"]
mod closure_checkpoint;
#[path = "../common/mod.rs"]
mod common;
#[path = "../integration/independent_acceptance.rs"]
mod independent_acceptance;
#[path = "../integration/m4_experiment2_concurrent_ide.rs"]
mod m4_experiment2_concurrent_ide;
#[path = "../integration/m5_handoff.rs"]
mod m5_handoff;
