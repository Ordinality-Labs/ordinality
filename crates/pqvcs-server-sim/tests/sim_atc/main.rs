//! Kernel-independent integration tests (shard 3) for `pqvcs-server-sim`.

#[path = "../integration/at02_at18_at19_publication_recovery.rs"]
mod at02_at18_at19_publication_recovery;
#[path = "../integration/at02_publication_pairs.rs"]
mod at02_publication_pairs;
#[path = "../integration/at03_closure_backup_restore.rs"]
mod at03_closure_backup_restore;
#[path = "../integration/at04_log_config.rs"]
mod at04_log_config;
#[path = "../integration/at06_at18_warm_artifact.rs"]
mod at06_at18_warm_artifact;
#[path = "../integration/at06_atc13_release_closure.rs"]
mod at06_atc13_release_closure;
#[path = "../integration/at06_atc18_artifact_export.rs"]
mod at06_atc18_artifact_export;
#[path = "../integration/at07_conditional_strict_adapter.rs"]
mod at07_conditional_strict_adapter;
#[path = "../integration/at07_strict_readiness.rs"]
mod at07_strict_readiness;
#[path = "../integration/at08_atc08_delivery_predicate.rs"]
mod at08_atc08_delivery_predicate;
#[path = "../integration/at08_preseal_issuance.rs"]
mod at08_preseal_issuance;
#[path = "../integration/at12_durable_cas.rs"]
mod at12_durable_cas;
#[path = "../integration/at18_at19_witness_intake_reconciliation.rs"]
mod at18_at19_witness_intake_reconciliation;
#[path = "../integration/at18_network_faults.rs"]
mod at18_network_faults;
#[path = "../integration/at19_determinism_seams.rs"]
mod at19_determinism_seams;
#[path = "../integration/at20_atc18_history_horizon.rs"]
mod at20_atc18_history_horizon;
#[path = "../integration/atc02_atc12_operations_automation.rs"]
mod atc02_atc12_operations_automation;
#[path = "../integration/atc02_closure_backup.rs"]
mod atc02_closure_backup;
#[path = "../integration/atc08_json_cli_parity.rs"]
mod atc08_json_cli_parity;
#[path = "../integration/atc12_at09_history_checker.rs"]
mod atc12_at09_history_checker;
#[path = "../integration/atc12_at09_real_crash_matrix.rs"]
mod atc12_at09_real_crash_matrix;
#[path = "../integration/atc18_export_parity.rs"]
mod atc18_export_parity;
#[path = "../integration/atc18_prepare_conditional_cas.rs"]
mod atc18_prepare_conditional_cas;
#[path = "../integration/atc21_at13_operations_guide.rs"]
mod atc21_at13_operations_guide;
#[path = "../integration/atc21_atc11_profile_promotion.rs"]
mod atc21_atc11_profile_promotion;
#[path = "../integration/atc21_evidence_operations_checkpoint.rs"]
mod atc21_evidence_operations_checkpoint;
#[path = "../common/mod.rs"]
mod common;
#[path = "../integration/m6_scope.rs"]
mod m6_scope;
#[path = "../integration/m7_witness_rotation.rs"]
mod m7_witness_rotation;
#[path = "../integration/measurement_checkpoint.rs"]
mod measurement_checkpoint;
