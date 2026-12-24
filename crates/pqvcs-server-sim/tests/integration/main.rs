//! Consolidated integration tests for `pqvcs-server-sim` (including
//! kernel-independent shards and cross-crate `pqvcs-kernel` / `pqvcs-server-core`
//! verification tests).

mod at02_independent_stop_observation;
mod at04_request_auth;
mod at06_atc13_release_monotonicity;
mod at06_signing;
mod at07_witness_quorum;
mod at08_atc08_idempotent_status;
mod at08_atc08_landing_status_routing;
mod at08_prepare_conditional_cas;
mod at09_at10_at11_sealed_group_recovery;
mod at09_at15_atc19_fenced_sealed_install;
mod at09_simfs;
mod at13_atc10_object_transfer;
mod at15_stop_priority;
mod at18_monitor_f3;
mod at20_budget_races;
mod at20_persistence_checkpoint;
mod at20_quota_physical_accounting;
mod atc01_log_bootstrap;
mod atc02_merkle_projections;
mod atc03_tombstones;
mod atc10_git_closure_privacy;
mod atc12_at09_real_process_recorder;
mod atc13_git_closure_privacy;
mod atc18_offline_bundle_io;
mod core_storage;
mod df02_storage_performance;
mod m6_contracts;

// Modules kept at their original paths under `tests/sim_atc/` to preserve
// file-size ratchet and naming-guard baselines.
#[path = "../sim_atc/at02_at18_at19_publication_recovery.rs"]
mod at02_at18_at19_publication_recovery;
#[path = "../sim_atc/at02_publication_pairs.rs"]
mod at02_publication_pairs;
#[path = "../sim_atc/at03_closure_backup_restore.rs"]
mod at03_closure_backup_restore;
#[path = "../sim_atc/at04_log_config.rs"]
mod at04_log_config;
#[path = "../sim_atc/at06_at18_warm_artifact.rs"]
mod at06_at18_warm_artifact;
#[path = "../sim_atc/at06_atc13_release_closure.rs"]
mod at06_atc13_release_closure;
#[path = "../sim_atc/at06_atc18_artifact_export.rs"]
mod at06_atc18_artifact_export;
#[path = "../sim_atc/at07_conditional_strict_adapter.rs"]
mod at07_conditional_strict_adapter;
#[path = "../sim_atc/at07_strict_readiness.rs"]
mod at07_strict_readiness;
#[path = "../sim_atc/at08_atc08_delivery_predicate.rs"]
mod at08_atc08_delivery_predicate;
#[path = "../sim_atc/at08_preseal_issuance.rs"]
mod at08_preseal_issuance;
#[path = "../sim_atc/at12_durable_cas.rs"]
mod at12_durable_cas;
#[path = "../sim_atc/at18_at19_witness_intake_reconciliation.rs"]
mod at18_at19_witness_intake_reconciliation;
#[path = "../sim_atc/at18_network_faults.rs"]
mod at18_network_faults;
#[path = "../sim_atc/at19_determinism_seams.rs"]
mod at19_determinism_seams;
#[path = "../sim_atc/at20_atc18_history_horizon.rs"]
mod at20_atc18_history_horizon;
#[path = "../sim_atc/atc02_atc12_operations_automation.rs"]
mod atc02_atc12_operations_automation;
#[path = "../sim_atc/atc02_closure_backup.rs"]
mod atc02_closure_backup;
#[path = "../sim_atc/atc08_json_cli_parity.rs"]
mod atc08_json_cli_parity;
#[path = "../sim_atc/atc12_at09_history_checker.rs"]
mod atc12_at09_history_checker;
#[path = "../sim_atc/atc12_at09_real_crash_matrix.rs"]
mod atc12_at09_real_crash_matrix;
#[path = "../sim_atc/atc18_export_parity.rs"]
mod atc18_export_parity;
#[path = "../sim_atc/atc18_prepare_conditional_cas.rs"]
mod atc18_prepare_conditional_cas;
#[path = "../sim_atc/atc21_at13_operations_guide.rs"]
mod atc21_at13_operations_guide;
#[path = "../sim_atc/atc21_atc11_profile_promotion.rs"]
mod atc21_atc11_profile_promotion;
#[path = "../sim_atc/atc21_evidence_operations_checkpoint.rs"]
mod atc21_evidence_operations_checkpoint;
#[path = "../sim_atc/m6_scope.rs"]
mod m6_scope;
#[path = "../sim_atc/m7_witness_rotation.rs"]
mod m7_witness_rotation;
#[path = "../sim_atc/measurement_checkpoint.rs"]
mod measurement_checkpoint;

// Modules kept at their original paths under `tests/sim_kernel/`.
#[path = "../sim_kernel/at14_enrollment_notices.rs"]
mod at14_enrollment_notices;
#[path = "../sim_kernel/at15_at21_pause_recovery.rs"]
mod at15_at21_pause_recovery;
#[path = "../sim_kernel/at15_personal_recovery.rs"]
mod at15_personal_recovery;
#[path = "../sim_kernel/at21_protected_admission_checkpoint.rs"]
mod at21_protected_admission_checkpoint;
#[path = "../sim_kernel/atc04_at08_client_land_sync.rs"]
mod atc04_at08_client_land_sync;
#[path = "../sim_kernel/change_proof_verified.rs"]
mod change_proof_verified;
#[path = "../sim_kernel/local_agent_environment.rs"]
mod local_agent_environment;
#[path = "../sim_kernel/m6_archive.rs"]
mod m6_archive;
#[path = "../sim_kernel/m6_cache.rs"]
mod m6_cache;
#[path = "../sim_kernel/m6_export.rs"]
mod m6_export;
#[path = "../sim_kernel/m6_journey.rs"]
mod m6_journey;
#[path = "../sim_kernel/m6_pilot.rs"]
mod m6_pilot;
#[path = "../sim_kernel/m6_policy.rs"]
mod m6_policy;
#[path = "../sim_kernel/m6_review.rs"]
mod m6_review;
#[path = "../sim_kernel/m6_signed_proof.rs"]
pub mod m6_signed_proof;
#[path = "../sim_kernel/m6_witness.rs"]
mod m6_witness;
#[path = "../sim_kernel/m7_foreign_archive_scope.rs"]
mod m7_foreign_archive_scope;
#[path = "../sim_kernel/regional_status_proof.rs"]
mod regional_status_proof;
#[path = "../sim_kernel/test_keys.rs"]
pub mod test_keys;

// Modules kept at their original paths under `tests/sim_recovery/`.
#[path = "../sim_recovery/at04_at06_artifact_ingest.rs"]
mod at04_at06_artifact_ingest;
#[path = "../sim_recovery/at07_default_root_signer_recovery.rs"]
mod at07_default_root_signer_recovery;
#[path = "../sim_recovery/at07_root_operation_recovery.rs"]
mod at07_root_operation_recovery;
#[path = "../sim_recovery/at08_at21_trace_oracle.rs"]
mod at08_at21_trace_oracle;
#[path = "../sim_recovery/at08_request_index.rs"]
mod at08_request_index;
#[path = "../sim_recovery/at08_verifier_status.rs"]
mod at08_verifier_status;
#[path = "../sim_recovery/at09_group_hwm.rs"]
mod at09_group_hwm;
#[path = "../sim_recovery/at15_floor_custody.rs"]
mod at15_floor_custody;
#[path = "../sim_recovery/at18_proof_serving.rs"]
mod at18_proof_serving;
#[path = "../sim_recovery/at19_client_freshness.rs"]
mod at19_client_freshness;
#[path = "../sim_recovery/at19_independent_stop_observation.rs"]
mod at19_independent_stop_observation;
#[path = "../sim_recovery/at19_monitor_f3.rs"]
mod at19_monitor_f3;
#[path = "../sim_recovery/at19_unpublished_work_determinism.rs"]
mod at19_unpublished_work_determinism;
#[path = "../sim_recovery/at20_unpublished_work_accounting.rs"]
mod at20_unpublished_work_accounting;
#[path = "../sim_recovery/atc03_physical_disposal.rs"]
mod atc03_physical_disposal;
#[path = "../sim_recovery/atc04_enrollment_pins.rs"]
mod atc04_enrollment_pins;
#[path = "../sim_recovery/atc07_atc09_at16_atc18_conditional_companion.rs"]
mod atc07_atc09_at16_atc18_conditional_companion;
#[path = "../sim_recovery/atc08_concealment_acl.rs"]
mod atc08_concealment_acl;
#[path = "../sim_recovery/atc12_at09_real_os_fault_runner.rs"]
mod atc12_at09_real_os_fault_runner;
#[path = "../sim_recovery/atc12_at09_windows_history_matrix.rs"]
mod atc12_at09_windows_history_matrix;
#[path = "../sim_recovery/atc18_http_export.rs"]
mod atc18_http_export;
#[path = "../sim_recovery/closure_checkpoint.rs"]
mod closure_checkpoint;
#[path = "../sim_recovery/independent_acceptance.rs"]
mod independent_acceptance;
#[path = "../sim_recovery/m4_experiment2_concurrent_ide.rs"]
mod m4_experiment2_concurrent_ide;
#[path = "../sim_recovery/m5_handoff.rs"]
mod m5_handoff;

use pqvcs_server_sim::test_common as common_base;

#[allow(unused_imports)]
mod common {
    pub use super::common_base::*;
    pub use super::m6_signed_proof;
    pub use super::test_keys;

    pub mod encoding {
        use pqvcs_kernel::crypto::KeyPair;

        pub use super::super::common_base::encoding::*;

        pub fn typed_keypair(key: &KeyPair) -> Vec<u8> {
            let mut out = Vec::new();
            for bytes in [key.alg().id(), key.public().encode().as_slice()] {
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            out
        }
    }

    pub mod hosted {
        use pqvcs_wire::hosted_enrollment::HostedScope;

        pub use super::super::common_base::hosted::*;

        fn flip_id(mut id: [u8; 16]) -> [u8; 16] {
            id[0] ^= 0x80;
            id
        }

        pub fn beta_scope(proof_bytes: &[u8]) -> HostedScope {
            let mut scope = super::m6_signed_proof::scope_from_proof([3; 16], proof_bytes);
            scope.repository.repository_id = flip_id(scope.repository.repository_id);
            scope.authority_journal_id = flip_id(scope.authority_journal_id);
            scope.target_log_id = flip_id(scope.target_log_id);
            scope.target = b"refs/heads/beta".to_vec();
            scope
        }
    }
}
