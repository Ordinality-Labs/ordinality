//! Kernel-dependent integration tests for `pqvcs-server-sim` and cross-crate
//! `pqvcs-kernel` / `pqvcs-server-core` verification tests.

#[path = "../integration/at14_enrollment_notices.rs"]
mod at14_enrollment_notices;
#[path = "../integration/at15_at21_pause_recovery.rs"]
mod at15_at21_pause_recovery;
#[path = "../integration/at15_personal_recovery.rs"]
mod at15_personal_recovery;
#[path = "../integration/at21_protected_admission_checkpoint.rs"]
mod at21_protected_admission_checkpoint;
#[path = "../integration/atc04_at08_client_land_sync.rs"]
mod atc04_at08_client_land_sync;
mod change_proof_verified;
#[path = "../common/mod.rs"]
mod common_base;
mod local_agent_environment;
#[path = "../integration/m6_archive.rs"]
mod m6_archive;
#[path = "../integration/m6_export.rs"]
mod m6_export;
#[path = "../integration/m6_journey.rs"]
mod m6_journey;
#[path = "../integration/m6_pilot.rs"]
mod m6_pilot;
#[path = "../integration/m6_policy.rs"]
mod m6_policy;
#[path = "../integration/m6_review.rs"]
mod m6_review;
#[path = "../common/m6_signed_proof.rs"]
pub mod m6_signed_proof;
#[path = "../integration/m6_witness.rs"]
mod m6_witness;
#[path = "../integration/m7_foreign_archive_scope.rs"]
mod m7_foreign_archive_scope;
mod regional_status_proof;

#[allow(unused_imports)]
mod common {
    pub use super::common_base::*;
    pub use super::m6_signed_proof;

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
        use pqvcs_server_core::hosted_enrollment::HostedScope;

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
