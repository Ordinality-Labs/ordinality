//! Kernel-dependent integration tests for `pqvcs-server-sim` and cross-crate
//! `pqvcs-kernel` / `pqvcs-server-core` verification tests.

mod at14_enrollment_notices;
mod at15_at21_pause_recovery;
mod at15_personal_recovery;
mod at21_protected_admission_checkpoint;
mod atc04_at08_client_land_sync;
mod change_proof_verified;
mod local_agent_environment;
mod m4_wire_spec_conformance;
mod m6_archive;
mod m6_cache;
mod m6_export;
mod m6_journey;
mod m6_pilot;
mod m6_policy;
mod m6_review;
pub mod m6_signed_proof;
mod m6_witness;
mod m7_foreign_archive_scope;
mod regional_status_proof;
pub mod test_keys;

use pqvcs_server_sim_test_support as common_base;

#[allow(unused_imports)]
mod common {
    pub use super::common_base::{b, charge, git_closure_privacy, publication, RingNativeHasher};
    pub use super::m6_signed_proof;
    pub use super::test_keys;

    pub mod encoding {
        use pqvcs_kernel::crypto::KeyPair;

        pub use super::super::common_base::encoding::{base64_encode, hex, sha384_array};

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

        pub use super::super::common_base::hosted::{
            admin_grants, ord_in, python_executable, run_git, scope,
        };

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
