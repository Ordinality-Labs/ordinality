//! `pqvcs-server-qualification`: sans-I/O qualification inventories,
//! checkpoints, evidence gates, and handoff comparators for the M4 server.
//!
//! The crate depends only on `pqvcs-server-error` and has zero external
//! dependencies, allowing runner adapters to compile independently of
//! `pqvcs-server-core` and cryptographic backends.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod conformance_index;
pub mod contract_vector_checkpoint;
pub mod decoder_corpus;
pub mod e5_test_inventory;
pub mod evidence_gate;
pub mod feature_qualification;
pub mod final_unresolved_register;
pub mod independent_acceptance;
pub mod m4_experiment2;
pub mod m5_handoff;
pub mod public_release_gate;
pub mod storage_performance;
#[cfg(test)]
pub(crate) mod test_fixtures;
pub(crate) mod validation;
pub mod verifier_admission_checkpoint;

#[cfg(test)]
mod tests {
    use crate::conformance_index::m4_registry_keys;
    use crate::decoder_corpus::{
        compile_inventory, decoder_targets, historical_external_coverage, m4_decoder_corpus,
        m4_decoder_corpus_ref, supporting_targets, CORPUS_SCHEMA_VERSION,
    };

    #[test]
    fn cached_decoder_corpus_matches_uncached_compilation() {
        let keys = m4_registry_keys();
        let mut targets = decoder_targets();
        targets.extend(supporting_targets());
        let external = historical_external_coverage();
        let uncached =
            compile_inventory(CORPUS_SCHEMA_VERSION, &keys, &targets, &external).unwrap();
        let first = m4_decoder_corpus_ref().unwrap();
        let second = m4_decoder_corpus_ref().unwrap();
        assert!(std::ptr::eq(first, second));
        assert_eq!(first, &uncached);
        assert_eq!(m4_decoder_corpus().unwrap(), *first);
    }
}
