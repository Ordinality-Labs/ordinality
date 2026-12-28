//! Consolidated integration tests for `pqvcs-evidence-gate-adapter`.

#![forbid(unsafe_code)]

mod common;

mod cli_smoke;
mod contract_vector_checkpoint;
mod final_unresolved_register;
mod hosted_policy;
mod portable_contracts;
mod public_release_gate;
mod schema_cross_validation;
mod schema_validator;
mod strict_json_adapters;
mod verifier_admission_checkpoint;
