//! Verification, proof, M8/M9, property-based, and working-copy integration tests for `pqvcs-cli`.

mod in_process_runner;

mod cli_proof_warrant;
mod cli_provenance;
mod cli_undo;
mod cli_undo_preview;
mod cli_verify;
mod cli_verify_batch;
mod cli_verify_scope;
mod m8_evidence;
mod m8_protected;
mod m8_protected_json;
mod proof_saved_and_defaults;
mod proof_trust_unified;
mod proof_verify;
mod proof_verify_anchor_config;
mod proof_verify_contract;
mod proof_verify_crypto;
mod prop_display;
mod prop_ignore;
mod prop_no_escape;
mod prop_portable;
mod prop_roundtrip;
mod prop_undo;
mod prop_undo_revision;
mod prop_undo_run;
mod prop_unmaterialized;
mod prop_verify;
mod unit_ops;
mod unit_ops_lazy;
mod unit_ops_v4;
mod unit_proof;
mod unit_repo;
mod unit_wc_checkout;
mod unit_wc_portable;
mod unit_wc_scan;
mod unit_wc_scan_scoped;
#[cfg(windows)]
mod wc_windows;
