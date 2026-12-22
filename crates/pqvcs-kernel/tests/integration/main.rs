//! Consolidated integration tests for `pqvcs-kernel`.

#[path = "../support/der.rs"]
mod der;
#[path = "../support/golden.rs"]
mod golden;
#[path = "../reference/mod.rs"]
mod reference;
#[path = "../support/spec_records.rs"]
mod spec_records;
#[path = "../support/test_root_signer.rs"]
mod test_root_signer;

mod cases;
mod fixtures;
mod strategies;
mod test_dir;
mod vector_file;

mod backend_golden_history;
mod backend_golden_keys;
mod backend_golden_log;
mod backend_golden_onramp;
mod backend_golden_records;
mod backend_golden_root;
mod backend_malleability;
mod backend_prop_checkpoint;
mod backend_prop_encoding;
mod backend_prop_history_malformed;
mod backend_prop_history_reference;
mod backend_prop_history_roundtrip;
mod backend_prop_identity;
mod backend_prop_log;
mod backend_prop_no_panic;
mod backend_prop_onramp_formats;
mod backend_prop_onramp_secret_key;
mod backend_prop_onramp_statement_id;
mod backend_prop_onramp_verify;
mod backend_prop_oplog;
mod backend_prop_signing;
mod backend_prop_verify;
mod backend_rfc10073_kat;
mod golden_chunking;
mod golden_objects;
mod prop_chunking;
mod prop_history_targets;
mod prop_merkle;
mod prop_onramp_digest;
mod prop_store;
