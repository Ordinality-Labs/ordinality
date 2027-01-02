//! Consolidated core (backend-independent) unit tests for `pqvcs-kernel`.

mod test_dir;
mod test_helpers;

mod atomic_rename;
mod chunk;
mod clock;
mod crypto_jws;
mod crypto_verify_pool;
mod encoding;
mod error;
mod git;
mod hash;
mod history;
mod json;
mod json_parse;
mod log_envelope;
mod log_frames;
mod merkle;
mod object;
mod record_agent_change_warrant;
mod record_hosted_policy;
mod record_op_checkpoint;
mod record_warrant_enforcement;
mod record_warrant_enforcement_batch;
mod regular_file;
mod store;
mod store_ref_forwarding;
mod tag;
