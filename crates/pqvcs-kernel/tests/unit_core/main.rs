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
mod pack_base_cache;
mod pack_delta;
mod pack_frame;
mod pack_writer;
mod record_agent_change_warrant;
mod record_hosted_policy;
mod record_warrant_enforcement;
mod regular_file;
mod store;
mod store_fs;
mod store_pack;
mod store_pack_cache;
mod store_pack_delta;
