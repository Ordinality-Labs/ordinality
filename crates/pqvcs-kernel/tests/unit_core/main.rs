//! Consolidated core (backend-independent) unit tests for `pqvcs-kernel`.

mod test_dir;
mod test_helpers;

mod atomic_rename;
#[cfg(feature = "storage")]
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
mod record_warrant_enforcement;
mod record_warrant_enforcement_batch;
mod regular_file;
#[cfg(feature = "storage")]
mod store;
#[cfg(feature = "storage")]
mod store_fs;
#[cfg(feature = "storage")]
mod store_pack;
#[cfg(feature = "storage")]
mod store_pack_cache;
#[cfg(feature = "storage")]
mod store_pack_delta;
