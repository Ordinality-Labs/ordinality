//! Proof subcommands (`ord proof create|warrant|verify|protect|show`).

pub mod proof_create;
pub mod proof_output;
pub mod proof_protect;
pub mod proof_show;
pub(crate) mod proof_trust;
pub mod proof_verify;
pub mod proof_verify_decode;

pub(crate) use pqvcs_cli_engine::commands::log_helpers as log;
pub(crate) use pqvcs_cli_engine::commands::{
    finish_with_context, open_index_read_only, open_index_write, save, BridgeContext, RunContext,
};
