//! Proof subcommands (`ord proof create|warrant|verify|protect|show`).

pub(crate) mod auto_pack;
pub mod proof_create;
#[doc(hidden)]
pub mod proof_output;
pub mod proof_protect;
pub mod proof_show;
#[doc(hidden)]
pub mod proof_trust;
pub mod proof_verify;
pub mod proof_verify_decode;
pub mod save;

pub(crate) use pqvcs_cli_engine::commands::log_helpers as log;
pub(crate) use pqvcs_cli_engine::commands::{
    agent_scope, bisect, diff_core, editor, file_diff, finish_with_context, integrate,
    open_index_read_only, open_index_write, prepare_before_snapshot, restore_paths, BridgeContext,
    RunContext,
};
