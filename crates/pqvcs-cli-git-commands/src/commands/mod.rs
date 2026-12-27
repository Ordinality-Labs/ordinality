//! Explicit `ord git` command handlers.

pub mod git;
pub mod sparse;

pub(crate) use pqvcs_cli_engine::commands::log_helpers as log;
pub(crate) use pqvcs_cli_engine::commands::{
    dry_run, finish_sync_with_context, finish_with_context, integrate, open_index_read_only,
    open_index_write, prepare, prepare_before_snapshot, prepare_sync, save_helpers as save,
    undo_helpers as undo, BridgeContext, RunContext,
};
pub(crate) use pqvcs_cli_mutate::commands::{init, merge, rebase};
