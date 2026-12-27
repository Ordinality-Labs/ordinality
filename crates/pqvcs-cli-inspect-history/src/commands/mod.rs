//! History, log, export, operation log, and evolution log command handlers.

pub mod evolog;
pub mod log;
pub mod log_export;
pub(crate) mod log_export_html;
pub mod op;

pub(crate) use crate::tree_path;
pub(crate) use pqvcs_cli_engine::commands::{
    diff_core as diff, dry_run, file_diff, finish_with_context, integrate, log_graph,
    open_index_read_only, open_index_write, prepare_for_recovery, save_helpers as save,
    undo_helpers as undo, warn_if_git_stale_for_log, RunContext,
};
