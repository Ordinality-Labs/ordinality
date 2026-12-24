//! Inspection, listing, diff, verify, config, git, and maintenance command handlers.

pub mod bugreport;
pub mod config;
pub mod diff;
pub mod doctor;
pub mod evolog;
pub mod file;
pub mod gc;
pub mod git;
pub mod key;
pub mod log;
pub mod log_export;
pub(crate) mod log_export_html;
pub mod op;
pub mod orphan;
pub mod provenance;
pub mod range_diff;
pub mod show;
pub mod status;
pub mod tag;
pub mod verify;
pub mod verify_output;
pub mod verify_repair;
pub mod version;
pub mod who;

pub(crate) use crate::tree_path;
pub(crate) use pqvcs_cli_engine::commands::{
    agent_scope as agent, difftool, dry_run, editor, file_diff, file_search, finish,
    finish_sync_with_context, finish_with_context, git_notices, integrate, log_graph, mergetool,
    open_index_read_only, open_index_write, prepare, prepare_before_snapshot, prepare_for_recovery,
    prepare_for_status, prepare_sync, save, shelve_store, undo, BridgeContext, RunContext,
};
