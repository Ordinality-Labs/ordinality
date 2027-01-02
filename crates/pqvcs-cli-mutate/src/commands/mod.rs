//! Mutating command handlers (`abandon`, `apply`, `cherry-pick`, `describe`,
//! `duplicate`, `init`, `merge`, `rebase`, `redo`, `resolve`, `restore`,
//! `split`, `squash`).

pub mod abandon;
pub mod absorb;
pub mod apply;
pub mod branch;
pub mod bundle;
pub mod cherry_pick;
pub mod clean;
pub mod describe;
pub mod duplicate;
pub mod edit;
pub mod fix;
pub mod git;
pub(crate) mod git_notices;
pub mod init;
pub mod merge;
pub(crate) mod merge_parent;
pub(crate) mod merge_wave;
pub mod rebase;
pub(crate) mod rebase_interactive;
pub(crate) mod reshape;
pub mod resolve;
pub mod restore;
pub mod revert;
pub mod shelve;
pub mod sparse;
pub mod split;
pub mod squash;
pub mod stash;
pub(crate) mod stash_ops;
pub mod step;
pub mod switch;
pub(crate) mod switch_hooks;
pub mod workspace;
pub(crate) mod workspace_lifecycle;
pub(crate) mod workspace_resolve;
pub(crate) mod workspace_status;

#[cfg(test)]
mod ancestry_cache_tests;

pub(crate) use pqvcs_cli_engine::commands::agent_scope as agent;
pub(crate) use pqvcs_cli_engine::commands::diff_core as diff;
pub(crate) use pqvcs_cli_engine::commands::log_helpers as log;
pub(crate) use pqvcs_cli_engine::commands::{
    bisect, dry_run, editor, file_diff, finish_sync_with_context, finish_with_context,
    has_colocated_git, integrate, mergetool, message, open_index_read_only, open_index_write,
    prepare, prepare_allowing_rebase, prepare_before_snapshot,
    prepare_before_snapshot_allowing_rebase, prepare_for_recovery, prepare_sync, rebase_state,
    save_helpers as save, shelve_store, undo_helpers as undo, BridgeContext, RunContext,
};
