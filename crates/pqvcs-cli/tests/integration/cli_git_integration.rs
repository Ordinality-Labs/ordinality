//! Git bridge, Git property-based, and Git unit integration tests for `pqvcs-cli`.

mod in_process_runner;

mod cli_bridge_config_repair;
mod cli_git_colocate;
mod cli_git_export;
mod cli_git_import;
mod cli_git_message_composer;
mod cli_git_push;
mod cli_git_remote_and_top_level;
mod cli_git_reshape;
mod cli_git_stale_gating;
mod cli_git_status_log;
mod cli_git_sync;
mod cli_git_verify;
mod cli_monorepo_auto_sync;
mod cli_promisor_sparse;
mod cli_sparse_partial;
mod cli_submodule;
mod git_commands;
mod git_common;
#[cfg(windows)]
mod git_windows;
mod prop_git_agent;
mod prop_git_clean;
mod prop_git_drift;
mod prop_git_export;
mod prop_git_ignore;
mod prop_git_import;
mod prop_git_index;
mod prop_git_no_panic;
mod prop_git_objects;
mod prop_git_smudge;
mod prop_git_undo;
mod prop_git_verify;
mod prop_git_wc;
mod unit_git_binary;
mod unit_git_import;
mod unit_git_objects;
mod unit_git_sync;
