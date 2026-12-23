//! Core CLI command integration tests for `pqvcs-cli`.

mod cli_agent_inspect;
mod cli_context_and_config;
mod cli_file;
mod cli_gc;
mod cli_hooks;
mod cli_hosted;
mod cli_init;
mod cli_json;
mod cli_key;
mod cli_log_who;
mod cli_preferences;
mod cli_presentation;
mod cli_restore;
mod cli_save;
mod cli_status;
mod cli_undo;
mod cli_usage;
mod cli_verify;
mod cli_workspace;
#[allow(dead_code)]
#[path = "../common/mod.rs"]
mod common;
mod common_tests;
mod golden_wc_state;
#[path = "cli_undo_run.rs"]
mod undo_run;
#[cfg(windows)]
mod wc_windows;
