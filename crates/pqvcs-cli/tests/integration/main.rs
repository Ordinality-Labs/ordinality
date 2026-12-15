//! Consolidated integration tests for `pqvcs-cli`.

#[path = "cli_agent.rs"]
mod backend_agent;
mod backend_prop_agent;
mod backend_prop_git_crash;
mod backend_prop_no_panic;
mod backend_verify;
mod cli_backend_smoke;
mod cli_git_colocate;
mod cli_git_export;
mod cli_git_import;
mod cli_git_status_log;
mod cli_git_verify;
mod cli_init;
mod cli_json;
mod cli_log_who;
mod cli_restore;
mod cli_save;
mod cli_status;
mod cli_undo;
mod cli_usage;
mod cli_verify;
#[path = "../common/mod.rs"]
mod common;
#[cfg(feature = "fault-injection")]
mod export_fault_env;
mod git_commands;
mod git_common;
#[cfg(windows)]
mod git_windows;
mod prop_checkout_safety;
mod prop_display;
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
mod prop_ignore;
mod prop_no_escape;
mod prop_portable;
mod prop_roundtrip;
mod prop_undo;
mod prop_undo_run;
mod prop_unmaterialized;
mod prop_verify;
#[path = "../reference/mod.rs"]
mod reference;
#[path = "cli_undo_run.rs"]
mod undo_run;
#[cfg(windows)]
mod wc_windows;
