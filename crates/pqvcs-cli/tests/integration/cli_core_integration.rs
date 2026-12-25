//! Core CLI command integration tests for `pqvcs-cli`.

mod cli_agent_inspect;
mod cli_apply;
mod cli_config_discovery;
mod cli_context_and_config;
mod cli_diff;
mod cli_doctor_gc;
mod cli_dsl_diagnostics;
mod cli_ergonomics;
mod cli_evolog_op;
mod cli_evolog_op_presentation;
mod cli_file;
mod cli_file_annotate;
mod cli_gc;
mod cli_hooks;
mod cli_hosted;
mod cli_hunk_select;
mod cli_init;
mod cli_inline_patches;
mod cli_json;
mod cli_key;
mod cli_lock_timeout;
mod cli_log_export;
mod cli_log_who;
mod cli_preferences;
mod cli_preferences_perf;
mod cli_presentation;
mod cli_proof_warrant;
mod cli_recovery_bugreport;
mod cli_reshape;
mod cli_restore;
mod cli_save;
#[cfg(unix)]
mod cli_save_editor;
mod cli_shelve;
mod cli_show_range_diff;
mod cli_status;
mod cli_undo;
mod cli_usage;
mod cli_verify;
mod cli_verify_batch;
mod cli_verify_scope;
#[allow(dead_code)]
mod common;
mod common_tests;
mod golden_wc_state;
mod undo_revision;
mod undo_run;
mod undo_run_preview;
#[cfg(windows)]
mod wc_windows;
