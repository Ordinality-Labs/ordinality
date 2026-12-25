//! Git bridge, resolution, and proof integration tests for `pqvcs-cli`.

mod cli_bisect;
mod cli_branch_switch;
mod cli_daily_vcs;
mod cli_git_colocate;
mod cli_git_export;
mod cli_git_import;
mod cli_git_push;
mod cli_git_reshape;
mod cli_git_status_log;
mod cli_git_sync;
mod cli_git_verify;
mod cli_integrate;
mod cli_provenance;
mod cli_rehearse;
mod cli_rehearse_pairs;
mod cli_rehearse_plan;
mod cli_resolve;
mod cli_resolve_parity;
#[cfg(unix)]
mod cli_resolve_symlink;
mod cli_submodule;
mod cli_tag;
mod cli_workspace;
#[allow(dead_code)]
mod common;
mod git_commands;
#[allow(dead_code)]
mod git_common;
#[cfg(windows)]
mod git_windows;
mod m8_evidence;
mod m8_protected;
mod m9_schema;
mod m9_support;
mod proof_verify;
mod proof_verify_contract;
mod proof_verify_crypto;
