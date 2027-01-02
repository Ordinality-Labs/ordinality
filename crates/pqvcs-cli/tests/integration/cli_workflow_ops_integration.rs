//! PR stack, rebase, rehearsal, conflict resolution, and undo integration tests for `pqvcs-cli`.

mod in_process_runner;

mod cli_pr_doctor_progress;
mod cli_pr_lifecycle;
mod cli_pr_lifecycle_warnings;
mod cli_pr_multi_forge_stacks;
mod cli_pr_presentation;
mod cli_pr_proof_security;
mod cli_pr_provenance;
mod cli_pr_reviews_and_stack;
mod cli_pr_stack_batching;
mod cli_pr_stack_merge;
mod cli_pr_sync_diverged;
mod cli_pr_threads_and_checks;
mod cli_pr_trust;
#[cfg(unix)]
mod cli_rebase_resume_and_guards;
mod cli_rebase_splice_interactive;
mod cli_recovery_confirmation;
mod cli_rehearse;
mod cli_rehearse_out_and_dry_run;
mod cli_rehearse_pairs;
mod cli_rehearse_plan;
mod cli_rehearse_workspace_merge;
#[cfg(unix)]
mod cli_rehearse_workspace_merge_editor;
mod cli_reshape;
mod cli_resolution_cache;
mod cli_resolution_cache_bundle;
mod cli_resolution_cache_commands;
mod cli_resolve;
mod cli_resolve_parity;
#[cfg(unix)]
mod cli_resolve_symlink;
mod cli_restore;
mod cli_revert;
mod cli_shelve;
mod cli_show_range_diff;
mod cli_step_nav;
mod cli_switch_coalesce;
mod cli_switch_dirty;
mod cli_tree_stats_cache;
mod m9_schema;
mod undo_hunks;
mod undo_revision;
mod undo_run;
mod undo_run_preview;
#[cfg(unix)]
mod unix_pty;
