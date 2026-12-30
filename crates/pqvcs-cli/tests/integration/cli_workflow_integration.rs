//! Workflow, conflict resolution, rehearsal, and undo integration tests for `pqvcs-cli`.

mod cli_absorb;
mod cli_agent_checkpoint;
mod cli_agent_compare_promote;
mod cli_agent_inspect;
mod cli_agent_isolated;
mod cli_agent_metadata;
mod cli_agent_review;
mod cli_apply;
mod cli_bisect;
mod cli_bisect_guard_status;
#[cfg(unix)]
mod cli_bisect_symlink;
mod cli_branch_rename_track;
mod cli_branch_switch;
mod cli_branch_tracking_undo;
mod cli_cherry_pick;
mod cli_dry_run_save_resolve_tag;
mod cli_evolog_op;
mod cli_evolog_op_presentation;
mod cli_fix;
mod cli_hunk_select;
mod cli_inline_patches;
mod cli_integrate;
mod cli_interactive_workflows;
mod cli_pr;
mod cli_pr_daily_workflows;
mod cli_pr_doctor_progress;
mod cli_pr_lifecycle;
mod cli_pr_lifecycle_warnings;
mod cli_pr_multi_forge_stacks;
mod cli_pr_presentation;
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
mod cli_rehearse;
mod cli_rehearse_pairs;
mod cli_rehearse_plan;
mod cli_rehearse_workspace_merge;
mod cli_reshape;
mod cli_resolution_cache;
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
mod undo_revision;
mod undo_run;
mod undo_run_preview;
#[cfg(unix)]
mod unix_pty;
