//! Workflow, conflict resolution, rehearsal, and undo integration tests for `pqvcs-cli`.

mod in_process_runner;

mod cli_absorb;
mod cli_agent_checkpoint;
mod cli_agent_compare_promote;
mod cli_agent_inspect;
mod cli_agent_isolated;
mod cli_agent_metadata;
mod cli_agent_promote_merge;
mod cli_agent_review;
mod cli_agent_sandbox;
mod cli_agent_summary;
mod cli_apply;
mod cli_apply_scoping;
mod cli_bisect;
mod cli_bisect_guard_status;
mod cli_bisect_paths;
#[cfg(unix)]
mod cli_bisect_symlink;
mod cli_branch_rename_track;
mod cli_branch_switch;
mod cli_branch_tracking_undo;
mod cli_checkout_tx_migration;
mod cli_cherry_pick;
mod cli_codeowners;
mod cli_commit_graph_cache;
mod cli_dry_run_save_resolve_tag;
mod cli_edit;
mod cli_evolog_html_export;
mod cli_evolog_op;
mod cli_evolog_op_presentation;
mod cli_fix;
mod cli_fixup_autosquash;
mod cli_hunk_flags;
mod cli_hunk_select;
mod cli_inline_patches;
mod cli_integrate;
mod cli_interactive_workflows;
mod cli_non_interactive_guards;
mod cli_op_export;
mod cli_op_picker;
mod cli_op_restore_log;
mod cli_pr;
mod cli_pr_checkout;
mod cli_pr_daily_workflows;
