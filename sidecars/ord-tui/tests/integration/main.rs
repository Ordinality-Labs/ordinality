//! Consolidated integration test harness for `ord-tui`.

mod common;

mod async_modals_and_prompt;
mod blame_provenance;
mod clipboard_yank;
mod command_palette_and_actions;
mod conflict_hunks;
mod conflict_syntax_split;
mod detail_scroll_and_scrollbars;
mod diff_and_navigation;
mod diff_hunk_focus_sync;
mod diff_side_by_side;
mod ergonomics;
mod git_and_workflow_parity;
mod hunks_theme_config;
mod integration;
mod keymap_hints_overlays_picker;
mod lazy_and_terminal;
mod modal_guards;
mod modal_shell_and_errors;
mod mouse_support;
mod mutations;
mod palette_picker_theme_footer;
mod pane_search;
#[cfg(unix)]
mod pr_review_and_diff;
mod range_selectors;
#[cfg(unix)]
mod remote_and_pr;
mod remote_write_lock_and_pr_sync;
#[cfg_attr(not(unix), allow(dead_code, unused_imports))]
mod worker_pool;
mod workspaces_supervision;
mod wrapped_scroll_bounds;
mod write_modals;
