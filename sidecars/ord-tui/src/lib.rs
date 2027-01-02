//! Library entry point for `ord-tui` (opt-in Ratatui TUI over `ord --json`).

pub mod app;
mod app_code_nav;
pub mod app_commands;
mod app_conflicts;
mod app_diff;
mod app_evolog_preview;
mod app_hunks;
mod app_lifecycle;
mod app_lifecycle_worker;
mod app_modal_worker;
mod app_mouse;
pub mod app_mutations;
mod app_nav;
pub mod app_ops;
mod app_ops_worker;
mod app_overlays;
mod app_picker;
mod app_pr_review;
mod app_remote;
mod app_remote_worker;
mod app_status_preview;
mod app_worker;
pub mod cli;
pub mod client;
mod client_args;
pub mod client_ext;
pub mod client_lifecycle;
mod client_remote;
#[cfg(test)]
mod client_tests;
pub mod clipboard;
pub mod command_palette;
pub mod config;
pub mod custom_commands;
#[cfg(test)]
mod diff_drilldown_tests;
#[cfg(test)]
mod evolog_preview_tests;
pub mod graph;
#[cfg(test)]
mod graph_tests;
pub mod keymap;
mod keymap_help;
mod keymap_hints;
mod keymap_meta;
pub mod modal;
pub mod model;
mod model_blame;
mod model_conflicts;
pub mod model_diff;
pub mod model_ext;
pub mod model_lifecycle;
mod model_oplog;
pub mod model_remote;
mod model_workspaces;
pub mod pane_search;
#[cfg(test)]
mod range_selector_tests;
pub mod sanitize;
#[cfg(test)]
mod sanitize_tests;
#[cfg(test)]
mod status_preview_tests;
pub mod terminal;
pub mod theme;
mod toml_parse;
pub mod ui;
mod ui_blame;
mod ui_conflicts;
mod ui_conflicts_parse;
mod ui_conflicts_split;
mod ui_detail_lines;
mod ui_diff;
mod ui_diff_cells;
mod ui_diff_split;
mod ui_evolog_preview;
mod ui_log;
#[cfg(test)]
mod ui_log_tests;
mod ui_modal_picker;
mod ui_modals;
mod ui_oplog;
mod ui_pr;
mod ui_status_preview;
mod ui_syntax;
mod ui_views;
mod ui_workspaces;
pub mod worker;
mod worker_exec;
mod worker_types;
