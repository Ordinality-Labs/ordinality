//! Library entry point for `ord-tui` (opt-in Ratatui TUI over `ord --json`).

pub mod app;
pub mod app_mutations;
mod app_nav;
mod app_worker;
pub mod client;
#[cfg(test)]
mod client_tests;
pub mod graph;
pub mod modal;
pub mod model;
pub mod sanitize;
#[cfg(test)]
mod sanitize_tests;
pub mod ui;
pub mod ui_modals;
mod ui_views;
mod ui_workspaces;
pub mod worker;
