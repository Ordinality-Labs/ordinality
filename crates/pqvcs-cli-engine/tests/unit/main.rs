#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod apply_core_binary;
mod diff_core;
mod diff_search;
mod difftool;
mod editor;
mod ext_tool;
mod file_blame_blob_cache;
mod file_diff;
mod file_search;
mod hunk_edit;
mod integrate;
mod log_graph;
mod mergetool;
mod restore_paths;
mod revset_backend;
mod shelve_store;
mod undo_engine;
