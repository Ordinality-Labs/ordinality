#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod diag;
mod diagnostic;
mod display;
mod env;
mod error;
mod executable;
mod extra_tests;
mod head;
mod helpers;
mod keys;
mod ops_rebase;
mod prefs;
mod repo;
mod temp_name;
mod test_tmp;
mod tests_specific;
mod tree_path;
mod wc;
#[cfg(windows)]
mod windows_file_info;
#[cfg(windows)]
mod windows_owner;
