//! `pqvcs-cli-inspect-status`: status, diff, show, range-diff, file, tag, who,
//! key, config, and version commands.

// No panics on input data (Requirements 1.2, 18.2). Tests may unwrap and index.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod commands;

pub(crate) use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::env;
pub(crate) use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::helpers;
pub(crate) use pqvcs_cli_core::keys;
pub(crate) use pqvcs_cli_core::ops;
pub(crate) use pqvcs_cli_core::prefs;
pub(crate) use pqvcs_cli_core::repo;
pub(crate) use pqvcs_cli_core::tree_path;
pub(crate) use pqvcs_cli_engine::revset;
pub(crate) use pqvcs_cli_engine::wc;
pub(crate) use pqvcs_cli_runtime::json;
pub(crate) use pqvcs_cli_runtime::term;
pub(crate) use pqvcs_cli_runtime::trust;
