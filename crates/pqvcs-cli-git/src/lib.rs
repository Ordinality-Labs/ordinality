//! `pqvcs-cli-git`: colocated Git bridge, hooks, and [`BridgeContext`] for the
//! `ord` CLI.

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
        clippy::unimplemented,
        clippy::wildcard_imports
    )
)]
#![deny(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod bridge_context;
pub mod git;
pub mod hooks;

pub use bridge_context::{git_wc_rules, git_wc_rules_read_only, BridgeContext};

#[cfg(all(test, unix))]
pub(crate) use pqvcs_cli_core::mkfifo_for_test;
