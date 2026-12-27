//! `pqvcs-cli-hosted`: `ord hosted` commands (offline enrollment pins, signed
//! policies, and sync gate by default, plus opt-in `--features hosted-client`
//! TLS appliance sync), independent of Git and working-copy crates.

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

pub mod hosted;
pub(crate) mod hosted_bundle;
#[cfg(feature = "hosted-client")]
pub(crate) mod hosted_online;

pub(crate) use pqvcs_cli_core::display;
pub(crate) use pqvcs_cli_core::error;
pub(crate) use pqvcs_cli_core::keys;
pub(crate) use pqvcs_cli_core::repo;
pub(crate) use pqvcs_cli_core::temp_name;
pub(crate) use pqvcs_cli_runtime::json;
pub(crate) use pqvcs_cli_runtime::term;
pub(crate) use pqvcs_cli_runtime::RunContext;

#[cfg(test)]
pub(crate) use pqvcs_cli_core::test_tmp;
