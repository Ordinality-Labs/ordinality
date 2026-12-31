//! `pqvcs-hosted-client`: opt-in hosted transport client helpers for explicit
//! hosted commands.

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

pub mod hosted_transport;
mod https_pool;
#[cfg(test)]
mod https_pool_tests;

pub use hosted_transport::{
    fetch_https_bundle, post_https_form, post_https_json, ClientCredentials,
    ClientTransportProfile, HostedClient,
};
