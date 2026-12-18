//! Shared CLI conventions for `ord` (`pqvcs-cli`) and `pqvcs-sign`.
//!
//! Keeps display escaping, shell quoting, `ordinality.cli.v1` JSON envelopes,
//! shared `clap` value enums, version metadata helpers, and aligned key-value
//! table formatting in one crate so both binaries stay consistent without
//! pulling VCS or Git-colocation dependencies into `pqvcs-sign`.

// No panics on input data. Tests may unwrap and index.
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
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

pub mod args;
pub mod display;
pub mod json;
pub mod version;
