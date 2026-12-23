//! `pqvcs-sign`: the signing on-ramp's command-line tool.
//!
//! One public function per command, so tests can call them; `main.rs` parses
//! the arguments with `clap` and maps results to exit codes. Every hash, key
//! and signature operation goes through `pqvcs-kernel` (Requirement 1.1).

// No panics on input data (Requirements 1.5, 16.2). Tests may unwrap and index.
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
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(all(not(debug_assertions), feature = "test-utils"))]
compile_error!(
    "pqvcs-sign feature `test-utils` is test-only and must not be enabled in release builds"
);

#[macro_use]
pub mod output;
pub mod display;
pub mod error;
pub mod json;
pub mod keys;
mod regular_file;
pub mod setup_ci;
pub mod sign;
#[cfg(all(debug_assertions, feature = "test-utils"))]
#[doc(hidden)]
pub mod test_utils;
pub mod verify;
pub mod version;

pub use error::ToolError;
