//! The `ord` binary: parses arguments and maps each command's result to an
//! exit status: 0 success, 1 any failed operation, 2 usage errors, which
//! `clap` reports itself (Requirement 18.1).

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

fn main() -> std::process::ExitCode {
    pqvcs_cli::run_binary()
}
