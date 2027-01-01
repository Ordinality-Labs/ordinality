//! Isolated, audited platform FFI adapters for Ordinality signers.
//!
//! Core crates (`pqvcs-keystore` and `pqvcs-sign`) maintain
//! `#![forbid(unsafe_code)]`. All PKCS#11 (`cryptoki`) and Win32
//! (`windows-sys`) FFI boundaries are confined to this crate.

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
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod win_console;
#[cfg(test)]
mod win_console_tests;
pub mod win_cred;
#[cfg(windows)]
pub mod win_dll;
pub mod win_fd;
pub mod win_shell;
