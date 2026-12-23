//! Fault-injection adapters for Ordinality checkout and Git export crash-safety
//! testing.
//!
//! All active fault hooks live in this crate behind the opt-in
//! `fault-injection` feature so production `pqvcs-cli` builds never compile or
//! link fault-injection code and Pass 2 Clippy lints only this small crate.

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

#[cfg(feature = "fault-injection")]
pub mod checkout;
#[cfg(feature = "fault-injection")]
pub mod export;
#[cfg(feature = "fault-injection")]
pub mod process;
