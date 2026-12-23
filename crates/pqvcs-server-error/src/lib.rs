//! `pqvcs-server-error`: sans-I/O shared error types for the M4 server.
//!
//! This crate has zero external dependencies so lightweight qualification
//! crates and runner adapters can share canonical refusal and backend error
//! types without depending on `pqvcs-server-core`.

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

pub mod error;

pub use error::{
    BackendError, BackendErrorKind, ConflictKind, DomainError, ErrorClass, RefusalReason,
    SignFailure, StorageFailure,
};
