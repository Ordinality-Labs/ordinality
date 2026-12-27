//! `pqvcs-server-hosted-runtime`: Sans-I/O server hosted runtime slice: archive, exit, review and scope.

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

pub mod hosted_archive;
pub mod hosted_exit;
pub mod hosted_review;
pub mod hosted_scope;
