//! `pqvcs-server-foundation`: Sans-I/O server foundation types: identities, time, record codec, wire constants, config, seams and storage.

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

pub mod config;
pub mod id;
pub mod rec_codec;
pub mod seams;
pub mod storage;
pub mod time;
pub mod wire;
