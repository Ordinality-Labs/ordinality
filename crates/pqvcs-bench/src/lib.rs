//! `pqvcs-bench`: the Experiment 1 benchmark harness (task 14).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::wildcard_imports
    )
)]
#![forbid(unsafe_code)]
pub mod chunking;
pub mod compare;
pub mod output;
pub mod runner;
pub mod stats;
pub mod workload;
