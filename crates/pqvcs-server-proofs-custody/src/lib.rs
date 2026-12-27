//! `pqvcs-server-proofs-custody`: Sans-I/O server custody proofs: genesis container, external pins, intake fence and floor custody.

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
#![warn(missing_docs, missing_debug_implementations, unreachable_pub)]

pub mod external_pin;
pub mod floor_custody;
pub mod genesis_container;
pub mod intake_fence;
