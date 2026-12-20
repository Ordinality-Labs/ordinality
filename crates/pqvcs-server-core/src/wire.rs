//! Re-exports of `pqvcs_wire::wire` plus crate-internal test encoding helpers.

pub use pqvcs_wire::wire::*;

#[cfg(test)]
#[allow(dead_code)]
pub(crate) mod testenc {
    pub(crate) use crate::test_helpers::{b, d, id384, k, list, sh_composite, sh_strict, u};
}
