//! Re-exports of `pqvcs_wire::wire` plus crate-internal test encoding helpers.

pub use pqvcs_wire::wire::*;

#[cfg(test)]
#[allow(hidden_glob_reexports)]
pub(crate) use pqvcs_wire_test_support::wire as testenc;
