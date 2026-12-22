//! Re-exports of `pqvcs_wire::rec_codec` plus crate-internal test encoding helpers.

pub use pqvcs_wire::rec_codec::*;

#[cfg(test)]
#[allow(hidden_glob_reexports)]
pub(crate) use pqvcs_wire_test_support::rec_codec as testenc;
