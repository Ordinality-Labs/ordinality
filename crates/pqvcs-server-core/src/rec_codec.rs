//! Re-exports of `pqvcs_wire::rec_codec` plus crate-internal test encoding helpers.

pub use pqvcs_wire::rec_codec::*;

#[cfg(test)]
pub(crate) mod testenc {
    pub(crate) use crate::test_helpers::{b, d, id384, k, list, u, Parts};

    pub fn sh_strict() -> Vec<u8> {
        crate::test_helpers::sh_strict(0x4e)
    }
    pub fn sh_default() -> Vec<u8> {
        [
            b(b"pqvcs-profile-default-v1"),
            b(b"id-MLDSA87-ECDSA-P384-SHA512"),
            list(&[k(0xf5), k(0xae)]),
        ]
        .concat()
    }
    pub fn ctx(epoch: u64) -> Vec<u8> {
        [d(1), d(2), b(&[3; 16]), d(4), u(epoch)].concat()
    }
}
