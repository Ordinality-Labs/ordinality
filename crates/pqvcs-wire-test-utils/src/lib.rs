//! `pqvcs-wire-test-utils`: dev-only independent byte-level test encoders for
//! `pqvcs-wire` and `pqvcs-server-core` tests.
//!
//! This crate is never a normal dependency of production crates and refuses to
//! compile without debug assertions.

#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

#[cfg(not(debug_assertions))]
compile_error!("pqvcs-wire-test-utils is dev-only and must never be compiled into a release build");

/// Independent byte-level record encoders for tests. They share no code with
/// the production writers in `pqvcs-wire`.
#[allow(
    dead_code,
    missing_docs,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
pub mod rec_codec {
    pub fn u(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }
    pub fn b(x: &[u8]) -> Vec<u8> {
        [(x.len() as u32).to_be_bytes().to_vec(), x.to_vec()].concat()
    }
    pub fn d(fill: u8) -> Vec<u8> {
        b(&[fill; 16])
    }
    pub fn k(fill: u8) -> Vec<u8> {
        b(&[fill; 48])
    }
    pub fn id384(fill: u8) -> Vec<u8> {
        [b(b"sha384"), b(&[fill; 48])].concat()
    }
    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        [(items.len() as u32).to_be_bytes().to_vec(), items.concat()].concat()
    }
    pub fn sh_strict() -> Vec<u8> {
        [
            b(b"pqvcs-profile-strict-v1"),
            b(b"ML-DSA-87"),
            list(&[k(0x4e)]),
        ]
        .concat()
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

    /// A record laid out as named fields so a test can change one field and
    /// ask where it starts.
    #[derive(Debug, Clone)]
    pub struct Parts(pub Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        pub fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        pub fn at(&self, name: &str) -> usize {
            let mut at = 0;
            for (part, bytes) in &self.0 {
                if *part == name {
                    return at;
                }
                at += bytes.len();
            }
            panic!("unknown test part {name}");
        }
        pub fn with(&self, name: &str, v: Vec<u8>) -> Parts {
            let mut p = self.clone();
            let mut found = false;
            for (part, bytes) in &mut p.0 {
                if *part == name {
                    *bytes = v.clone();
                    found = true;
                }
            }
            assert!(found, "unknown test part {name}");
            p
        }
    }
}

/// Independent test-side wire encoder for primitives. It shares no code with
/// `pqvcs_wire::wire::Reader`, so a codec bug cannot hide behind a matching
/// encoder bug.
#[allow(dead_code, missing_docs)]
pub mod wire {
    const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
    const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
    const ALG_STRICT: &[u8] = b"ML-DSA-87";
    const ALG_COMPOSITE_RFC: &[u8] = b"id-MLDSA87-ECDSA-P384-SHA512";

    pub fn u(v: u64) -> Vec<u8> {
        v.to_be_bytes().to_vec()
    }
    pub fn b(x: &[u8]) -> Vec<u8> {
        let mut out = (x.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(x);
        out
    }
    pub fn d(fill: u8) -> Vec<u8> {
        b(&[fill; 16])
    }
    pub fn k(fill: u8) -> Vec<u8> {
        b(&[fill; 48])
    }
    pub fn id384(fill: u8) -> Vec<u8> {
        let mut out = b(b"sha384");
        out.extend(b(&[fill; 48]));
        out
    }
    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = (items.len() as u32).to_be_bytes().to_vec();
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }
    /// Strict signed header with one Key_ID filled with `fill`.
    pub fn sh_strict(fill: u8) -> Vec<u8> {
        let mut out = b(PROFILE_STRICT_ID);
        out.extend(b(ALG_STRICT));
        out.extend(list(&[k(fill)]));
        out
    }
    /// Composite signed header with two Key_IDs.
    pub fn sh_composite(fill: u8) -> Vec<u8> {
        let mut out = b(PROFILE_DEFAULT_ID);
        out.extend(b(ALG_COMPOSITE_RFC));
        out.extend(list(&[k(fill), k(fill.wrapping_add(1))]));
        out
    }
}
