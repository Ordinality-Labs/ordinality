//! Independent test-side encoder for the wire primitives. It shares no code
//! with `pqvcs_wire::wire::Reader`, so a codec bug cannot hide behind a
//! matching encoder bug.

#![allow(missing_docs)]

const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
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
